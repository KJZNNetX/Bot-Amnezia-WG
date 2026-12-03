"""
handlers/client.py — Клиентское меню (v4.0 — «Единый баланс»).

Архитектура:
 - Подписка привязана к tg_user_id, а не к IP.
 - Несколько устройств одного аккаунта имеют ОДНУ дату paid_until.
 - При продлении обновляются ВСЕ устройства аккаунта синхронно.
 - IP-адреса клиенту не показываются — только «Конфигурация #X».
"""

from datetime import datetime
import contextlib
import html
import os
import re

import telebot
from telebot.types import (
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    KeyboardButton,
    MenuButtonWebApp,
    ReplyKeyboardMarkup,
    WebAppInfo,
)

from config import cfg, logger
from database import (
    bind_tg_to_ip,
    extend_paid_until_for_tg,
    get_devices_by_tg_id,
    get_user_by_tg_id,
    log_audit,
    update_user_field,
)
from handlers.decorators import admin_only_callback, group_member_only, rate_limit
from vpn_engine import apply_limit, get_vpn_stats, sanitize_alias, validate_vpn_ip

# ─── Reply-клавиатура клиента ─────────────────────────────────────────────────

_CLIENT_KEYBOARD = ReplyKeyboardMarkup(resize_keyboard=True, row_width=1)
_CLIENT_KEYBOARD.add(KeyboardButton("👤 Профиль"))


def _get_client_webapp_url() -> str:
    """Возвращает URL клиентского Mini App из WEBHOOK_URL."""
    wh_url = os.getenv("WEBHOOK_URL", "").strip().rstrip("/")
    if not wh_url:
        return ""
    return f"{wh_url}/client"


def _device_name_display(ip: str, client_alias: str, protocol: str = "") -> str:
    """Формирует красивое имя устройства с локацией сервера (plain text)."""
    flag = ""
    proto_u = (protocol or "").upper()
    if "SE" in proto_u.split() or "🇸🇪" in (protocol or ""):
        flag = "🇸🇪 "
    elif "RU" in proto_u.split() or "🇷🇺" in (protocol or ""):
        flag = "🇷🇺 "

    base = client_alias if client_alias else f"Конфигурация #{ip.split('.')[-1]}"
    return f"{flag}{base} (#{ip.split('.')[-1]})"


def _account_status_text(tg_user_id: int, username: str) -> str:
    """Формирует текст дашборда (версия с Устройствами и статусом)."""
    devices = get_devices_by_tg_id(tg_user_id)
    if not devices:
        return "⚠️ Профиль не найден. Обратитесь к администратору."

    paid_until = devices[0]["paid_until"]
    any_punished = any(d["speed_limit"] == "punish" for d in devices)

    if paid_until:
        try:
            exp = datetime.fromisoformat(paid_until)
            if exp.year >= 2099:
                status_net = "🟢 Активен (Бессрочный)"
                date_line = ""
            else:
                days_left = (exp - datetime.now()).days
                exp_str = exp.strftime("%d.%m.%Y")
                if days_left > 0:
                    status_net = "🔴 Ограничен" if any_punished else "🟢 Активен"
                    date_line = f"📅 Оплачено до: <b>{exp_str}</b> (осталось {days_left} дн.)"
                else:
                    status_net = "🔴 Просрочен"
                    date_line = f"📅 Истекло: <b>{exp_str}</b> (просрочено {abs(days_left)} дн.)"
        except ValueError:
            status_net = "⚠️ Ошибка"
            date_line = ""
    else:
        status_net = "❓ Не задана"
        date_line = ""

    stats_by_ip = {}
    try:
        stats_by_ip = {s.get("ip"): s for s in get_vpn_stats()}
    except Exception:
        pass

    dev_rows = []
    for d in devices:
        st = stats_by_ip.get(d["ip_address"], {})
        dot = st.get("online_emoji", "🔹")
        if dot == "⚫":
            dot = "⚪"
        proto = d["protocol"] or st.get("server_alias", "")
        dev_rows.append(f"{dot} {html.escape(_device_name_display(d['ip_address'], d['client_alias'], proto))}")
    dev_lines = "\n".join(dev_rows)

    lines = [
        f"🛡 <b>Личный кабинет {html.escape(cfg.project_name)}</b>",
        "────────────────────",
        f"👤 Аккаунт: {html.escape(username)}",
        f"📡 Статус: {status_net}",
    ]
    if date_line:
        lines.append(date_line)
    dev_name = html.escape(cfg.developer_name)
    dev_url = html.escape(cfg.developer_url, quote=True)
    lines += [
        "",
        "📱 <b>Ваши устройства:</b>",
        dev_lines,
        "────────────────────",
        "Выберите действие или откройте веб-кабинет:",
        f"🛠 <code>v{html.escape(cfg.version)}</code> · Разработчик: <a href='{dev_url}'>{dev_name}</a>",
    ]
    return "\n".join(lines)


def _about_text() -> str:
    """Формирует карточку информации о версии бота и разработчике."""
    dev_name = html.escape(cfg.developer_name)
    dev_url = html.escape(cfg.developer_url, quote=True)
    return (
        f"ℹ️ <b>О системе {html.escape(cfg.project_name)}</b>\n"
        "────────────────────\n"
        f"📦 Версия бота: <code>v{html.escape(cfg.version)}</code>\n"
        f"👨‍💻 Разработчик: <a href='{dev_url}'>{dev_name}</a>\n"
        f"🔗 Ссылка: <a href='{dev_url}'>{dev_url}</a>\n"
        "📄 Лицензия: <code>AGPL-3.0</code>\n"
        "────────────────────\n"
        "<i>Управление AmneziaWG / Xray VPN и WebApp CRM.</i>"
    )


def _get_inline_menu():
    """Единая inline-сетка меню клиента (с кнопкой Mini App)."""
    markup = InlineKeyboardMarkup(row_width=2)
    app_url = _get_client_webapp_url()
    if app_url:
        markup.add(InlineKeyboardButton("🌐 Открыть личный кабинет", web_app=WebAppInfo(url=app_url)))
    markup.add(InlineKeyboardButton("💳 Оплатить / Продлить", callback_data="client_pay"))
    markup.add(
        InlineKeyboardButton("➕ Запросить устр-во (Скоро)", callback_data="client_req_device"),
        InlineKeyboardButton("✏️ Переименовать", callback_data="client_rename_list"),
    )
    markup.add(
        InlineKeyboardButton("🛠 Инструкция", callback_data="client_howto"),
        InlineKeyboardButton("❓ Поддержка", callback_data="client_support"),
    )
    markup.add(InlineKeyboardButton("ℹ️ О боте", callback_data="client_about"))
    return markup


# ─── Пул клиентов, написавших /start, но ещё не привязанных ────────────────
# {tg_id: {"name": ..., "username": ...}}
_pending_pool: dict = {}


def _has_open_ticket(tg_user_id: int) -> bool:
    """Checks if user has an open ticket in DB."""
    from database import get_tickets
    tickets = get_tickets(status='open')
    return any(t['tg_user_id'] == tg_user_id for t in tickets)


def _get_open_ticket_id(tg_user_id: int):
    """Returns open ticket id for user, or None."""
    from database import get_tickets
    tickets = get_tickets(status='open')
    for t in tickets:
        if t['tg_user_id'] == tg_user_id:
            return t['id']
    return None


def _device_name(ip: str) -> str:
    """Краткое имя устройства по IP (используется при привязке)."""
    return f"Конфигурация #{ip.split('.')[-1]}"


# ─── Регистрация хэндлеров ────────────────────────────────────────────────────


def register(bot: telebot.TeleBot):

    _gmo = group_member_only(bot)

    # ── /start — Дашборд ──────────────────────────────────────────────────────
    @bot.message_handler(commands=["start"])
    @_gmo
    def cmd_start_client(message):
        # Если пишут в группе — удаляем сообщение (чтобы не мусорили) и игнорируем
        if message.chat.type != "private":
            try:
                from config import logger

                logger.warning(f"NEW GROUP ID DETECTED: {message.chat.id}")
                bot.delete_message(message.chat.id, message.message_id)
            except Exception:
                pass
            return

        if message.from_user.id in cfg.admin_ids:
            return  # admin.py обрабатывает первым

        uid = message.from_user.id
        username = (
            f"@{message.from_user.username}" if message.from_user.username else message.from_user.first_name or "Клиент"
        )
        user = get_user_by_tg_id(uid)

        if not user:
            from database import add_pending_tg_user
            f_name = f"{message.from_user.first_name or ''} {message.from_user.last_name or ''}".strip() or "Без имени"
            u_name = f"@{message.from_user.username}" if message.from_user.username else ""
            add_pending_tg_user(uid, f_name, u_name)
            _pending_pool[uid] = {
                "name": f_name,
                "username": u_name or f"ID:{uid}",
            }
            unbound_markup = InlineKeyboardMarkup()
            app_url = _get_client_webapp_url()
            if app_url:
                try:
                    bot.set_chat_menu_button(
                        chat_id=message.chat.id,
                        menu_button=MenuButtonWebApp(type="web_app", text="Кабинет", web_app=WebAppInfo(url=app_url)),
                    )
                except Exception:
                    pass
                unbound_markup.add(InlineKeyboardButton("🌐 Открыть кабинет", web_app=WebAppInfo(url=app_url)))
            bot.send_message(
                message.chat.id,
                f"👋 <b>Привет, {html.escape(f_name)}!</b>\n\n"
                f"Ваш профиль ещё не привязан к VPN.\n"
                f"Передайте администратору ваш ID: <code>{uid}</code>\n\n"
                "Как только доступ будет настроен, нажмите /start снова.",
                parse_mode="HTML",
                reply_markup=unbound_markup if app_url else _CLIENT_KEYBOARD,
            )
            return

        app_url = _get_client_webapp_url()
        if app_url:
            try:
                bot.set_chat_menu_button(
                    chat_id=message.chat.id,
                    menu_button=MenuButtonWebApp(type="web_app", text="Кабинет", web_app=WebAppInfo(url=app_url)),
                )
            except Exception:
                pass

        text = _account_status_text(uid, username)
        bot.send_message(
            message.chat.id,
            text,
            reply_markup=_get_inline_menu(),
            parse_mode="HTML",
            disable_web_page_preview=True,
        )

    @bot.callback_query_handler(func=lambda c: c.data == "client_back_home")
    @_gmo
    @rate_limit(2)
    def cb_client_back_home(call):
        bot.answer_callback_query(call.id)
        uid = call.from_user.id
        username = (
            f"@{call.from_user.username}" if call.from_user.username else call.from_user.first_name or "Клиент"
        )
        if not get_user_by_tg_id(uid):
            return
        text = _account_status_text(uid, username)
        try:
            bot.edit_message_text(
                text,
                call.message.chat.id,
                call.message.message_id,
                reply_markup=_get_inline_menu(),
                parse_mode="HTML",
                disable_web_page_preview=True,
            )
        except Exception:
            bot.send_message(
                call.message.chat.id,
                text,
                reply_markup=_get_inline_menu(),
                parse_mode="HTML",
                disable_web_page_preview=True,
            )

    # ── Кнопка «👤 Профиль» ──────────────────────────────────────────────────
    @bot.message_handler(func=lambda m: m.text == "👤 Профиль")
    @_gmo
    @rate_limit(3)
    def btn_profile(message):
        if message.chat.type != "private":
            try:
                bot.delete_message(message.chat.id, message.message_id)
            except Exception:
                pass
            return

        uid = message.from_user.id
        username = (
            f"@{message.from_user.username}" if message.from_user.username else message.from_user.first_name or "Клиент"
        )
        user = get_user_by_tg_id(uid)

        if not user:
            bot.send_message(message.chat.id, "⛔ Профиль не найден. Напишите /start.")
            return

        text = _account_status_text(uid, username)
        bot.send_message(
            message.chat.id,
            text,
            reply_markup=_get_inline_menu(),
            parse_mode="HTML",
            disable_web_page_preview=True,
        )

    @bot.callback_query_handler(func=lambda c: c.data == "client_about")
    @_gmo
    @rate_limit(2)
    def cb_client_about(call):
        bot.answer_callback_query(call.id)
        back_markup = InlineKeyboardMarkup()
        back_markup.add(InlineKeyboardButton("◀️ Назад в кабинет", callback_data="client_back_home"))
        about = _about_text()
        try:
            bot.edit_message_text(
                about,
                call.message.chat.id,
                call.message.message_id,
                parse_mode="HTML",
                disable_web_page_preview=True,
                reply_markup=back_markup,
            )
        except Exception:
            bot.send_message(
                call.message.chat.id,
                about,
                parse_mode="HTML",
                disable_web_page_preview=True,
                reply_markup=back_markup,
            )

    @bot.message_handler(commands=["about"])
    @_gmo
    @rate_limit(2)
    def cmd_about(message):
        if message.chat.type != "private":
            return
        bot.send_message(
            message.chat.id,
            _about_text(),
            parse_mode="HTML",
            disable_web_page_preview=True,
        )

    # ── Кнопка «💳 Оплатить / Продлить» (inline) ─────────────────────────────
    @bot.callback_query_handler(func=lambda c: c.data == "client_pay")
    @_gmo
    @rate_limit(2)
    def cb_client_pay(call):
        bot.answer_callback_query(call.id)
        uid = call.from_user.id
        if not get_user_by_tg_id(uid):
            bot.send_message(call.message.chat.id, "⛔ Профиль не найден. Напишите /start.")
            return

        msg = bot.send_message(
            call.message.chat.id,
            "💳 <b>Оплата подписки</b>\n\n"
            f"🏦 Банк: {html.escape(str(cfg.payment_bank))}\n"
            f"📱 Номер: <code>{html.escape(str(cfg.payment_details))}</code>\n\n"
            f"💰 Стоимость: <code>{html.escape(str(cfg.payment_amount))}</code>\n\n"
            "После оплаты пришлите <b>фото чека</b> прямо в этот чат.\n"
            "<i>Текстовые сообщения не принимаются — только фото или скриншот.</i>\n"
            "<i>(Или нажмите «👤 Профиль» для отмены)</i>",
            parse_mode="HTML",
        )
        bot.register_next_step_handler(msg, _receive_receipt, uid)

    # ── Кнопка «🛠 Инструкция по подключению» (inline) ──────────────────────
    @bot.callback_query_handler(func=lambda c: c.data == "client_howto")
    @_gmo
    @rate_limit(2)
    def cb_client_howto(call):
        bot.answer_callback_query(call.id)
        back_markup = InlineKeyboardMarkup()
        back_markup.add(InlineKeyboardButton("◀️ Назад в кабинет", callback_data="client_back_home"))
        howto_text = (
            "🛠 <b>Инструкция по подключению:</b>\n\n"
            "1️⃣ Установите приложение AmneziaVPN\n"
            "   🍏 iOS: <a href='https://apps.apple.com/us/app/amneziavpn/id1600529900'>AmneziaVPN</a> для всех | <a href='https://apps.apple.com/ru/app/defaultvpn/id6744725017'>Default VPN</a> для РУ\n"
            "   🤖 Android: <a href='https://play.google.com/store/apps/details?id=org.amnezia.vpn'>Google Play</a> для всех | <a href='https://github.com/amnezia-vpn/amnezia-client'>GitHub (APK)</a>\n"
            "   💻 ПК: <a href='https://amnezia.org/'>Windows / macOS</a> | <a href='https://github.com/amnezia-vpn/amnezia-client'>GitHub</a>\n\n"
            "2️⃣ Откройте приложение → «➕» → «Импорт из файла или QR»\n\n"
            "3️⃣ Используйте конфиг, выданный администратором\n\n"
            "4️⃣ Нажмите «Подключить» — готово!\n\n"
            "❓ Если возникли вопросы — обратитесь в поддержку."
        )
        try:
            bot.edit_message_text(
                howto_text,
                call.message.chat.id,
                call.message.message_id,
                parse_mode="HTML",
                disable_web_page_preview=True,
                reply_markup=back_markup,
            )
        except Exception:
            bot.send_message(
                call.message.chat.id,
                howto_text,
                parse_mode="HTML",
                disable_web_page_preview=True,
                reply_markup=back_markup,
            )

    # ── Приём фото чека ───────────────────────────────────────────────────────
    def _receive_receipt(message, tg_user_id: int):
        # Если клиент передумал и нажал "Профиль" или /start
        if message.text in ["👤 Профиль", "/start"]:
            bot.clear_step_handler_by_chat_id(message.chat.id)
            btn_profile(message)
            return

        # Защита: клиент прислал текст вместо фото
        if not message.photo and not message.document:
            msg = bot.reply_to(
                message,
                "⚠️ Пожалуйста, пришлите именно <b>фото</b> или скриншот чека (не текст).\n"
                "<i>(Или нажмите «👤 Профиль» / «/start» для отмены)</i>",
                parse_mode="HTML",
            )
            bot.register_next_step_handler(msg, _receive_receipt, tg_user_id)
            return

        uid = message.from_user.id
        name = f"{message.from_user.first_name or ''} {message.from_user.last_name or ''}".strip()
        uname = f"@{message.from_user.username}" if message.from_user.username else f"ID:{uid}"

        # Собираем сводку по аккаунту для администратора
        devices = get_devices_by_tg_id(tg_user_id)
        dev_count = len(devices)
        paid_until = devices[0]["paid_until"] if devices else "—"
        try:
            exp_str = datetime.fromisoformat(paid_until).strftime("%d.%m.%Y") if paid_until else "—"
        except Exception:
            exp_str = paid_until or "—"

        caption = (
            "🧾 <b>Новый чек на оплату</b>\n\n"
            f"👤 {html.escape(name)} ({html.escape(uname)})\n"
            f"🆔 TG ID: <code>{tg_user_id}</code>\n"
            f"📱 Устройств: <b>{dev_count}</b>\n"
            f"📅 Текущий срок: <code>{html.escape(str(exp_str))}</code>"
        )

        # Кнопки для администратора
        markup = InlineKeyboardMarkup(row_width=1)
        markup.add(
            InlineKeyboardButton("✅ Подтвердить +1 месяц", callback_data=f"pay_ok|{tg_user_id}|30"),
            InlineKeyboardButton("✅ Подтвердить +3 месяца", callback_data=f"pay_ok|{tg_user_id}|90"),
            InlineKeyboardButton("❌ Отклонить", callback_data=f"pay_no|{tg_user_id}"),
        )

        for aid in cfg.admin_ids:
            try:
                if message.photo:
                    bot.send_photo(
                        aid, message.photo[-1].file_id, caption=caption, reply_markup=markup, parse_mode="HTML"
                    )
                else:
                    bot.send_document(
                        aid, message.document.file_id, caption=caption, reply_markup=markup, parse_mode="HTML"
                    )
            except Exception as e:
                logger.error(f"Ошибка пересылки чека admin_id={aid}: {e}")

        bot.reply_to(
            message,
            "✅ <b>Чек успешно отправлен!</b>\n\n"
            "Администратор проверит его в ближайшее время.\n"
            "Обычно это занимает не более нескольких часов.",
            parse_mode="HTML",
        )
        log_audit("CHECK_SENT", details=f"tg_id={tg_user_id}, devices={dev_count}")

    # ── Администратор: подтвердить оплату ────────────────────────────────────
    @bot.callback_query_handler(func=lambda c: c.data.startswith("pay_ok|"))
    @admin_only_callback
    def cb_pay_ok(call):
        bot.answer_callback_query(call.id)
        parts = call.data.split("|")
        tg_user_id = int(parts[1])
        days = int(parts[2])

        # Продлеваем ВСЕМ устройствам аккаунта
        new_date_iso = extend_paid_until_for_tg(tg_user_id, days)
        exp = datetime.fromisoformat(new_date_iso)

        # Снимаем карцер с каждого устройства (восстанавливаем прежнюю скорость, если была)
        devices = get_devices_by_tg_id(tg_user_id)
        released = 0
        for d in devices:
            if d["speed_limit"] == "punish" and d["protocol"]:
                try:
                    target_speed = "max"
                    if "prev_speed_limit" in d.keys() and d["prev_speed_limit"] and d["prev_speed_limit"] != "punish":
                        target_speed = d["prev_speed_limit"]
                    apply_limit(d["ip_address"], target_speed, d["protocol"])
                    update_user_field(d["ip_address"], "speed_limit", target_speed)
                    update_user_field(d["ip_address"], "prev_speed_limit", None)
                    released += 1
                except Exception as e:
                    logger.warning(f"Ошибка снятия карцера {d['ip_address']}: {e}")

        log_audit(
            "PAY_CONFIRM",
            details=f"tg_id={tg_user_id}, days={days}, devices={len(devices)}, released={released}",
            admin_id=call.from_user.id,
        )

        # Удаляем кнопки у сообщения (чтобы не нажали дважды)
        bot.edit_message_caption(
            f"✅ *Оплата подтверждена*\n\n"
            f"🆔 TG ID: `{tg_user_id}`\n"
            f"📱 Устройств обновлено: *{len(devices)}*\n"
            f"📅 Подписка до: `{exp.strftime('%d.%m.%Y')}`"
            + (f"\n⚡ Карцер снят: {released} уст." if released else ""),
            call.message.chat.id,
            call.message.message_id,
            parse_mode="Markdown",
            reply_markup=None,  # убираем кнопки
        )

        # Пуш клиенту
        try:
            bot.send_message(
                tg_user_id,
                f"🎉 *Оплата подтверждена!*\n\n"
                f"Подписка продлена до *{exp.strftime('%d.%m.%Y')}*.\n"
                f"Все ваши конфигурации активны. Приятного пользования!",
                parse_mode="Markdown",
            )
        except Exception as e:
            logger.warning(f"Не удалось уведомить клиента tg_id={tg_user_id}: {e}")

    # ── Администратор: отклонить оплату ───────────────────────────────────────
    @bot.callback_query_handler(func=lambda c: c.data.startswith("pay_no|"))
    @admin_only_callback
    def cb_pay_no(call):
        bot.answer_callback_query(call.id)
        tg_user_id = int(call.data.split("|")[1])

        log_audit("PAY_REJECT", details=f"tg_id={tg_user_id}", admin_id=call.from_user.id)

        # Убираем кнопки
        bot.edit_message_caption(
            f"❌ *Оплата отклонена*\n🆔 TG ID: `{tg_user_id}`",
            call.message.chat.id,
            call.message.message_id,
            parse_mode="Markdown",
            reply_markup=None,
        )

        try:
            bot.send_message(
                tg_user_id,
                "❌ К сожалению, ваш чек не был принят.\n\n"
                "Возможно, сумма или реквизиты не совпадают.\n"
                "Свяжитесь с администратором или попробуйте снова через /start.",
            )
        except Exception as e:
            logger.warning(f"Не удалось уведомить клиента tg_id={tg_user_id}: {e}")

    # Привязка к Telegram-аккаунту обрабатывается в handlers/admin.py
    # через нативный KeyboardButtonRequestUser (Bot API 7.0+).

    # ── Запрос нового устройства ─────────────────────────────────────────────
    @bot.callback_query_handler(func=lambda c: c.data == "client_req_device")
    @_gmo
    @rate_limit(2)
    def cb_req_device(call):
        bot.answer_callback_query(
            call.id,
            "⏳ Функция автоматического выпуска новых конфигураций находится в разработке.\n\n"
            "Для подключения дополнительного устройства обратитесь в поддержку.",
            show_alert=True,
        )

    # ── Переименование устройства ─────────────────────────────────────────────
    @bot.callback_query_handler(func=lambda c: c.data == "client_rename_list")
    @_gmo
    @rate_limit(2)
    def cb_rename_list(call):
        bot.answer_callback_query(call.id)
        uid = call.from_user.id
        devices = get_devices_by_tg_id(uid)

        if not devices:
            return bot.send_message(call.message.chat.id, "У вас нет активных устройств.")

        if len(devices) == 1:
            # Если устройство одно, сразу просим имя
            ip = devices[0]["ip_address"]
            _ask_new_name(bot, call.message.chat.id, ip)
        else:
            # Если несколько, даем выбрать
            markup = InlineKeyboardMarkup(row_width=1)
            for d in devices:
                name = _device_name_display(d["ip_address"], d["client_alias"], d["protocol"] or "")
                markup.add(InlineKeyboardButton(name, callback_data=f"client_rename_do|{d['ip_address']}"))
            markup.add(InlineKeyboardButton("◀️ Назад в кабинет", callback_data="client_back_home"))
            bot.edit_message_text(
                "✏️ Выберите устройство для переименования:",
                call.message.chat.id,
                call.message.message_id,
                reply_markup=markup,
            )

    @bot.callback_query_handler(func=lambda c: c.data.startswith("client_rename_do|"))
    @_gmo
    @rate_limit(2)
    def cb_rename_do(call):
        parts = call.data.split("|", 1)
        ip = parts[1] if len(parts) == 2 else ""
        if not validate_vpn_ip(ip) or not any(d["ip_address"] == ip for d in get_devices_by_tg_id(call.from_user.id)):
            bot.answer_callback_query(call.id, "⛔ Устройство не найдено или не принадлежит вам.", show_alert=True)
            return
        bot.answer_callback_query(call.id)
        _ask_new_name(bot, call.message.chat.id, ip)

    def _ask_new_name(bot_instance, chat_id, ip):
        msg = bot_instance.send_message(
            chat_id,
            "✏️ <b>Введите новое название для устройства</b>\n<i>(Например: Мой iPhone, Рабочий ноут, Роутер)</i>:",
            parse_mode="HTML",
        )
        bot_instance.register_next_step_handler(msg, _process_rename, ip)

    def _process_rename(message, ip):
        if message.text == "👤 Профиль" or not message.text:
            return  # Выход, если юзер передумал и нажал кнопку профиля
        uid = getattr(getattr(message, "from_user", None), "id", 0)
        if not validate_vpn_ip(ip) or not any(d["ip_address"] == ip for d in get_devices_by_tg_id(uid)):
            bot.send_message(message.chat.id, "⛔ Ошибка доступа: устройство не принадлежит вашему профилю.")
            return

        clean_name = sanitize_alias(message.text)
        update_user_field(ip, "client_alias", clean_name)
        log_audit("CLIENT_RENAME", target_ip=ip, details=f"new_client_alias={clean_name}")

        bot.send_message(message.chat.id, f"✅ Устройство переименовано в <b>{html.escape(clean_name)}</b>!", parse_mode="HTML")
        # Вызываем дашборд заново, чтобы обновить текст
        cmd_start_client(message)

    # ── Поддержка (Helpdesk) — ТИКЕТ-СИСТЕМА ─────────────────────────────────
    @bot.callback_query_handler(func=lambda c: c.data == "client_support")
    @_gmo
    @rate_limit(3)
    def cb_support(call):
        uid = call.from_user.id
        bot.answer_callback_query(call.id)

        if _has_open_ticket(uid):
            # Тикет уже открыт — показываем это
            markup = InlineKeyboardMarkup()
            markup.add(InlineKeyboardButton("✅ Проблема решена", callback_data="client_close_ticket"))
            bot.send_message(
                call.message.chat.id,
                "🎟 <b>У вас уже есть открытый тикет</b>\n\n"
                "Просто пишите свои сообщения прямо сюда — администратор их видит.\n"
                "Если вопрос решён — нажмите кнопку ниже.",
                parse_mode="HTML",
                reply_markup=markup,
            )
            return

        # Открываем новый тикет (ticket is created in msg_ticket_relay)
        uname = f"@{call.from_user.username}" if call.from_user.username else (call.from_user.first_name or f"ID:{uid}")

        # Кнопка закрытия тикета для админа
        admin_markup = InlineKeyboardMarkup()
        admin_markup.add(InlineKeyboardButton("❌ Закрыть тикет", callback_data=f"admin_close_ticket|{uid}"))
        admin_markup.add(InlineKeyboardButton("💬 Ответить", callback_data=f"admin_reply_ticket|{uid}"))

        for aid in cfg.admin_ids:
            with contextlib.suppress(Exception):
                bot.send_message(
                    aid,
                    "🎟️ <b>Новый тикет поддержки открыт!</b>\n\n"
                    f"👤 Клиент: {html.escape(uname)}\n"
                    f"🆔 TG ID: <code>{uid}</code>\n\n"
                    "<i>Сообщения клиента будут пересылаться сюда автоматически, пока тикет открыт.</i>",
                    parse_mode="HTML",
                    reply_markup=admin_markup,
                )

        # Кнопка закрытия для клиента
        client_markup = InlineKeyboardMarkup()
        client_markup.add(InlineKeyboardButton("✅ Проблема решена", callback_data="client_close_ticket"))

        bot.send_message(
            call.message.chat.id,
            "🎟 <b>Тикет открыт!</b>\n\n"
            "Пишите свои сообщения прямо в этот чат — администратор всё видит.\n"
            "📎 Можно прикрепить фото или скриншот.\n\n"
            "<i>Когда ваша проблема будет решена — нажмите «✅ Проблема решена».</i>",
            parse_mode="HTML",
            reply_markup=client_markup,
        )
        log_audit("SUPPORT_TICKET_OPEN", details=f"tg_id={uid}")

    # ── Закрытие тикета клиентом ──────────────────────────────────────────────
    @bot.callback_query_handler(func=lambda c: c.data == "client_close_ticket")
    @_gmo
    @rate_limit(2)
    def cb_client_close_ticket(call):
        uid = call.from_user.id
        bot.answer_callback_query(call.id)
        from database import close_ticket as _close_ticket_db
        tid = _get_open_ticket_id(uid)
        if tid:
            _close_ticket_db(tid)

        with contextlib.suppress(Exception):
            bot.edit_message_reply_markup(call.message.chat.id, call.message.message_id, reply_markup=None)
        bot.send_message(
            call.message.chat.id,
            "✅ <b>Тикет закрыт!</b>\n\nРады, что смогли помочь. Если возникнут ещё вопросы — всегда можете обратиться! 😊",
            parse_mode="HTML",
        )
        for aid in cfg.admin_ids:
            with contextlib.suppress(Exception):
                bot.send_message(
                    aid,
                    f"✅ <b>Тикет закрыт клиентом</b> (ID: <code>{uid}</code>). Проблема решена.",
                    parse_mode="HTML",
                )
        log_audit("SUPPORT_TICKET_CLOSE", details=f"tg_id={uid}, closed_by=client")

    # ── Закрытие тикета админом ───────────────────────────────────────────────
    @bot.callback_query_handler(func=lambda c: c.data.startswith("admin_close_ticket|"))
    @admin_only_callback
    def cb_admin_close_ticket(call):
        bot.answer_callback_query(call.id)
        try:
            uid = int(call.data.split("|", 1)[1])
        except (IndexError, ValueError):
            return
        from database import get_tickets as _gt, close_ticket as _ct
        for _t in _gt(status='open'):
            if _t['tg_user_id'] == uid:
                _ct(_t['id'])
                break

        with contextlib.suppress(Exception):
            bot.edit_message_reply_markup(call.message.chat.id, call.message.message_id, reply_markup=None)
        bot.send_message(
            uid,
            "🎟️ <b>Ваш тикет закрыт администратором.</b>\n\n"
            "Надеемся, ваш вопрос решён! Если возникнут ещё вопросы — обращайтесь в поддержку через кнопку «❓ Поддержка». 😊",
            parse_mode="HTML",
        )
        bot.send_message(call.message.chat.id, f"✅ Тикет ID <code>{uid}</code> закрыт.", parse_mode="HTML")
        log_audit("SUPPORT_TICKET_CLOSE", details=f"tg_id={uid}, closed_by=admin", admin_id=call.from_user.id)

    # ── Перехват сообщений клиента для открытого тикета ───────────────────────
    @bot.message_handler(
        func=lambda m: (
            m.chat.type == "private"
            and getattr(m, 'text', '') not in ["👤 Профиль", "/start"]
            and m.from_user.id not in cfg.admin_ids
            and not (m.text and m.text.startswith('/'))
        ),
        content_types=["text", "photo", "document"],
    )
    @_gmo
    @rate_limit(2)
    def msg_ticket_relay(message):
        uid = message.from_user.id
        uname = f"@{message.from_user.username}" if message.from_user.username else (message.from_user.first_name or f"ID:{uid}")

        text = message.text or message.caption or "Медиафайл"

        # Check before creating ticket whether one was already open
        _has_open_ticket_before = _has_open_ticket(uid)

        # Сохраняем в БД для WebApp
        from database import create_ticket
        ticket_id = create_ticket(uid, uname, text)

        admin_markup = InlineKeyboardMarkup()
        admin_markup.add(InlineKeyboardButton("❌ Закрыть", callback_data=f"admin_close_ticket|{uid}"))
        admin_markup.add(InlineKeyboardButton("💬 Ответить (Telegram)", callback_data=f"admin_reply_ticket|{uid}"))

        header = f"🎟 <b>Тикет #{ticket_id} | {html.escape(uname)}</b> (<code>{uid}</code>)\n"
        sent_ok = False
        for aid in cfg.admin_ids:
            try:
                if message.text:
                    bot.send_message(
                        aid,
                        f"{header}\n💬 {html.escape(message.text)}",
                        parse_mode="HTML",
                        reply_markup=admin_markup,
                    )
                elif message.photo:
                    bot.send_photo(
                        aid,
                        message.photo[-1].file_id,
                        caption=f"{header}\n💬 {html.escape(message.caption or '')}",
                        parse_mode="HTML",
                        reply_markup=admin_markup,
                    )
                elif message.document:
                    bot.send_document(
                        aid,
                        message.document.file_id,
                        caption=f"{header}\n💬 {html.escape(message.caption or '')}",
                        parse_mode="HTML",
                        reply_markup=admin_markup,
                    )
                sent_ok = True
            except Exception as e:
                logger.error(f"Ошибка пересылки сообщения тикета admin_id={aid}: {e}")

        if sent_ok and not _has_open_ticket_before:
            bot.reply_to(message, "📩 Ваш тикет создан и отправлен в поддержку! Ожидайте ответа администратора.")

    @bot.callback_query_handler(func=lambda c: c.data.startswith("admin_reply_ticket|"))
    @admin_only_callback
    def cb_admin_reply_ticket(call):
        bot.answer_callback_query(call.id)
        try:
            tg_id = int(call.data.split("|", 1)[1])
        except (IndexError, ValueError):
            return
        msg = bot.send_message(
            call.message.chat.id,
            f"✍️ <b>Введите ответ для пользователя</b> <code>{tg_id}</code>\n"
            '<i>Сообщение будет отправлено ему от лица бота. (Или нажмите "👤 Профиль" для отмены)</i>',
            parse_mode="HTML",
        )
        bot.register_next_step_handler(msg, _process_admin_reply, tg_id)

    def _process_admin_reply(message, tg_id):
        if getattr(getattr(message, "from_user", None), "id", 0) not in cfg.admin_ids:
            return
        if message.text == "👤 Профиль":
            return
        if not message.text and not message.document and not message.photo:
            return

        def extract_ip(text: str):
            match = re.search(r"Address\s*=\s*([0-9\.]+)(?:/[0-9]+)?", text)
            if match:
                return match.group(1)
            return None

        tg_id_int = int(tg_id)
        found_ip = None

        try:
            if message.text:
                found_ip = extract_ip(message.text)
                bot.send_message(
                    tg_id_int, f"📩 <b>Сообщение от администратора:</b>\n\n{html.escape(message.text)}", parse_mode="HTML"
                )
            elif message.document:
                file_info = bot.get_file(message.document.file_id)
                downloaded_file = bot.download_file(file_info.file_path)
                try:
                    text = downloaded_file.decode("utf-8")
                    found_ip = extract_ip(text)
                except Exception:
                    pass
                bot.send_document(
                    tg_id_int,
                    message.document.file_id,
                    caption=f"📩 <b>Файл от администратора:</b>\n\n{html.escape(message.caption or '')}",
                    parse_mode="HTML",
                )
            elif message.photo:
                bot.send_photo(
                    tg_id_int,
                    message.photo[-1].file_id,
                    caption=f"📩 <b>Фото от администратора:</b>\n\n{html.escape(message.caption or '')}",
                    parse_mode="HTML",
                )

            # Синхронизируем ответ администратора в тикет-систему для WebApp
            try:
                from database import get_tickets, reply_ticket
                open_tickets = [t for t in get_tickets(status='open') if t['tg_user_id'] == tg_id_int]
                if open_tickets:
                    rep_txt = message.text or message.caption or "(Файл/медиа от администратора)"
                    reply_ticket(open_tickets[0]['id'], rep_txt)
            except Exception as _te:
                logger.warning(f"Не удалось записать ответ администратора в тикет: {_te}")

            if found_ip and validate_vpn_ip(found_ip):
                bind_tg_to_ip(found_ip, tg_id_int)
                devices = get_devices_by_tg_id(tg_id_int)
                main_dev = next((d for d in devices if d["ip_address"] != found_ip and d["paid_until"]), None)
                if main_dev:
                    update_user_field(found_ip, "paid_until", main_dev["paid_until"])
                    alias_base = main_dev["alias"] or "Пользователь"
                    update_user_field(found_ip, "alias", f"{alias_base} (Доп)")

                bot.send_message(
                    message.chat.id,
                    f"✅ Ответ отправлен и IP <code>{html.escape(found_ip)}</code> автоматически привязан как дополнительное устройство!",
                    parse_mode="HTML",
                )
                # Уведомляем клиента, чтобы он обновил дашборд
                bot.send_message(
                    tg_id_int, "🎉 Новая конфигурация привязана к вашему профилю!\nНажмите /start чтобы увидеть её."
                )
            else:
                bot.send_message(message.chat.id, "✅ Ответ успешно отправлен!")
        except Exception as e:
            bot.send_message(message.chat.id, f"❌ Ошибка отправки: {e}")

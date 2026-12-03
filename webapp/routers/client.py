"""
webapp/routers/client.py — Безопасный клиентский API для Mini App (/client).

Показывает только данные текущего пользователя Telegram (по HMAC-проверенному tg_user_id):
- статус подписки и устройства (без внутренних конфигов/.conf/QR)
- переименование своих устройств
- реквизиты оплаты и загрузка фото чека с пересылкой админу в Telegram
- просмотр и отправка сообщений в тикет поддержки
"""
import html
import io
import json
from datetime import datetime
from typing import Any

import telebot
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from telebot.types import InlineKeyboardButton, InlineKeyboardMarkup

from config import cfg, logger
from database import (
    add_pending_tg_user,
    close_ticket,
    create_ticket,
    get_devices_by_tg_id,
    get_tickets,
    log_audit,
    update_user_field,
)
from vpn_engine import sanitize_alias, validate_vpn_ip
from webapp.auth import require_client
from webapp.metrics import _async_vpn_stats, invalidate_cache
from webapp.schemas import ClientRenamePayload, ClientTicketPayload

router = APIRouter(tags=["client"])

_MAX_RECEIPT_BYTES = 10 * 1024 * 1024  # 10 MB
_ALLOWED_RECEIPT_TYPES = {
    "image/jpeg",
    "image/jpg",
    "image/png",
    "image/webp",
    "image/heic",
    "application/pdf",
}


def _has_valid_receipt_signature(raw: bytes) -> str | None:
    """Проверяет magic bytes файла чека и возвращает 'pdf' или 'image', либо None."""
    if raw.startswith(b"%PDF-"):
        return "pdf"
    if raw.startswith(b"\xff\xd8\xff"):
        return "image"
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image"
    if raw[:6] in (b"GIF87a", b"GIF89a"):
        return "image"
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "image"
    if len(raw) >= 12 and raw[4:8] == b"ftyp" and raw[8:12] in (b"heic", b"heix", b"hevc", b"mif1", b"msf1"):
        return "image"
    return None


def _server_display_label(proto: str) -> str:
    """Форматирует понятное клиенту название локации сервера."""
    p = (proto or "").upper()
    if "SE" in p.split() or "🇸🇪" in proto:
        return "🇸🇪 Швеция"
    if "RU" in p.split() or "🇷🇺" in proto:
        return "🇷🇺 Россия"
    return proto or "🌐 VPN"


def _build_subscription_info(devices: list) -> dict[str, Any]:
    """Вычисляет единый статус подписки по устройствам аккаунта."""
    if not devices:
        return {
            "status": "unbound",
            "label": "Не привязан",
            "paid_until": "",
            "days_left": 0,
            "progress_pct": 0,
            "any_punished": False,
        }

    paid_until = devices[0]["paid_until"] or ""
    any_punished = any(d["speed_limit"] == "punish" for d in devices)

    if not paid_until:
        return {
            "status": "unknown",
            "label": "Срок не задан",
            "paid_until": "",
            "days_left": 0,
            "progress_pct": 0,
            "any_punished": any_punished,
        }

    try:
        exp = datetime.fromisoformat(paid_until)
        if exp.year >= 2099:
            return {
                "status": "lifetime",
                "label": "Бессрочно",
                "paid_until": "∞",
                "days_left": 9999,
                "progress_pct": 100,
                "any_punished": any_punished,
            }

        days_left = (exp - datetime.now()).days
        exp_str = exp.strftime("%d.%m.%Y")
        if any_punished:
            status = "punished"
            label = "Ограничен"
        elif days_left > 3:
            status = "active"
            label = "Активна"
        elif days_left >= 0:
            status = "expiring"
            label = "Скоро истекает"
        else:
            status = "expired"
            label = "Просрочена"

        progress_pct = max(0, min(100, int((max(0, days_left) / 30) * 100)))
        return {
            "status": status,
            "label": label,
            "paid_until": exp_str,
            "days_left": days_left,
            "progress_pct": progress_pct,
            "any_punished": any_punished,
        }
    except ValueError:
        return {
            "status": "unknown",
            "label": "Ошибка даты",
            "paid_until": paid_until,
            "days_left": 0,
            "progress_pct": 0,
            "any_punished": any_punished,
        }


def _client_display_name(tg_user: dict) -> tuple[str, str]:
    """Возвращает (full_name, username_or_id) для отображения и сохранения."""
    first = str(tg_user.get("first_name") or "").strip()
    last = str(tg_user.get("last_name") or "").strip()
    full_name = f"{first} {last}".strip() or "Клиент"
    uname = tg_user.get("username")
    username = f"@{uname}" if uname else f"ID:{tg_user.get('id')}"
    return full_name, username


@router.get("/api/client/profile")
async def client_profile(client: dict = Depends(require_client)):
    """Возвращает профиль клиента, его устройства, подписку и реквизиты."""
    uid = int(client["id"])
    full_name, username = _client_display_name(client)
    devices = get_devices_by_tg_id(uid)

    if not devices:
        try:
            add_pending_tg_user(uid, full_name, username if username.startswith("@") else "")
        except Exception as e:
            logger.debug(f"add_pending_tg_user error for {uid}: {e}")

    stats_list = await _async_vpn_stats()
    stats_by_ip = {s.get("ip"): s for s in stats_list}

    device_items = []
    for d in devices:
        ip = d["ip_address"]
        st = stats_by_ip.get(ip, {})
        emoji = st.get("online_emoji", "⚫")
        if emoji == "🟢":
            conn_state = "online"
        elif emoji == "🟡":
            conn_state = "recent"
        elif emoji == "🔴":
            conn_state = "offline"
        else:
            conn_state = "never"

        alias = d["client_alias"] or f"Конфигурация #{ip.split('.')[-1]}"
        proto = d["protocol"] or st.get("server_alias", "")
        spd = d["speed_limit"] or "max"
        if spd == "max":
            spd_label = "Без лимита"
        elif spd == "punish":
            spd_label = "Ограничена"
        else:
            spd_label = f"{spd} Мбит/с"

        device_items.append({
            "id": ip,
            "num": ip.split(".")[-1],
            "name": alias,
            "location": _server_display_label(proto),
            "conn_state": conn_state,
            "last_seen": st.get("last_seen", "Никогда"),
            "downloaded": st.get("downloaded", "0 Б"),
            "uploaded": st.get("uploaded", "0 Б"),
            "speed_label": spd_label,
            "punished": spd == "punish",
        })

    sub = _build_subscription_info(devices)
    return {
        "ok": True,
        "project_name": cfg.project_name,
        "user": {
            "id": uid,
            "name": full_name,
            "username": username,
        },
        "subscription": sub,
        "devices": device_items,
        "payment": {
            "bank": cfg.payment_bank,
            "details": cfg.payment_details,
            "amount": cfg.payment_amount,
        },
    }


@router.post("/api/client/device/rename")
async def client_rename_device(payload: ClientRenamePayload, client: dict = Depends(require_client)):
    """Переименовывает устройство, принадлежащее текущему клиенту."""
    clean_ip = payload.ip.strip()
    if not validate_vpn_ip(clean_ip):
        raise HTTPException(status_code=400, detail="Некорректный IP устройства")

    uid = int(client["id"])
    devices = get_devices_by_tg_id(uid)
    owned_ips = {d["ip_address"] for d in devices}
    if clean_ip not in owned_ips:
        raise HTTPException(status_code=403, detail="Устройство не принадлежит вашему аккаунту")

    clean_name = sanitize_alias(payload.alias)
    update_user_field(clean_ip, "client_alias", clean_name)
    invalidate_cache(["users", "vpn_stats"])
    log_audit("CLIENT_RENAME", target_ip=clean_ip, details=f"new_client_alias={clean_name},via=webapp", admin_id=uid)
    return {"ok": True, "name": clean_name}


@router.post("/api/client/receipt")
async def client_upload_receipt(file: UploadFile = File(...), client: dict = Depends(require_client)):
    """Принимает скриншот/чек из Mini App и отправляет админу с кнопками подтверждения."""
    uid = int(client["id"])
    devices = get_devices_by_tg_id(uid)
    if not devices:
        raise HTTPException(status_code=400, detail="Ваш профиль ещё не привязан администратором")

    ctype = (file.content_type or "").lower().strip()
    if ctype and ctype not in _ALLOWED_RECEIPT_TYPES and not ctype.startswith("image/"):
        raise HTTPException(status_code=400, detail="Загрузите фото, скриншот или PDF-файл чека")

    raw = await file.read(_MAX_RECEIPT_BYTES + 1)
    if not raw:
        raise HTTPException(status_code=400, detail="Файл пустой")
    if len(raw) > _MAX_RECEIPT_BYTES:
        raise HTTPException(status_code=400, detail="Файл слишком большой (максимум 10 МБ)")

    sig_kind = _has_valid_receipt_signature(raw)
    if not sig_kind:
        raise HTTPException(status_code=400, detail="Недопустимый формат файла. Загрузите PNG, JPEG, WEBP, HEIC или PDF")

    full_name, username = _client_display_name(client)
    sub = _build_subscription_info(devices)
    exp_str = sub.get("paid_until") or "—"
    dev_count = len(devices)

    caption = (
        f"🧾 <b>Новый чек на оплату</b> (Mini App)\n\n"
        f"👤 {html.escape(full_name)} ({html.escape(username)})\n"
        f"🆔 TG ID: <code>{uid}</code>\n"
        f"📱 Устройств: <b>{dev_count}</b>\n"
        f"📅 Текущий срок: <code>{html.escape(str(exp_str))}</code>"
    )

    markup = InlineKeyboardMarkup(row_width=1)
    markup.add(
        InlineKeyboardButton("✅ Подтвердить +1 месяц", callback_data=f"pay_ok|{uid}|30"),
        InlineKeyboardButton("✅ Подтвердить +3 месяца", callback_data=f"pay_ok|{uid}|90"),
        InlineKeyboardButton("❌ Отклонить", callback_data=f"pay_no|{uid}"),
    )

    try:
        bot = telebot.TeleBot(cfg.token)
        bio = io.BytesIO(raw)
        bio.name = file.filename or ("receipt.pdf" if sig_kind == "pdf" else "receipt.jpg")
        if sig_kind == "pdf":
            bot.send_document(cfg.admin_id, bio, caption=caption, reply_markup=markup, parse_mode="HTML")
        else:
            bot.send_photo(cfg.admin_id, bio, caption=caption, reply_markup=markup, parse_mode="HTML")
    except Exception as e:
        logger.error(f"Ошибка пересылки чека из Mini App (uid={uid}): {e}")
        raise HTTPException(status_code=500, detail="Не удалось отправить чек администратору") from None

    log_audit("CHECK_SENT", details=f"tg_id={uid},devices={dev_count},via=webapp")
    return {"ok": True, "msg": "Чек отправлен администратору на проверку"}


@router.get("/api/client/tickets")
async def client_get_tickets(client: dict = Depends(require_client)):
    """Возвращает историю обращений текущего пользователя."""
    uid = int(client["id"])
    all_tickets = get_tickets()
    mine = [t for t in all_tickets if t.get("tg_user_id") == uid][:5]

    result = []
    for t in mine:
        try:
            msgs = json.loads(t["messages"])
        except Exception:
            msgs = [{"sender": "user", "text": str(t.get("messages", "")), "time": t.get("created_at", "")}]
        result.append({
            "id": t["id"],
            "status": t["status"],
            "created_at": t["created_at"],
            "messages": msgs,
        })
    return {"ok": True, "tickets": result}


@router.post("/api/client/tickets")
async def client_send_ticket(payload: ClientTicketPayload, client: dict = Depends(require_client)):
    """Создаёт или дополняет открытый тикет клиента и уведомляет администратора."""
    uid = int(client["id"])
    text = (payload.text or "").strip()
    if not text:
        raise HTTPException(status_code=400, detail="Введите текст сообщения")
    if len(text) > 2000:
        raise HTTPException(status_code=400, detail="Сообщение слишком длинное (макс. 2000 символов)")

    full_name, username = _client_display_name(client)
    alias_label = username if username.startswith("@") else full_name

    open_before = any(t.get("tg_user_id") == uid for t in get_tickets(status="open"))
    ticket_id = create_ticket(uid, alias_label, text)

    try:
        bot = telebot.TeleBot(cfg.token)
        admin_markup = InlineKeyboardMarkup()
        admin_markup.add(InlineKeyboardButton("❌ Закрыть", callback_data=f"admin_close_ticket|{uid}"))
        admin_markup.add(InlineKeyboardButton("💬 Ответить (Telegram)", callback_data=f"admin_reply_ticket|{uid}"))
        header = f"🎟 <b>Тикет #{ticket_id} | {html.escape(alias_label)}</b> (<code>{uid}</code>)\n"
        bot.send_message(
            cfg.admin_id,
            f"{header}\n💬 {html.escape(text)}",
            parse_mode="HTML",
            reply_markup=admin_markup,
        )
    except Exception as e:
        logger.warning(f"Ошибка уведомления админа о тикете из Mini App (uid={uid}): {e}")

    if not open_before:
        log_audit("SUPPORT_TICKET_OPEN", details=f"tg_id={uid},via=webapp")
    return {"ok": True, "ticket_id": ticket_id}


@router.post("/api/client/tickets/close")
async def client_close_ticket(client: dict = Depends(require_client)):
    """Закрывает открытый тикет текущего клиента."""
    uid = int(client["id"])
    open_tickets = [t for t in get_tickets(status="open") if t.get("tg_user_id") == uid]
    if not open_tickets:
        return {"ok": True, "closed": False}

    for t in open_tickets:
        close_ticket(t["id"])

    try:
        bot = telebot.TeleBot(cfg.token)
        bot.send_message(
            cfg.admin_id,
            f"✅ <b>Тикет закрыт клиентом</b> (ID: <code>{uid}</code>, Mini App).",
            parse_mode="HTML",
        )
    except Exception as e:
        logger.warning(f"Не удалось уведомить админа о закрытии тикета {uid}: {e}")

    log_audit("SUPPORT_TICKET_CLOSE", details=f"tg_id={uid},closed_by=client,via=webapp")
    return {"ok": True, "closed": True}

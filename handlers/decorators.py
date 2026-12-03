"""
handlers/decorators.py — Декораторы безопасности.
admin_only, admin_only_callback, group_member_only, rate_limit.
"""

import contextlib
import time
from collections import defaultdict
from functools import wraps

import telebot

from config import cfg, logger

_rate_limits: dict = defaultdict(float)

# Кэш проверок участия в группе: {uid: (is_member, expires_ts)}
_group_member_cache: dict = {}
_GROUP_CACHE_TTL = 300  # 5 минут
_MAX_CACHE_ENTRIES = 2000


def _prune_cache(cache: dict, max_size: int = _MAX_CACHE_ENTRIES) -> None:
    """Удаляет устаревшие записи, чтобы кэши не росли бесконечно."""
    if len(cache) <= max_size:
        return
    now = time.time()
    expired = [k for k, v in cache.items() if (isinstance(v, tuple) and v[1] <= now) or (isinstance(v, float) and now - v > 3600)]
    for k in expired:
        cache.pop(k, None)
    if len(cache) > max_size:
        cache.clear()


# ─── Admin ───────────────────────────────────────────────────────────────────


def admin_only(func):
    """Пропускает обработчик только для администраторов из ADMIN_IDS или ADMIN_ID."""

    @wraps(func)
    def wrapper(message: telebot.types.Message, *args, **kwargs):
        if message.from_user.id not in cfg.admin_ids:
            return
        return func(message, *args, **kwargs)

    return wrapper


def admin_only_callback(func):
    """Пропускает callback только для администраторов из ADMIN_IDS или ADMIN_ID."""

    @wraps(func)
    def wrapper(call: telebot.types.CallbackQuery, *args, **kwargs):
        if call.from_user.id not in cfg.admin_ids:
            try:
                call.bot.answer_callback_query(call.id, "⛔ Нет доступа.", show_alert=True)
            except Exception:
                pass
            return
        return func(call, *args, **kwargs)

    return wrapper


# ─── Group member ─────────────────────────────────────────────────────────────


def group_member_only(bot: telebot.TeleBot):
    """
    Фабрика декоратора: проверяет, что пользователь состоит в закрытой группе.
    Поддерживает как Message, так и CallbackQuery.
    """

    def decorator(func):
        @wraps(func)
        def wrapper(message_or_call, *args, **kwargs):
            is_callback = hasattr(message_or_call, "data")
            if cfg.group_chat_id == 0:
                logger.warning("GROUP_CHAT_ID не задан, проверка группы пропущена.")
                return func(message_or_call, *args, **kwargs)

            uid = message_or_call.from_user.id
            if uid in cfg.admin_ids:
                return func(message_or_call, *args, **kwargs)

            now = time.time()
            cached = _group_member_cache.get(uid)
            if cached and cached[1] > now:
                is_member = cached[0]
            else:
                is_member = False
                try:
                    member = bot.get_chat_member(cfg.group_chat_id, uid)
                    if member.status in ("member", "administrator", "creator"):
                        is_member = True
                except Exception as e:
                    logger.warning(f"group_member_only: ошибка проверки uid={uid}: {e}")
                ttl = _GROUP_CACHE_TTL if is_member else 30
                _prune_cache(_group_member_cache)
                _group_member_cache[uid] = (is_member, now + ttl)

            if is_member:
                return func(message_or_call, *args, **kwargs)

            deny_text = "⛔ Доступ запрещён.\nВы не состоите в закрытой группе."
            if is_callback:
                with contextlib.suppress(Exception):
                    bot.answer_callback_query(message_or_call.id, deny_text, show_alert=True)
            else:
                with contextlib.suppress(Exception):
                    bot.reply_to(message_or_call, deny_text)

        return wrapper

    return decorator


# ─── Rate limit ──────────────────────────────────────────────────────────────


def rate_limit(seconds: int = 3):
    """Ограничивает частоту вызовов для каждого пользователя."""

    def decorator(func):
        @wraps(func)
        def wrapper(message_or_call, *args, **kwargs):
            uid = getattr(getattr(message_or_call, "from_user", None), "id", 0)
            key = f"{func.__name__}:{uid}"
            now = time.time()
            if now - _rate_limits[key] < seconds:
                if hasattr(message_or_call, "data"):
                    with contextlib.suppress(Exception):
                        message_or_call.bot.answer_callback_query(message_or_call.id)
                return
            _prune_cache(_rate_limits)
            _rate_limits[key] = now
            return func(message_or_call, *args, **kwargs)

        return wrapper

    return decorator

"""
webapp/routers/broadcast.py — Массовая рассылка сообщений пользователям бота через Telegram.
"""
import threading
import time

import telebot
from fastapi import APIRouter, Depends, HTTPException

from config import cfg, logger
from database import get_all_users, log_audit
from webapp.auth import require_admin
from webapp.schemas import BroadcastPayload

router = APIRouter(tags=["broadcast"])


@router.post("/api/broadcast")
async def broadcast_message(payload: BroadcastPayload, admin=Depends(require_admin)):
    text = payload.text.strip()
    if not text:
        raise HTTPException(status_code=400, detail="Текст рассылки не может быть пустым")

    users = get_all_users()
    tg_ids = {u["tg_user_id"] for u in users.values() if u.get("tg_user_id")}

    def _run_broadcast(recipients: set, msg_text: str):
        bot = telebot.TeleBot(cfg.token)
        for tid in recipients:
            try:
                bot.send_message(tid, msg_text)
                time.sleep(0.05)
            except Exception as e:
                logger.warning(f"Broadcast failed to {tid}: {e}")

    threading.Thread(target=_run_broadcast, args=(tg_ids, text), daemon=True).start()
    log_audit("BROADCAST", None, f"recipients={len(tg_ids)}", admin["id"])
    return {"ok": True, "msg": f"Рассылка запущена для {len(tg_ids)} пользователей"}

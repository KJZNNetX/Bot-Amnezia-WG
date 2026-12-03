"""
webapp/routers/tickets.py — Служба технической поддержки: просмотр обращений, ответы в Telegram, закрытие и удаление.
"""
import html

import telebot
from fastapi import APIRouter, Depends, HTTPException

from config import cfg, logger
from database import (
    close_ticket,
    delete_ticket,
    get_ticket,
    get_tickets,
    log_audit,
    reply_ticket,
)
from webapp.auth import require_admin
from webapp.schemas import TicketReplyPayload

router = APIRouter(tags=["tickets"])


@router.get("/api/tickets")
async def api_get_tickets(status: str = None, admin=Depends(require_admin)):
    if status and status not in ("open", "closed"):
        raise HTTPException(status_code=400, detail="Invalid ticket status")
    return get_tickets(status)


@router.post("/api/ticket/{ticket_id}/reply")
async def api_reply_ticket(ticket_id: int, payload: TicketReplyPayload, admin=Depends(require_admin)):
    text = payload.text.strip()
    if not text:
        raise HTTPException(status_code=400, detail="Empty reply text")

    ticket = get_ticket(ticket_id)
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")

    delivered = False
    try:
        bot = telebot.TeleBot(cfg.token)
        if ticket["tg_user_id"]:
            safe_text = html.escape(text)
            bot.send_message(
                ticket["tg_user_id"],
                f"📩 <b>Ответ службы поддержки:</b>\n\n{safe_text}",
                parse_mode="HTML",
            )
            delivered = True
    except Exception as e:
        logger.error(f"Failed to send ticket reply: {e}")

    reply_ticket(ticket_id, text)
    log_audit("TICKET_REPLY", None, f"ticket_id={ticket_id},delivered={delivered}", admin["id"])
    return {"ok": True, "delivered": delivered}


@router.post("/api/ticket/{ticket_id}/close")
async def api_close_ticket(ticket_id: int, admin=Depends(require_admin)):
    ticket = get_ticket(ticket_id)
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")

    try:
        bot = telebot.TeleBot(cfg.token)
        if ticket["tg_user_id"]:
            bot.send_message(
                ticket["tg_user_id"],
                "🎟️ Ваш тикет был закрыт администратором. Спасибо за обращение!",
                parse_mode="HTML",
            )
    except Exception as e:
        logger.error(f"Failed to notify ticket close: {e}")

    close_ticket(ticket_id)
    log_audit("TICKET_CLOSE", None, f"ticket_id={ticket_id}", admin["id"])
    return {"ok": True}


@router.post("/api/ticket/{ticket_id}/delete")
async def api_delete_ticket(ticket_id: int, admin=Depends(require_admin)):
    ticket = get_ticket(ticket_id)
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")
    delete_ticket(ticket_id)
    log_audit("TICKET_DELETE", None, f"ticket_id={ticket_id}", admin["id"])
    return {"ok": True}

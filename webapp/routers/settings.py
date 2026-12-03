"""
webapp/routers/settings.py — Системные настройки бота, аудит действий, экспорт CSV и резервных копий БД.
"""
import csv
import io
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import FileResponse

from config import cfg
from database import (
    get_all_users,
    get_audit_log,
    get_setting,
    log_audit,
    set_setting,
)
from vpn_engine import get_vpn_stats
from webapp.auth import require_admin

router = APIRouter(tags=["settings"])

_INT_SETTINGS_RANGES = {
    "anomaly_cpu_threshold": (1, 100),
    "anomaly_ram_threshold": (1, 100),
    "billing_warn_days": (0, 30),
    "billing_critical_days": (0, 14),
}

_STR_SETTINGS_MAXLEN = {
    "payment_bank": 100,
    "payment_details": 200,
    "payment_amount": 100,
}

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(value: object) -> str:
    """Нейтрализует CSV Formula Injection (DDE/Excel) перед записью в таблицу."""
    text = "" if value is None else str(value)
    text = text.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    if text and text[0] in _CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


@router.get("/api/settings")
async def get_settings_api(admin=Depends(require_admin)):
    return {
        "anomaly_cpu_threshold": get_setting("anomaly_cpu_threshold", str(cfg.anomaly_cpu_threshold)),
        "anomaly_ram_threshold": get_setting("anomaly_ram_threshold", str(cfg.anomaly_ram_threshold)),
        "billing_warn_days": get_setting("billing_warn_days", str(cfg.billing_warn_days)),
        "billing_critical_days": get_setting("billing_critical_days", str(cfg.billing_critical_days)),
        "payment_bank": get_setting("payment_bank", cfg.payment_bank or "Т-Банк"),
        "payment_details": get_setting("payment_details", cfg.payment_details or ""),
        "payment_amount": get_setting("payment_amount", cfg.payment_amount or "150 руб./мес."),
    }


@router.post("/api/settings")
async def save_settings_api(request: Request, admin=Depends(require_admin)):
    try:
        data = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Некорректный JSON") from None

    if not isinstance(data, dict) or not data:
        raise HTTPException(status_code=400, detail="Пустые данные настроек")

    allowed_keys = set(_INT_SETTINGS_RANGES) | set(_STR_SETTINGS_MAXLEN)
    unknown = [k for k in data if k not in allowed_keys]
    if unknown:
        raise HTTPException(status_code=400, detail=f"Недопустимые параметры настроек: {', '.join(unknown[:5])}")

    validated: dict[str, str] = {}
    for k, raw_val in data.items():
        if k in _INT_SETTINGS_RANGES:
            lo, hi = _INT_SETTINGS_RANGES[k]
            try:
                num = int(str(raw_val).strip())
            except (TypeError, ValueError):
                raise HTTPException(status_code=400, detail=f"Параметр {k} должен быть целым числом") from None
            if not (lo <= num <= hi):
                raise HTTPException(status_code=400, detail=f"Параметр {k} должен быть в диапазоне {lo}..{hi}")
            validated[k] = str(num)
        elif k in _STR_SETTINGS_MAXLEN:
            max_len = _STR_SETTINGS_MAXLEN[k]
            text = ("" if raw_val is None else str(raw_val)).strip()
            if len(text) > max_len:
                raise HTTPException(status_code=400, detail=f"Параметр {k} длиннее {max_len} символов")
            validated[k] = text

    for k, val in validated.items():
        set_setting(k, val)

    log_audit("SETTINGS_UPDATE", None, f"keys={','.join(sorted(validated.keys()))}", admin["id"])
    return {"ok": True, "msg": "Настройки сохранены"}


@router.get("/api/export/csv")
async def export_csv(admin=Depends(require_admin)):
    stats = get_vpn_stats()
    users = get_all_users()

    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=";", quoting=csv.QUOTE_MINIMAL, lineterminator="\n")
    writer.writerow(["IP", "Alias", "Server", "TG_ID", "Paid_Until", "Downloaded", "Uploaded"])

    seen_ips = set()
    for s in stats:
        ip = s["ip"]
        seen_ips.add(ip)
        db_u = users.get(ip, {})
        writer.writerow([
            _csv_safe(ip),
            _csv_safe(db_u.get("alias", "")),
            _csv_safe(s.get("server_alias", "")),
            _csv_safe(db_u.get("tg_user_id", "")),
            _csv_safe(db_u.get("paid_until", "")),
            _csv_safe(s.get("downloaded", "0")),
            _csv_safe(s.get("uploaded", "0")),
        ])

    for ip, db_u in users.items():
        if ip in seen_ips:
            continue
        writer.writerow([
            _csv_safe(ip),
            _csv_safe(db_u.get("alias", "")),
            _csv_safe(db_u.get("protocol", "")),
            _csv_safe(db_u.get("tg_user_id", "")),
            _csv_safe(db_u.get("paid_until", "")),
            "0 Б",
            "0 Б",
        ])

    log_audit("EXPORT_CSV", None, f"rows={len(seen_ips)}", admin["id"])
    csv_bytes = ("\ufeff" + buf.getvalue()).encode("utf-8")
    return Response(
        content=csv_bytes,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=users.csv"},
    )


@router.get("/api/export/backup")
async def export_backup(admin=Depends(require_admin)):
    log_audit("BACKUP", None, "database.db downloaded", admin["id"])
    return FileResponse(cfg.db_file, media_type="application/octet-stream", filename=f"database_{int(time.time())}.db")


@router.get("/api/audit")
async def audit_log(flt: str = "all", q: str = "", limit: int = 80, admin=Depends(require_admin)):
    safe_limit = max(1, min(limit, 200))
    rows = get_audit_log(safe_limit)
    _icons = {
        "SET_SPEED": "⚡", "EXTEND": "📅", "DELETE_PEER": "🗑",
        "BIND": "🔗", "UNBIND": "🔓", "RENAME": "✏️",
        "CREATE_USER": "➕", "REGENERATE_CONFIG": "🔄", "REGISTER": "📝",
        "SYNC_PEERS": "🔄", "BULK_ACTION": "📦", "BULK_MSG": "✉️",
        "TICKET_REPLY": "💬", "TICKET_CLOSE": "✅", "TICKET_DELETE": "🗑",
        "CLIENT_RENAME": "📱", "CHECK_SENT": "🧾",
        "SUPPORT_TICKET_OPEN": "🎟", "SUPPORT_TICKET_CLOSE": "✅",
        "BROADCAST": "📢", "BACKUP": "💾", "EXPORT_CSV": "📊",
        "SETTINGS_UPDATE": "⚙️", "WEBHOOK_SETUP": "🌐",
        "AUTH_LOGIN": "🔐", "AUTH_LOGOUT": "🚪", "AUTH_RATE_LIMIT": "🛡️",
        "BOT_START": "🚀", "BOT_SHUTDOWN": "🛑", "AUTO_PUNISH": "🚨",
    }
    _names = {
        "SET_SPEED": "Скорость", "EXTEND": "Продление",
        "DELETE_PEER": "Удаление", "BIND": "Привязка TG",
        "UNBIND": "Отвязка TG", "RENAME": "Переим.",
        "CREATE_USER": "Создание", "REGENERATE_CONFIG": "Перевыпуск",
        "REGISTER": "Регистрация", "SYNC_PEERS": "Синхр.",
        "BULK_ACTION": "Массовое", "BULK_MSG": "Рассылка группе",
        "TICKET_REPLY": "Ответ тикету", "TICKET_CLOSE": "Закр. тикета",
        "TICKET_DELETE": "Удал. тикета",
        "CLIENT_RENAME": "Переим. клиентом", "CHECK_SENT": "Чек оплаты",
        "SUPPORT_TICKET_OPEN": "Новый тикет", "SUPPORT_TICKET_CLOSE": "Закр. тикета",
        "BROADCAST": "Рассылка", "BACKUP": "Бэкап", "EXPORT_CSV": "Экспорт CSV",
        "SETTINGS_UPDATE": "Настройки", "WEBHOOK_SETUP": "Webhook",
        "AUTH_LOGIN": "Вход в CRM", "AUTH_LOGOUT": "Выход", "AUTH_RATE_LIMIT": "Блок входа",
        "BOT_START": "Запуск", "BOT_SHUTDOWN": "Стоп",
        "AUTO_PUNISH": "Авто-карцер",
    }
    flt_clean = flt.strip()
    if flt_clean and flt_clean != "all":
        if flt_clean == "AUTH":
            rows = [r for r in rows if str(r["action"]).startswith("AUTH_")]
        else:
            rows = [r for r in rows if r["action"] == flt_clean]

    q_clean = q.strip().lower()
    result = []
    for r in rows:
        target_ip = r["target_ip"] if r["target_ip"] is not None else ""
        details = r["details"] if r["details"] is not None else ""
        try:
            adm = r["admin_id"]
        except (IndexError, KeyError):
            adm = None

        action = r["action"]
        name = _names.get(action, action)
        if q_clean:
            hay = f"{action} {name} {target_ip} {details} {adm or ''}".lower()
            if q_clean not in hay:
                continue

        result.append({
            "ts": (r["timestamp"] or "")[:16],
            "action": action,
            "icon": _icons.get(action, "🔹"),
            "name": name,
            "ip": target_ip,
            "details": details,
            "admin_id": adm,
        })
        if len(result) >= 60:
            break
    return result

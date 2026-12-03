"""
webapp/main.py — Главная точка входа FastAPI бэкенда для Telegram Mini App.
Модульная архитектура: маршруты разделены по APIRouter в webapp/routers/.
"""
from contextlib import asynccontextmanager
import hmac
import os
import sys
import threading
import time
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
import telebot

# Добавляем корневую директорию проекта в sys.path
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from config import cfg, logger
import handlers.admin as admin_handler
import handlers.client as client_handler
from tasks import start_scheduler
from vpn_engine import auto_apply_qos

from webapp.auth import (
    check_api_rate_limit,
    get_client_ip,
    is_https_request,
    require_admin,
)

# Импорт модульных роутеров
from webapp.routers import (
    auth_router,
    broadcast_router,
    client_router,
    dashboard_router,
    servers_router,
    settings_router,
    subscribers_router,
    tickets_router,
    waiting_room_router,
)

_CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://telegram.org; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'self' https://t.me https://web.telegram.org; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

# ─── Инициализация Telegram Бота ─────────────────────────────────────────────

bot = telebot.TeleBot(cfg.token, parse_mode=None, threaded=True)
admin_handler.register(bot)
client_handler.register(bot)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    try:
        from database import init_db, log_audit
        init_db()
        start_scheduler(bot)
        auto_apply_qos()
        from vpn_engine import get_ru_metrics, get_vpn_stats
        threading.Thread(
            target=lambda: (get_vpn_stats(force=True), get_ru_metrics()),
            daemon=True,
            name="cache_prewarm",
        ).start()
        log_audit("WEBAPP_START", details="FastAPI + Webhook + Scheduler started")
        logger.info("FastAPI + Webhook + Scheduler успешно инициализированы!")
    except Exception as e:
        logger.error(f"Startup error: {e}")
    yield


app = FastAPI(title="KJZNNETx VPN WebApp", version=cfg.version, docs_url=None, redoc_url=None, lifespan=lifespan)


# Заголовки безопасности и rate-limit API
@app.middleware("http")
async def security_middleware(request: Request, call_next):
    if request.url.path.startswith("/api/"):
        ip = get_client_ip(request)
        if not check_api_rate_limit(ip):
            return JSONResponse(
                status_code=429,
                content={"detail": "Превышен лимит запросов. Повторите позже."},
            )

    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers["Content-Security-Policy"] = _CSP_HEADER
    if is_https_request(request):
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp


# Настройка CORS
cors_origins = [
    "https://t.me",
    "https://web.telegram.org",
    "http://127.0.0.1:8080",
    "http://localhost:8080",
]
if os.getenv("WEBHOOK_URL"):
    cors_origins.append(os.getenv("WEBHOOK_URL").rstrip("/"))

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Telegram-Init-Data"],
)

# Подключение модульных маршрутов
app.include_router(auth_router)
app.include_router(dashboard_router)
app.include_router(subscribers_router)
app.include_router(waiting_room_router)
app.include_router(servers_router)
app.include_router(settings_router)
app.include_router(tickets_router)
app.include_router(broadcast_router)
app.include_router(client_router)

# Статические файлы WebApp
static_dir = os.path.join(os.path.dirname(__file__), "static")
app.mount("/static", StaticFiles(directory=static_dir), name="static")


def _no_cache_html(filename: str) -> FileResponse:
    return FileResponse(
        os.path.join(static_dir, filename),
        headers={
            "Cache-Control": "no-cache, no-store, must-revalidate, max-age=0",
            "Pragma": "no-cache",
            "Expires": "0",
        },
    )


@app.get("/")
async def root():
    return _no_cache_html("index.html")


@app.get("/client")
async def client_app():
    return _no_cache_html("client.html")


@app.post("/webhook/telegram")
async def telegram_webhook(request: Request):
    secret = os.getenv("WEBHOOK_SECRET", "").strip()
    if not secret:
        logger.warning("Rejected /webhook/telegram: WEBHOOK_SECRET is not configured")
        raise HTTPException(status_code=403, detail="Webhook secret not configured")

    got = request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
    if not hmac.compare_digest(got, secret):
        raise HTTPException(status_code=403, detail="Forbidden")

    try:
        data = await request.json()
        update = telebot.types.Update.de_json(data)
        if update:
            bot.process_new_updates([update])
        return {"ok": True}
    except Exception as e:
        logger.error(f"Webhook processing error: {e}")
        return {"ok": False, "error": "Webhook processing error"}


@app.get("/api/webhook/status")
async def webhook_status(admin=Depends(require_admin)):
    try:
        info = bot.get_webhook_info()
        return {
            "ok": True,
            "url": info.url,
            "has_custom_certificate": info.has_custom_certificate,
            "pending_update_count": info.pending_update_count,
            "last_error_date": info.last_error_date,
            "last_error_message": info.last_error_message,
            "max_connections": info.max_connections,
        }
    except Exception as e:
        logger.error(f"Webhook status error: {e}")
        return {"ok": False, "error": "Не удалось получить статус webhook"}


@app.post("/api/webhook/setup")
async def webhook_setup(request: Request, admin=Depends(require_admin)):
    try:
        body = await request.json()
    except Exception:
        body = {}

    target_url = str((body or {}).get("url") or os.getenv("WEBHOOK_URL", "")).strip().rstrip("/")
    if not target_url:
        raise HTTPException(status_code=400, detail="Missing url")

    parsed = urlparse(target_url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise HTTPException(status_code=400, detail="Webhook URL must be a valid https:// address")

    try:
        from database import log_audit

        full_url = f"{target_url}/webhook/telegram"
        bot.remove_webhook()
        time.sleep(0.5)
        res = bot.set_webhook(
            url=full_url,
            max_connections=40,
            secret_token=os.getenv("WEBHOOK_SECRET") or None,
        )
        log_audit("WEBHOOK_SETUP", None, f"url={full_url}", admin["id"])
        return {"ok": res, "webhook_url": full_url}
    except Exception as e:
        logger.error(f"Webhook setup error: {e}")
        raise HTTPException(status_code=500, detail="Не удалось настроить webhook") from None


@app.get("/{path:path}")
async def catch_all(path: str):
    if path.startswith("api/") or path == "api":
        raise HTTPException(status_code=404, detail="Not Found")
    base = os.path.realpath(static_dir)
    candidate = os.path.realpath(os.path.join(base, path))
    if os.path.commonpath([base, candidate]) == base and os.path.isfile(candidate):
        return FileResponse(candidate)
    return _no_cache_html("index.html")

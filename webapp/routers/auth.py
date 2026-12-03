"""
webapp/routers/auth.py — Вход в веб-панель по API-ключу (HttpOnly сессия), выход и проверка статуса.
"""
import hmac

from fastapi import APIRouter, HTTPException, Request, Response

from config import cfg, logger
from database import log_audit
from webapp.auth import (
    SESSION_COOKIE_NAME,
    SESSION_TTL_SECONDS,
    check_auth_rate_limit,
    clear_auth_failures,
    create_session_token,
    get_client_ip,
    is_https_request,
    record_auth_failure,
    try_get_authenticated_admin,
)
from webapp.schemas import LoginPayload

router = APIRouter(tags=["auth"])


@router.get("/api/auth/status")
async def auth_status(request: Request):
    """Возвращает статус текущей сессии администратора."""
    admin = try_get_authenticated_admin(request)
    if not admin:
        return {"authenticated": False}
    return {
        "authenticated": True,
        "admin_id": admin["id"],
        "auth_type": admin["auth_type"],
        "first_name": admin.get("first_name", "Admin"),
    }


@router.post("/api/auth/login")
async def auth_login(payload: LoginPayload, request: Request, response: Response):
    """Обменивает ADMIN_API_KEY на подписанную HttpOnly cookie-сессию."""
    ip = get_client_ip(request)
    check_auth_rate_limit(ip)

    key = payload.api_key.strip()
    if not cfg.admin_api_key or not hmac.compare_digest(key, cfg.admin_api_key):
        record_auth_failure(ip)
        logger.warning(f"Failed WebApp login attempt from {ip}")
        raise HTTPException(status_code=401, detail="Неверный ключ доступа")

    clear_auth_failures(ip)
    token = create_session_token(cfg.admin_id)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=is_https_request(request),
        path="/",
    )
    log_audit("AUTH_LOGIN", None, f"ip={ip}", cfg.admin_id)
    return {
        "ok": True,
        "admin_id": cfg.admin_id,
        "auth_type": "session",
    }


@router.post("/api/auth/logout")
async def auth_logout(request: Request, response: Response):
    """Завершает веб-сессию и очищает cookie."""
    admin = try_get_authenticated_admin(request)
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    if admin:
        log_audit("AUTH_LOGOUT", None, f"ip={get_client_ip(request)}", admin["id"])
    return {"ok": True}

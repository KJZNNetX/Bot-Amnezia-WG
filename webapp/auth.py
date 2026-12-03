"""
webapp/auth.py — Аутентификация (Telegram initData, HttpOnly сессии, X-API-Key, require_client) и rate limiting.
"""
import base64
import hashlib
import hmac
import ipaddress
import json
import secrets
import threading
import time
from collections import deque
from urllib.parse import parse_qsl, unquote

from fastapi import HTTPException, Request

from config import cfg, logger
from database import log_audit

SESSION_COOKIE_NAME = "vpn_session"
SESSION_TTL_SECONDS = 7 * 86400

AUTH_MAX_FAILURES = 5
AUTH_WINDOW_SEC = 60
AUTH_LOCKOUT_SEC = 120
API_MAX_REQUESTS = 180
API_WINDOW_SEC = 60

_rate_lock = threading.Lock()
_auth_failures: dict[str, deque[float]] = {}
_auth_blocked_until: dict[str, float] = {}
_api_requests: dict[str, deque[float]] = {}


def reset_rate_limits() -> None:
    """Сбрасывает счётчики rate limiting (для тестов)."""
    with _rate_lock:
        _auth_failures.clear()
        _auth_blocked_until.clear()
        _api_requests.clear()


def get_client_ip(request: Request) -> str:
    """Безопасно определяет IP клиента (учитывая локальный прокси cloudflared)."""
    peer = request.client.host if request.client else "unknown"
    if peer in ("127.0.0.1", "::1", "localhost", "testclient"):
        for hdr in ("CF-Connecting-IP", "X-Real-IP", "X-Forwarded-For"):
            raw = request.headers.get(hdr, "").strip()
            if raw:
                candidate = raw.split(",")[0].strip()
                try:
                    ipaddress.ip_address(candidate)
                    return candidate
                except ValueError:
                    continue
    return peer


def check_auth_rate_limit(ip: str) -> None:
    """Блокирует IP при превышении числа неудачных попыток входа."""
    now = time.time()
    with _rate_lock:
        blocked_until = _auth_blocked_until.get(ip, 0.0)
        if now < blocked_until:
            retry = int(blocked_until - now) + 1
            raise HTTPException(
                status_code=429,
                detail=f"Слишком много неудачных попыток входа. Повторите через {retry} сек.",
            )


def record_auth_failure(ip: str) -> None:
    """Фиксирует неудачную попытку входа и при необходимости блокирует IP."""
    now = time.time()
    trigger_audit = False
    with _rate_lock:
        dq = _auth_failures.setdefault(ip, deque())
        while dq and now - dq[0] > AUTH_WINDOW_SEC:
            dq.popleft()
        dq.append(now)
        if len(dq) >= AUTH_MAX_FAILURES:
            _auth_blocked_until[ip] = now + AUTH_LOCKOUT_SEC
            dq.clear()
            trigger_audit = True
    if trigger_audit:
        logger.warning(f"Auth brute-force lockout for IP {ip} ({AUTH_LOCKOUT_SEC}s)")
        log_audit("AUTH_RATE_LIMIT", None, f"ip={ip},lockout={AUTH_LOCKOUT_SEC}s", None)


def clear_auth_failures(ip: str) -> None:
    """Очищает историю неудачных попыток после успешного входа."""
    with _rate_lock:
        _auth_failures.pop(ip, None)
        _auth_blocked_until.pop(ip, None)


def check_api_rate_limit(ip: str) -> bool:
    """Ограничивает общую частоту API-запросов с одного IP."""
    now = time.time()
    with _rate_lock:
        dq = _api_requests.setdefault(ip, deque())
        while dq and now - dq[0] > API_WINDOW_SEC:
            dq.popleft()
        if len(dq) >= API_MAX_REQUESTS:
            return False
        dq.append(now)
        return True


def is_https_request(request: Request) -> bool:
    """Определяет, пришёл ли запрос по HTTPS (напрямую или через прокси)."""
    return (
        request.url.scheme == "https"
        or request.headers.get("X-Forwarded-Proto", "").lower() == "https"
    )


def _session_secret() -> bytes:
    """Вычисляет ключ подписи сессионных cookie из секретов окружения."""
    material = f"vpn_session_v1:{cfg.admin_api_key}:{cfg.token}".encode()
    return hashlib.sha256(material).digest()


def create_session_token(admin_id: int, ttl_seconds: int = SESSION_TTL_SECONDS) -> str:
    """Создаёт подписанный токен сессии для HttpOnly cookie."""
    payload = {
        "aid": int(admin_id),
        "exp": int(time.time()) + ttl_seconds,
        "n": secrets.token_hex(8),
    }
    raw = json.dumps(payload, separators=(",", ":")).encode()
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(_session_secret(), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def verify_session_token(token: str) -> dict | None:
    """Проверяет подпись и срок действия токена сессии из cookie."""
    if not token or "." not in token:
        return None
    try:
        b64, sig = token.split(".", 1)
        expected = hmac.new(_session_secret(), b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        padded = b64 + "=" * (-len(b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        if int(payload.get("exp", 0)) <= int(time.time()):
            return None
        admin_id = int(payload.get("aid", 0))
        if admin_id not in cfg.admin_ids:
            return None
        return {"id": admin_id, "auth_type": "session", "first_name": "Web Admin"}
    except Exception:
        return None


def _verify_init_data(init_data: str) -> dict:
    """Проверяет Telegram initData по HMAC-SHA256."""
    try:
        params = dict(parse_qsl(init_data, strict_parsing=True))
        check_hash = params.pop("hash", None)
        if not check_hash:
            raise ValueError("No hash")

        data_check = "\n".join(f"{k}={v}" for k, v in sorted(params.items()))
        secret = hmac.new(b"WebAppData", cfg.token.encode(), hashlib.sha256).digest()
        calc_hash = hmac.new(secret, data_check.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(calc_hash, check_hash):
            raise ValueError("Invalid hash")

        now = time.time()
        auth_date = int(params.get("auth_date", 0))
        if auth_date <= 0 or now - auth_date > 86400 or auth_date - now > 60:
            raise ValueError("Expired")

        user = json.loads(unquote(params.get("user", "{}")))
        if not isinstance(user, dict) or not str(user.get("id", "")).lstrip("-").isdigit():
            raise ValueError("Invalid user")
        return user
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Unauthorized: {e}") from e


def try_get_authenticated_admin(request: Request) -> dict | None:
    """Возвращает данные авторизованного администратора без генерации ошибки."""
    init_data = request.headers.get("X-Telegram-Init-Data", "").strip()
    if init_data and init_data != "dev_mode":
        try:
            user = _verify_init_data(init_data)
            uid = int(user.get("id", 0))
            if uid in cfg.admin_ids:
                return {
                    "id": uid,
                    "auth_type": "telegram",
                    "first_name": user.get("first_name", "Admin"),
                }
        except Exception:
            pass

    api_key = request.headers.get("X-API-Key", "").strip()
    if api_key and cfg.admin_api_key and hmac.compare_digest(api_key, cfg.admin_api_key):
        return {"id": cfg.admin_id, "auth_type": "api_key", "first_name": "API Admin"}

    session_cookie = request.cookies.get(SESSION_COOKIE_NAME, "")
    if session_cookie:
        sess = verify_session_token(session_cookie)
        if sess:
            return sess

    return None


async def require_admin(request: Request) -> dict:
    """Dependency: проверяет Telegram initData, HttpOnly сессию или заголовок X-API-Key."""
    ip = get_client_ip(request)
    check_auth_rate_limit(ip)

    init_data = request.headers.get("X-Telegram-Init-Data", "").strip()
    if init_data:
        if init_data == "dev_mode":
            record_auth_failure(ip)
            raise HTTPException(status_code=401, detail="dev_mode authentication is disabled in production")
        try:
            user = _verify_init_data(init_data)
        except HTTPException:
            record_auth_failure(ip)
            logger.warning(f"Auth error from {ip}")
            raise
        uid = int(user.get("id", 0))
        if uid not in cfg.admin_ids:
            record_auth_failure(ip)
            logger.warning(f"Access denied: user {uid} is not in admin_ids {cfg.admin_ids}")
            raise HTTPException(status_code=403, detail="Forbidden: Admin access required")
        clear_auth_failures(ip)
        return {
            "id": uid,
            "auth_type": "telegram",
            "first_name": user.get("first_name", "Admin"),
        }

    api_key = request.headers.get("X-API-Key", "").strip()
    if api_key:
        if cfg.admin_api_key and hmac.compare_digest(api_key, cfg.admin_api_key):
            clear_auth_failures(ip)
            return {"id": cfg.admin_id, "auth_type": "api_key", "first_name": "API Admin"}
        record_auth_failure(ip)
        logger.warning(f"Invalid X-API-Key attempt from {ip}")
        raise HTTPException(status_code=401, detail="Invalid API key")

    session_cookie = request.cookies.get(SESSION_COOKIE_NAME, "")
    if session_cookie:
        sess = verify_session_token(session_cookie)
        if sess:
            clear_auth_failures(ip)
            return sess
        record_auth_failure(ip)
        raise HTTPException(status_code=401, detail="Session expired or invalid")

    raise HTTPException(status_code=401, detail="Missing authorization")


async def require_client(request: Request) -> dict:
    """Dependency: проверяет валидную подпись Telegram WebApp initData для любого клиента."""
    ip = get_client_ip(request)
    check_auth_rate_limit(ip)

    init_data = request.headers.get("X-Telegram-Init-Data", "").strip()
    if not init_data:
        raise HTTPException(status_code=401, detail="Missing X-Telegram-Init-Data")
    if init_data == "dev_mode":
        record_auth_failure(ip)
        raise HTTPException(status_code=401, detail="dev_mode authentication is disabled in production")

    try:
        user = _verify_init_data(init_data)
    except HTTPException:
        record_auth_failure(ip)
        raise

    if not user or not str(user.get("id", "")).isdigit():
        record_auth_failure(ip)
        raise HTTPException(status_code=401, detail="Invalid Telegram user payload")
    clear_auth_failures(ip)
    return user

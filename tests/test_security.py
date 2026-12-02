import os
import pytest
from fastapi.testclient import TestClient

import webapp.main as app_module
from webapp.utils import _server_tag

client = TestClient(app_module.app, raise_server_exceptions=False)


def test_path_traversal_blocked():
    """Проверка защиты от чтения файлов за пределами static/."""
    for path in ("/%2e%2e/%2e%2e/.env", "/../../.env", "/%2e%2e/.env"):
        response = client.get(path)
        assert "BOT_TOKEN" not in response.text
        assert response.headers.get("content-type", "").startswith("text/html")


def test_api_404_not_found():
    """Проверка, что несуществующие /api пути отдают 404, а не HTML."""
    response = client.get("/api/nonexistent_route")
    assert response.status_code == 404
    assert response.json() == {"detail": "Not Found"}


def test_webhook_requires_secret():
    """Проверка аутентификации Telegram Webhook."""
    # Без секрета
    r_no_header = client.post("/webhook/telegram", json={"update_id": 1})
    assert r_no_header.status_code == 403

    # С неверным секретом
    r_wrong = client.post(
        "/webhook/telegram",
        json={"update_id": 1},
        headers={"X-Telegram-Bot-Api-Secret-Token": "invalid_secret"}
    )
    assert r_wrong.status_code == 403

    # С корректным секретом
    secret = os.environ.get("WEBHOOK_SECRET")
    r_valid = client.post(
        "/webhook/telegram",
        json={"update_id": 1},
        headers={"X-Telegram-Bot-Api-Secret-Token": secret}
    )
    assert r_valid.status_code == 200


def test_api_requires_auth():
    """Проверка, что API требует авторизации."""
    from config import cfg

    # Запрос без авторизации
    r = client.get("/api/settings")
    assert r.status_code in (401, 403)

    # Запрос с неверным ключом
    r_bad = client.get("/api/settings", headers={"X-API-Key": "wrong_key"})
    assert r_bad.status_code in (401, 403)

    # Запрос с верным X-API-Key
    r_auth = client.get("/api/settings", headers={"X-API-Key": cfg.admin_api_key})
    assert r_auth.status_code == 200


def test_server_tag_isolation():
    """Проверка, что 'RU Server' не превращается в 'SE' из-за подстроки в SERVER."""
    assert _server_tag("🇷🇺 RU Server (Main)") == "RU"
    assert _server_tag("🇸🇪 SE Exit-Node") == "SE"
    assert _server_tag("🇩🇪 DE Server") == "DE"
    assert _server_tag("🇳🇱 NL Gateway") == "NL"


def _make_signed_init_data(user_id: int, username: str = "testuser", first_name: str = "Test") -> str:
    """Генерирует валидный Telegram WebApp initData с подписью HMAC-SHA256."""
    import hashlib
    import hmac
    import json
    import time
    from urllib.parse import urlencode
    from config import cfg

    params = {
        "auth_date": str(int(time.time())),
        "user": json.dumps({"id": user_id, "username": username, "first_name": first_name}),
    }
    data_check = "\n".join(f"{k}={v}" for k, v in sorted(params.items()))
    secret = hmac.new(b"WebAppData", cfg.token.encode(), hashlib.sha256).digest()
    params["hash"] = hmac.new(secret, data_check.encode(), hashlib.sha256).hexdigest()
    return urlencode(params)


def test_client_webapp_routes_and_auth():
    """Проверка клиентского WebApp (/client), CSS-темы и защиты /api/client/*."""
    r_html = client.get("/client")
    assert r_html.status_code == 200
    assert "Личный кабинет" in r_html.text

    r_theme = client.get("/static/theme.css")
    assert r_theme.status_code == 200

    # Без авторизации и в dev_mode должен быть 401
    assert client.get("/api/client/profile").status_code == 401
    assert client.get("/api/client/profile", headers={"X-Telegram-Init-Data": "dev_mode"}).status_code == 401

    # С валидной подписью клиента доступ к своему профилю работает, но админка запрещена (403)
    signed = _make_signed_init_data(user_id=999888777)
    r_prof = client.get("/api/client/profile", headers={"X-Telegram-Init-Data": signed})
    assert r_prof.status_code == 200
    body = r_prof.json()
    assert body["ok"] is True
    assert "devices" in body
    assert "subscription" in body

    # Попытка переименовать чужой IP отклоняется с 403
    r_rename = client.post(
        "/api/client/device/rename",
        json={"ip": "10.8.1.99", "alias": "Hack"},
        headers={"X-Telegram-Init-Data": signed},
    )
    assert r_rename.status_code == 403

    # Клиент не может открыть админские эндпоинты
    r_adm = client.get("/api/settings", headers={"X-Telegram-Init-Data": signed})
    assert r_adm.status_code == 403

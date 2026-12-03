import hashlib
import hmac
import json
import os
import time
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient

import webapp.main as app_module
from config import cfg
from database import delete_user, update_user_field
from webapp.auth import reset_rate_limits
from webapp.utils import _server_tag

client = TestClient(app_module.app, raise_server_exceptions=False)


@pytest.fixture(autouse=True)
def _clean_rate_limits():
    reset_rate_limits()
    yield
    reset_rate_limits()


def _make_signed_init_data(user_id: int, username: str = "testuser", first_name: str = "Test") -> str:
    """Генерирует валидный Telegram WebApp initData с подписью HMAC-SHA256."""
    params = {
        "auth_date": str(int(time.time())),
        "user": json.dumps({"id": user_id, "username": username, "first_name": first_name}),
    }
    data_check = "\n".join(f"{k}={v}" for k, v in sorted(params.items()))
    secret = hmac.new(b"WebAppData", cfg.token.encode(), hashlib.sha256).digest()
    params["hash"] = hmac.new(secret, data_check.encode(), hashlib.sha256).hexdigest()
    return urlencode(params)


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


def test_security_headers_present():
    """Проверка обязательных заголовков безопасности и CSP."""
    r = client.get("/")
    assert r.status_code == 200
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert r.headers.get("Referrer-Policy") == "no-referrer"
    assert r.headers.get("Permissions-Policy") == "camera=(), microphone=(), geolocation=()"
    csp = r.headers.get("Content-Security-Policy", "")
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'self' https://t.me https://web.telegram.org" in csp
    assert "object-src 'none'" in csp


def test_webhook_requires_secret(monkeypatch):
    """Проверка аутентификации Telegram Webhook (включая fail-closed при пустом секрете)."""
    r_no_header = client.post("/webhook/telegram", json={"update_id": 1})
    assert r_no_header.status_code == 403

    r_wrong = client.post(
        "/webhook/telegram",
        json={"update_id": 1},
        headers={"X-Telegram-Bot-Api-Secret-Token": "invalid_secret"},
    )
    assert r_wrong.status_code == 403

    secret = os.environ.get("WEBHOOK_SECRET")
    r_valid = client.post(
        "/webhook/telegram",
        json={"update_id": 1},
        headers={"X-Telegram-Bot-Api-Secret-Token": secret},
    )
    assert r_valid.status_code == 200

    monkeypatch.setenv("WEBHOOK_SECRET", "")
    r_empty_secret = client.post("/webhook/telegram", json={"update_id": 1})
    assert r_empty_secret.status_code == 403


def test_api_requires_auth_and_rejects_query_key():
    """Проверка, что API требует авторизации и НЕ принимает api_key в URL query string."""
    r = client.get("/api/settings")
    assert r.status_code in (401, 403)

    r_bad = client.get("/api/settings", headers={"X-API-Key": "wrong_key"})
    assert r_bad.status_code in (401, 403)

    r_query = client.get(f"/api/settings?api_key={cfg.admin_api_key}")
    assert r_query.status_code == 401

    r_auth = client.get("/api/settings", headers={"X-API-Key": cfg.admin_api_key})
    assert r_auth.status_code == 200


def test_session_cookie_login_and_logout():
    """Проверка входа через HttpOnly cookie-сессию и выхода."""
    local_client = TestClient(app_module.app, raise_server_exceptions=False)

    st_before = local_client.get("/api/auth/status")
    assert st_before.status_code == 200
    assert st_before.json()["authenticated"] is False

    bad_login = local_client.post("/api/auth/login", json={"api_key": "bad_key"})
    assert bad_login.status_code == 401

    ok_login = local_client.post("/api/auth/login", json={"api_key": cfg.admin_api_key})
    assert ok_login.status_code == 200
    assert "vpn_session=" in ok_login.headers.get("set-cookie", "")
    assert "HttpOnly" in ok_login.headers.get("set-cookie", "")

    st_after = local_client.get("/api/auth/status")
    assert st_after.status_code == 200
    assert st_after.json()["authenticated"] is True
    assert st_after.json()["auth_type"] == "session"

    r_settings = local_client.get("/api/settings")
    assert r_settings.status_code == 200

    r_logout = local_client.post("/api/auth/logout")
    assert r_logout.status_code == 200
    assert local_client.get("/api/settings").status_code == 401


def test_auth_rate_limit_lockout():
    """Проверка блокировки при брутфорсе авторизации."""
    for _ in range(5):
        r = client.post("/api/auth/login", json={"api_key": "wrong"})
        assert r.status_code == 401

    r_locked = client.post("/api/auth/login", json={"api_key": cfg.admin_api_key})
    assert r_locked.status_code == 429


def test_webhook_setup_rejects_non_https():
    """Проверка валидации URL при настройке webhook."""
    headers = {"X-API-Key": cfg.admin_api_key}
    r = client.post("/api/webhook/setup", json={"url": "http://insecure.example.com"}, headers=headers)
    assert r.status_code == 400


def test_settings_whitelist_and_validation():
    """Проверка whitelist и диапазонов в POST /api/settings."""
    headers = {"X-API-Key": cfg.admin_api_key}

    r_unknown = client.post("/api/settings", json={"evil_key": "123"}, headers=headers)
    assert r_unknown.status_code == 400

    r_bad_range = client.post("/api/settings", json={"anomaly_cpu_threshold": 999}, headers=headers)
    assert r_bad_range.status_code == 400

    r_ok = client.post(
        "/api/settings",
        json={"anomaly_cpu_threshold": 88, "payment_bank": "Т-Банк"},
        headers=headers,
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["ok"] is True


def test_csv_export_formula_injection_mitigated(monkeypatch):
    """Проверка защиты от CSV Formula Injection в /api/export/csv."""
    headers = {"X-API-Key": cfg.admin_api_key}
    test_ip = "10.8.0.250"
    update_user_field(test_ip, "alias", "=cmd|'/C calc'!A0")
    monkeypatch.setattr("webapp.routers.settings.get_vpn_stats", lambda: [])
    try:
        r = client.get("/api/export/csv", headers=headers)
        assert r.status_code == 200
        assert "'=cmd|'/C calc'!A0" in r.text
    finally:
        delete_user(test_ip)


def test_ip_validation_on_user_endpoints():
    """Проверка валидации IP на всех эндпоинтах /api/user/{ip}/*."""
    headers = {"X-API-Key": cfg.admin_api_key}
    assert client.get("/api/user/999.999.999.999/config", headers=headers).status_code == 400
    assert client.post("/api/user/192.168.1.10/config/regenerate", headers=headers).status_code == 400
    assert client.post("/api/user/192.168.1.10/speed", json={"speed": "50"}, headers=headers).status_code == 400


def test_server_tag_isolation():
    """Проверка, что теги нод не путаются из-за подстроки в SERVER."""
    assert _server_tag("🇩🇪 DE Server (Main)") == "DE"
    assert _server_tag("🇳🇱 NL Exit-Node") == "NL"
    assert _server_tag("🇫🇮 FI Gateway") == "FI"
    assert _server_tag("🇺🇸 US Server") == "US"


def test_client_webapp_routes_and_auth():
    """Проверка клиентского WebApp (/client), CSS-темы и защиты /api/client/*."""
    r_html = client.get("/client")
    assert r_html.status_code == 200
    assert "Личный кабинет" in r_html.text

    r_theme = client.get("/static/theme.css")
    assert r_theme.status_code == 200

    assert client.get("/api/client/profile").status_code == 401
    assert client.get("/api/client/profile", headers={"X-Telegram-Init-Data": "dev_mode"}).status_code == 401

    signed = _make_signed_init_data(user_id=999888777)
    r_prof = client.get("/api/client/profile", headers={"X-Telegram-Init-Data": signed})
    assert r_prof.status_code == 200
    body = r_prof.json()
    assert body["ok"] is True
    assert "devices" in body
    assert "subscription" in body

    r_bad_ip = client.post(
        "/api/client/device/rename",
        json={"ip": "192.168.1.50", "alias": "BadIP"},
        headers={"X-Telegram-Init-Data": signed},
    )
    assert r_bad_ip.status_code == 400

    r_rename = client.post(
        "/api/client/device/rename",
        json={"ip": "10.8.1.99", "alias": "Hack"},
        headers={"X-Telegram-Init-Data": signed},
    )
    assert r_rename.status_code == 403

    r_adm = client.get("/api/settings", headers={"X-Telegram-Init-Data": signed})
    assert r_adm.status_code == 403


def test_client_receipt_rejects_spoofed_magic_bytes():
    """Проверка защиты /api/client/receipt от подмены Content-Type."""
    test_ip = "10.8.0.242"
    uid = 888777666
    update_user_field(test_ip, "tg_user_id", uid)
    signed = _make_signed_init_data(user_id=uid)
    try:
        r = client.post(
            "/api/client/receipt",
            files={"file": ("fake.png", b"<script>alert(1)</script>", "image/png")},
            headers={"X-Telegram-Init-Data": signed},
        )
        assert r.status_code == 400
    finally:
        delete_user(test_ip)


def test_qos_node_resolution_and_iface_validation(monkeypatch):
    """QoS не должен откатываться на первую ноду при промахе и должен отклонять опасные имена интерфейсов."""
    from vpn import qos

    nodes = [
        {"alias": "🇩🇪 DE Server 1", "host": "local", "port": 22, "user": "root", "name": "amnezia-awg2", "iface": "awg0"},
        {"alias": "🇳🇱 NL Gateway", "host": "10.0.0.2", "port": 2222, "user": "vpn_remote", "name": "amnezia-awg2", "iface": "awg0"},
    ]
    monkeypatch.setattr(type(cfg), "vpn_containers", property(lambda self: nodes))
    resolved = qos._resolve_target_node("🇳🇱 NL Gateway")
    assert resolved is not None and resolved["alias"] == "🇳🇱 NL Gateway"
    assert qos._resolve_target_node("US") is None

    bad_nodes = [{"alias": "Node 1", "host": "local", "port": 22, "user": "root", "name": "c", "iface": "awg0;id"}]
    monkeypatch.setattr(type(cfg), "vpn_containers", property(lambda self: bad_nodes))
    assert qos.apply_limit("10.8.0.50", "50", "Node 1") is False


def test_bot_backup_blocks_unencrypted_db_when_key_missing(monkeypatch):
    """Без BACKUP_ENCRYPTION_KEY бот не должен отправлять открытые .db в Telegram."""
    import tasks

    monkeypatch.delenv("BACKUP_ENCRYPTION_KEY", raising=False)
    monkeypatch.setattr(tasks, "cfg", type("CfgProxy", (), {"db_file": cfg.db_file, "metrics_file": cfg.metrics_file, "backup_encryption_key": ""})())

    sent_docs = []
    sent_msgs = []

    class DummyBot:
        def send_document(self, chat_id, doc, **kwargs):
            sent_docs.append(getattr(doc, "name", ""))

        def send_message(self, chat_id, text, **kwargs):
            sent_msgs.append(text)

    tasks.send_backup_archive(DummyBot(), 123, "Test")
    assert any("BACKUP_ENCRYPTION_KEY" in m for m in sent_msgs)
    assert not any(name.endswith(".db") for name in sent_docs)


def test_client_bot_rename_idor_blocked(monkeypatch):
    """Telegram callback переименования должен отклонять чужой VPN IP (IDOR)."""
    import handlers.client as client_mod
    import handlers.decorators as decorators

    attacker_id = 999000111
    monkeypatch.setitem(decorators._group_member_cache, attacker_id, (True, time.time() + 60))
    owner_ip = "10.8.0.243"
    update_user_field(owner_ip, "tg_user_id", 777111222)
    update_user_field(owner_ip, "client_alias", "OriginalName")

    captured = {}

    class DummyBot:
        def callback_query_handler(self, func=None, **kwargs):
            def deco(fn):
                captured[fn.__name__] = fn
                return fn
            return deco

        def message_handler(self, *args, **kwargs):
            return lambda fn: fn

        def answer_callback_query(self, cid, text=None, show_alert=False):
            captured["last_alert"] = (text, show_alert)

        def send_message(self, *args, **kwargs):
            captured["asked"] = True

    try:
        client_mod.register(DummyBot())
        fake_call = type("Call", (), {
            "id": "cb1",
            "data": f"client_rename_do|{owner_ip}",
            "from_user": type("User", (), {"id": attacker_id, "username": "attacker", "first_name": "Atk"})(),
            "message": type("Msg", (), {"chat": type("Chat", (), {"id": attacker_id})(), "message_id": 1})(),
        })()
        captured["cb_rename_do"](fake_call)
        assert "asked" not in captured
        assert captured.get("last_alert", (None, False))[1] is True
    finally:
        delete_user(owner_ip)


def test_bot_version_and_developer_info():
    """Проверка версии 1.1.0 и информации о разработчике в боте."""
    import handlers.client as client_mod

    assert cfg.version == "1.1.0"
    assert cfg.developer_name
    assert cfg.developer_url.startswith("https://")
    about = client_mod._about_text()
    assert "v1.1.0" in about
    assert cfg.developer_name in about
    assert cfg.developer_url in about


def test_node_agent_allowlists_and_validation():
    """mTLS Node-Agent должен отклонять неразрешённые контейнеры, интерфейсы, ключи и команды."""
    from agent import node_agent

    code, resp = node_agent.handle_vpn_op({"op": "show_all_dump", "container": "evil;rm -rf /"})
    assert code == 403 and resp["ok"] is False

    code, resp = node_agent.handle_vpn_op({"op": "show_dump", "container": "amnezia-awg2", "iface": "awg0;id"})
    assert code == 400 and resp["ok"] is False

    code, resp = node_agent.handle_vpn_op({"op": "show_dump", "container": "amnezia-awg2", "wg_cmd": "bash"})
    assert code == 400 and resp["ok"] is False

    code, resp = node_agent.handle_vpn_op({
        "op": "remove_peer", "container": "amnezia-awg2", "iface": "awg0", "pubkey": "not_a_key;id"
    })
    assert code == 400 and resp["ok"] is False

    code, resp = node_agent.handle_vpn_op({
        "op": "tc_apply", "container": "amnezia-awg2", "iface": "awg0", "ip": "192.168.1.5", "speed": "50"
    })
    assert code == 400 and resp["ok"] is False

    code, resp = node_agent.handle_vpn_op({
        "op": "tc_apply", "container": "amnezia-awg2", "iface": "awg0", "ip": "10.8.1.5", "speed": "999;id"
    })
    assert code == 400 and resp["ok"] is False

    code, resp = node_agent.handle_vpn_op({"op": "exec_shell", "container": "amnezia-awg2"})
    assert code == 400 and resp["ok"] is False

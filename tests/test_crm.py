import os

import pytest
from fastapi.testclient import TestClient

import webapp.main as app_module
from config import cfg
from database import create_ticket, delete_ticket, delete_user, update_user_field
from webapp.auth import reset_rate_limits

client = TestClient(app_module.app, raise_server_exceptions=False)
HEADERS = {"X-API-Key": cfg.admin_api_key}


@pytest.fixture(autouse=True)
def _clean_limits():
    reset_rate_limits()
    yield
    reset_rate_limits()


def test_users_list_includes_paid_until_and_lifetime(monkeypatch):
    """Проверка, что /api/users отдаёт paid_until и корректный статус Бессрочно."""
    test_ip = "10.8.0.241"
    update_user_field(test_ip, "alias", "Lifetime User")
    update_user_field(test_ip, "paid_until", "2099-12-31 23:59:59")

    async def _empty_stats():
        return []

    monkeypatch.setattr("webapp.routers.subscribers._async_vpn_stats", _empty_stats)
    try:
        r = client.get("/api/users", headers=HEADERS)
        assert r.status_code == 200
        item = next((u for u in r.json() if u["ip"] == test_ip), None)
        assert item is not None
        assert item["paid_until"] == "2099-12-31 23:59:59"
        assert "Бессрочно" in item["paid_display"]
    finally:
        delete_user(test_ip)


def test_audit_log_returns_admin_id_and_filters():
    """Проверка фильтрации и наличия admin_id в журнале аудита."""
    r_login = client.post("/api/auth/login", json={"api_key": cfg.admin_api_key})
    assert r_login.status_code == 200

    r_audit = client.get("/api/audit?flt=AUTH", headers=HEADERS)
    assert r_audit.status_code == 200
    rows = r_audit.json()
    assert any(row["action"] == "AUTH_LOGIN" and row["admin_id"] == cfg.admin_id for row in rows)


def test_ticket_reply_escapes_html(monkeypatch):
    """Проверка экранирования HTML при ответе на тикет в Telegram."""
    sent_payloads = []

    class _DummyBot:
        def __init__(self, *_args, **_kwargs):
            pass

        def send_message(self, chat_id, text, parse_mode=None):
            sent_payloads.append((chat_id, text, parse_mode))

    monkeypatch.setattr("webapp.routers.tickets.telebot.TeleBot", _DummyBot)
    tid = create_ticket(987654321, "XSS Tester", "Help me")
    try:
        r = client.post(
            f"/api/ticket/{tid}/reply",
            json={"text": "<script>alert(1)</script> & ok"},
            headers=HEADERS,
        )
        assert r.status_code == 200
        assert r.json()["delivered"] is True
        assert len(sent_payloads) == 1
        assert "&lt;script&gt;alert(1)&lt;/script&gt; &amp; ok" in sent_payloads[0][1]
    finally:
        delete_ticket(tid)


def test_frontend_redesign_preserved_and_auth_hardened():
    """Проверка сохранения редизайна (включая кнопку 'Скоро') и усиления безопасности в index.html."""
    html_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "webapp",
        "static",
        "index.html",
    )
    with open(html_path, encoding="utf-8") as f:
        html = f.read()

    # Сохранены элементы редизайна и заглушка 'Скоро'
    assert "/static/theme.css" in html
    assert "Функция создания абонентов в панели находится в разработке" in html
    assert "KJZNNETx Network Control" in html

    # Безопасность авторизации и XSS
    assert "localStorage.setItem('vpn_api_key'" not in html
    assert "submitApiKeyLogin" in html
    assert "bootstrapAuth" in html
    assert "escapeHtml(m.text)" in html
    assert "escapeHtml(a.details)" in html
    assert "escapeHtml(u.alias || u.ip)" in html

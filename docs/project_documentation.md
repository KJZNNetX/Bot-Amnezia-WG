# Техническая документация KJZNNETx VPN Control Plane (v2.1.0 — Pure Go)

## 1. Архитектура системы

Платформа состоит из двух статически скомпилированных Go-бинарников (`CGO_ENABLED=0`) без внешних рантайм-зависимостей:

1. **`bin/vpn-control` (`cmd/vpn-control`)** — единый управляющий контроллер:
   - `vpn-control serve`: HTTP-сервер Admin CRM (`/`) и Client Mini App (`/client`) на `127.0.0.1:8080` со вшитой статикой (`//go:embed`), Gzip-сжатием, `GET /health`, SSE-потоком `/api/events`, приёмом Telegram Webhook (`/webhook/telegram`), планировщиком задач (метрики, биллинг, GPG-бэкапы) и чистым Go-рендерером 24ч PNG-графиков (`internal/charts`).
   - `vpn-control bot`: легковесный мониторинг самовосстановления вебхука Telegram (или режим long-polling при отсутствии `WEBHOOK_URL`).
   - `vpn-control set-webhook [URL]`: регистрация актуального HTTPS-вебхука в Telegram (используется из хуков туннеля, например `cf_url_updater.sh`).
   - `vpn-control setup | add-node | list-nodes | test | pki | version`: CLI-инструменты настройки, диагностики и управления mTLS PKI.
2. **`bin/vpn-node-agent` (`cmd/vpn-node-agent`)** — изолированный Zero-Shell mTLS-демон (`:9443`) для удалённых VPN-нод.

---

## 2. Структура репозитория

```text
├── cmd/
│   ├── vpn-control/          # Точка входа контроллера и CLI
│   └── vpn-node-agent/       # Точка входа Zero-Shell mTLS агента
├── internal/
│   ├── bot/                  # Роутер Telegram-бота (админка, минимальное клиентское меню, RBAC)
│   ├── charts/               # Чистый Go-рендерер 24ч PNG-графиков CPU/RAM
│   ├── cli/                  # CLI-мастер setup/add-node/list-nodes/test и PKI
│   ├── config/               # Парсер .env, NODE_1..20, единая версия BotVersion (ldflags)
│   ├── db/                   # Cgo-free SQLite WAL (modernc.org/sqlite), миграции, аудит, тикеты
│   ├── nodeagent/            # mTLS-сервер (TLS 1.2+, RequireAndVerifyClientCert), allowlist, /proc
│   ├── tasks/                # Фоновый сбор метрик, биллинг, алерты, GPG AES-256 бэкапы
│   ├── tgapi/                # HTTP-клиент Telegram Bot API
│   ├── vpn/                  # mTLS keep-alive пул, SSH ControlMaster fallback, QoS (tc), пиры
│   └── webapp/               # HTTP-сервер, Gzip/CSP/HSTS/CORS, HMAC/cookie auth, CRM и /client API
├── webapp/
│   ├── embed.go              # //go:embed static/*
│   └── static/               # Фронтенд Admin CRM (index.html) и Client Mini App (client.html)
├── scripts/backup.sh         # Локальный скрипт зашифрованного резервного копирования
├── install.sh                # Автоматический установщик (скачивание релиза или сборка из исходников)
└── update.sh                 # Обновление бинарников и перезапуск systemd-служб
```

---

## 3. Безопасность и транспорт

* **Zero-Shell mTLS (`internal/nodeagent`, `internal/vpn`):**
  * Взаимная аутентификация X.509 (`tls.RequireAndVerifyClientCert`), опциональная привязка к IP контроллера (`AGENT_ALLOWED_CLIENT_IP`), лимит тела запроса `16 КБ` (`413`).
  * Все системные вызовы выполняются напрямую через `exec.CommandContext` по строгому белому списку операций (`show_all_dump`, `show_dump`, `read_clients_table`, `remove_peer`, `quick_save`, `tc_qdisc_show`, `tc_apply`) без `/bin/sh`.
* **Авторизация WebApp (`internal/webapp/auth.go`):**
  * Telegram Mini App: HMAC-SHA256 проверка `X-Telegram-Init-Data` + свежесть `auth_date`.
  * Браузерная CRM: обмен `ADMIN_API_KEY` (`subtle.ConstantTimeCompare`, только заголовок — `?api_key=` в URL запрещён) на подписанную `HttpOnly; SameSite=Lax` cookie-сессию с защитой от брутфорса (`429`) и TTL-очисткой кэша.
* **Резервное копирование:** горячий снимок SQLite WAL шифруется GPG AES-256 (`BACKUP_ENCRYPTION_KEY`); отправка незашифрованного `.db` заблокирована.

---

## 4. Сборка, тесты и эксплуатация

```bash
# Проверка форматирования, статического анализа и тестов с race-детектором
gofmt -s -l cmd internal webapp
go vet ./...
go test -v -race ./...

# Статическая сборка бинарников с версией из Git-тега
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags="-s -w -X github.com/KJZNNetX/Bot-Amnezia-WG/internal/config.BotVersion=2.1.0" \
  -o bin/vpn-control ./cmd/vpn-control

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags="-s -w -X github.com/KJZNNetX/Bot-Amnezia-WG/internal/nodeagent.AgentVersion=2.1.0" \
  -o bin/vpn-node-agent ./cmd/vpn-node-agent
```

### Основные команды управления на сервере
```bash
./bin/vpn-control test          # Диагностика .env, SQLite и доступности нод
./bin/vpn-control list-nodes    # Список всех подключённых нод
./bin/vpn-control version       # Текущая версия контроллера
curl -s http://127.0.0.1:8080/health  # Проверка работоспособности HTTP-сервера
```

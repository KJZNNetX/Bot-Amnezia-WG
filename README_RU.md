<div align="center">

# 🚀 KJZNNETx VPN Control Plane & WebApp v2.0.0 (Pure Go)

**Мультисерверная платформа управления VPN-инфраструктурой (`AmneziaWG`, `Xray Reality / Dokodemo`, `WireGuard`) на чистом статическом Go (`CGO_ENABLED=0`) со встроенной Admin CRM, клиентским Telegram Mini App (`/client`), аппаратным QoS-шейпером `tc` и Zero-Shell mTLS Node-Agent.**

[![CI](https://github.com/KJZNNetX/Bot-Amnezia-WG/actions/workflows/ci.yml/badge.svg)](https://github.com/KJZNNetX/Bot-Amnezia-WG/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-Static%20CGO__ENABLED%3D0-00ADD8?style=flat-square&logo=go&logoColor=white)
![Memory](https://img.shields.io/badge/RAM-~15%20MB%20Control%20%7C%201.4%20MB%20Agent-10b981?style=flat-square)
![License](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)
![Version](https://img.shields.io/badge/Release-v2.0.0-0ea5e9?style=flat-square)

> Разработчик: [**KJZNNetX**](https://github.com/KJZNNetX/Bot-Amnezia-WG) · Telegram: [@kjznnetx](https://t.me/kjznnetx)

[🇺🇸 English](./README.md) · **🇷🇺 Русская версия**

[Возможности](#-возможности) · [Скриншоты](#-интерфейс-showcase) · [Архитектура Go](#-архитектура-и-безопасность) · [Установка](#-быстрая-установка) · [Ноды и mTLS](#-управление-нодами-и-mtls-агент) · [Конфигурация](#-конфигурация-env)

</div>

---

## 🌟 Возможности

### ⚡ Полностью статическая Go-архитектура (`v2.0.0`)
* **Два автономных бинарника без системных библиотек (`CGO_ENABLED=0`):**
  * `bin/vpn-control` (~14 МБ, потребление ОЗУ **~15 МБ**) — включает HTTP-сервер WebApp со вшитой статикой (`//go:embed`), роутер Telegram-бота, чистый Go-движок SQLite WAL (`modernc.org/sqlite`), планировщик задач, генератор QR-кодов и нативный Go-рендерер 24ч PNG-графиков (без Python и Matplotlib).
  * `bin/vpn-node-agent` (~7 МБ, потребление ОЗУ **~1.4 МБ**) — ультралёгкий Zero-Shell mTLS демон для удалённых VPN-нод.

### 📱 Admin CRM (Telegram Mini App & Web)
* **Дашборд нод в реальном времени:** конкурентный опрос CPU, RAM, диска, входящей/исходящей скорости, статуса `Xray / Reality`, числа активных соединений и онлайна клиентов по каждой ноде.
* **Графики 24ч и диагностика:** история системной нагрузки (CPU / RAM) и сетевого трафика (RX / TX в Мбит/с), замер пинга до 5 целевых узлов и управление сервисами (`AmneziaWG`, `Xray`, `3X-UI`, `dnsmasq`, `vpn-bot`) прямо из модального окна сервера.
* **Управление абонентами:** мгновенный поиск, фильтрация (`Все`, `Онлайн`, `Должники`, динамические фильтры по нодам), массовые операции (`+30 дн.`, массовые сообщения, удаление), карточка клиента, просмотр/копирование `.conf` и `vpn://` (`qCompress`), генерация QR-кодов и перевыпуск ключей.
* **Аппаратный шейпер скорости (QoS) на базе `tc`:**
  * **Download (Egress):** классы `HTB` со строгим `rate == ceil` (без неконтролируемых всплесков и овербукинга);
  * **Upload (Ingress):** `Ingress policing` (`action drop`) для профилей `10`, `30`, `50`, `100` Мбит/с, `Max` и режима ограничения должников.
* **Зал ожидания и автосинхронизация:** автоматический импорт имён пиров из `/opt/amnezia/awg/clientsTable`, список ожидающих привязки Telegram-пользователей и быстрая регистрация новых пиров.
* **Центр связи, аудит и настройки:** тикет-система с перепиской и доставкой ответов в Telegram, массовая рассылка, журнал аудита действий администраторов (`audit`), настройка порогов аномалий, CSV-экспорт (с защитой от formula injection) и зашифрованные бэкапы БД.

### 👤 Клиентский Mini App (`/client`) и Telegram-бот
* **Личный кабинет абонента:** единый статус подписки, список подключённых устройств с трафиком/лимитом и переименованием устройств (с проверкой владельца — защита от IDOR).
* **Оплата и чеки:** отображение актуальных банковских реквизитов/СБП, загрузка фото или PDF-чека (до 10 МБ с проверкой magic bytes) и мгновенная пересылка администратору в Telegram.
* **Подключение и поддержка:** встроенные инструкции (iOS / Android / ПК) и двусторонний чат с поддержкой прямо в Mini App.
* **Бот-админка (`/start`):** сводка по нодам и онлайну, 24ч PNG-графики нагрузки, кнопка открытия WebApp, ручной шифрованный бэкап, а также генерация VLESS-WS QR/ссылки при использовании Cloudflare Tunnel (`CF_VLESS_UUID`).

---

## 📸 Интерфейс (Showcase)

<div align="center">

| 🤖 Telegram Бот (`/start`) | 📱 Главный Дашборд WebApp |
|:---:|:---:|
| <img src="docs/screenshots/01_telegram_bot.png" width="380" alt="Telegram Bot" /> | <img src="docs/screenshots/02_dashboard.png" width="380" alt="Dashboard" /> |

| 👥 Список абонентов (Ноды и статусы) | 📦 Массовые операции над абонентами |
|:---:|:---:|
| <img src="docs/screenshots/03_subscribers.png" width="380" alt="Subscribers" /> | <img src="docs/screenshots/10_batch_operations.png" width="380" alt="Batch Operations" /> |

| ⚙️ Управление сервером и службами | 📊 Мониторинг системы 24ч (CPU / RAM) |
|:---:|:---:|
| <img src="docs/screenshots/04_server_control.png" width="380" alt="Server Control" /> | <img src="docs/screenshots/05_chart_system.png" width="380" alt="CPU and RAM Chart" /> |

| 🌐 Мониторинг сети 24ч (RX / TX Трафик) | 👤 Карточка абонента и статистика |
|:---:|:---:|
| <img src="docs/screenshots/06_chart_network.png" width="380" alt="Network Bandwidth Chart" /> | <img src="docs/screenshots/07_user_card.png" width="380" alt="User Details Card" /> |

| ⚡ Аппаратный шейпинг QoS (`Linux tc`) | 💳 Продление подписки и биллинг |
|:---:|:---:|
| <img src="docs/screenshots/08_user_speeds.png" width="380" alt="Speed Limiter QoS" /> | <img src="docs/screenshots/09_subscription_renewal.png" width="380" alt="Subscription Renewal" /> |

| 📄 Конфиг `.conf` и перевыпуск ключей | 📲 QR-код (WireGuard / Amnezia) |
|:---:|:---:|
| <img src="docs/screenshots/11_user_config_text.png" width="380" alt="User Config Text" /> | <img src="docs/screenshots/12_user_config_qr.png" width="380" alt="User Config QR" /> |

| 🚪 Зал ожидания (Telegram + Пиры) | 💬 Список обращений (Тикеты) |
|:---:|:---:|
| <img src="docs/screenshots/13_waiting_room.png" width="380" alt="Waiting Room" /> | <img src="docs/screenshots/14_tickets_list.png" width="380" alt="Tickets List" /> |

| 🧑‍💻 Чат с клиентом в тикете | 📢 Массовая системная рассылка |
|:---:|:---:|
| <img src="docs/screenshots/15_ticket_chat.png" width="380" alt="Ticket Chat" /> | <img src="docs/screenshots/16_broadcast.png" width="380" alt="Broadcast" /> |

| 📋 Журнал аудита безопасности | ⚙️ Настройки порогов и бэкапы БД |
|:---:|:---:|
| <img src="docs/screenshots/17_audit_log.png" width="380" alt="Audit Log" /> | <img src="docs/screenshots/18_settings_backups.png" width="380" alt="Settings and Backups" /> |

| 🔐 Вход по API-ключу (HttpOnly сессия) | 📱 Клиентский Mini App — Кабинет |
|:---:|:---:|
| <img src="docs/screenshots/19_admin_login.png" width="380" alt="Admin Login" /> | <img src="docs/screenshots/20_client_cabinet.png" width="380" alt="Client Mini App Cabinet" /> |

| 💳 Клиентский Mini App — Оплата и чек | 🛠️ Клиентский Mini App — Инструкции и чат |
|:---:|:---:|
| <img src="docs/screenshots/21_client_payment.png" width="380" alt="Client Mini App Payment" /> | <img src="docs/screenshots/22_client_help.png" width="380" alt="Client Mini App Help" /> |

</div>

---

## 🔒 Архитектура и безопасность

### Сетевой транспорт: mTLS Node-Agent + SSH Fallback
* **Zero-Shell mTLS Node-Agent (`cmd/vpn-node-agent` + `internal/vpn`):** удалённые VPN-ноды управляются без открытого SSH-доступа со стороны управляющего узла — по взаимному TLS (`tls.RequireAndVerifyClientCert`, TLS 1.2+/1.3, фильтр `AGENT_ALLOWED_CLIENT_IP`, `TCP_NODELAY` и пул постоянных keep-alive соединений `http.Transport`). Агент выполняет команды напрямую через `exec.CommandContext` (без `/bin/sh`) строго по allowlist-операциям (`awg`/`wg show`, управление пирами, `tc` QoS, чтение `/proc`, статус/рестарт разрешённых сервисов).
* **SSH ControlMaster Fallback:** если для ноды не задан `NODE_X_AGENT`, используется SSH с мультиплексированием сокетов и обязательной проверкой хоста `StrictHostKeyChecking=yes` по `known_hosts`.

### Защита WebApp, данных и CI
* **Аутентификация (`internal/webapp/auth.go`):** криптографическая проверка Telegram WebApp `initData` (HMAC-SHA256 с проверкой `auth_date`), браузерная авторизация администратора по заголовку `X-API-Key` / `/api/auth/login` (`subtle.ConstantTimeCompare`, передача ключа в query-параметрах заблокирована) с выдачей подписанной `HttpOnly` cookie-сессии и защитой от брутфорса (`429`).
* **Security Headers & CSP (`internal/webapp/server.go`):** строгие заголовки `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`.
* **Шифрование бэкапов:** горячий снимок SQLite (`vpn_bot.db`) пакуется и шифруется через GPG AES-256 (`BACKUP_ENCRYPTION_KEY`); отправка незашифрованной БД при отсутствии ключа заблокирована.
* **Права и изоляция:** HTTP-сервер слушает только `127.0.0.1:8080` за обратным прокси (Cloudflare Tunnel / Nginx), `.env` создаётся с правами `0600`, `data/` — `0700`, `systemd`-юниты запускаются с `NoNewPrivileges=true` и `ProtectSystem=full`.
* **Тесты и аудит:** CI-пайплайн ([ci.yml](.github/workflows/ci.yml)) прогоняет `gofmt -s`, `go vet`, `staticcheck`, `go test -race ./...` и статическую сборку `CGO_ENABLED=0`.

### Структура проекта
```text
├── cmd/
│   ├── vpn-control/          # Единый бинарник контроллера (serve, bot, set-webhook, setup, add-node, list-nodes, test)
│   └── vpn-node-agent/       # Автономный Zero-Shell mTLS агент для удалённых VPN-нод (:9443)
├── internal/
│   ├── bot/                  # Роутер Telegram-бота, RBAC, многошаговые сценарии админа и клиента
│   ├── charts/               # Чистый Go-рендерер 24ч PNG-графиков CPU/RAM
│   ├── cli/                  # Интерактивный мастер настройки, диагностика и GeoIP-подбор имени ноды
│   ├── config/               # Загрузчик .env и парсер динамических нод NODE_1..NODE_20
│   ├── db/                   # Чистый Go SQLite (WAL), автомиграции, пользователи, тикеты, аудит
│   ├── nodeagent/            # mTLS-сервер, валидаторы allowlist, метрики /proc, tc и Docker
│   ├── tasks/                # Фоновый сбор метрик, биллинг, самовосстановление вебхука, GPG-бэкапы
│   ├── tgapi/                # Клиент Telegram Bot API
│   ├── vpn/                  # Пул mTLS-соединений, SSH-транспорт, пиры, QoS (tc), генератор vpn://
│   └── webapp/               # HTTP-сервер, роутеры CRM и /client, HMAC/cookie auth, rate-limiter
├── webapp/
│   ├── embed.go              # //go:embed static/* (встраивание UI внутрь бинарника vpn-control)
│   └── static/               # Интерфейс Admin CRM (index.html) и клиентского кабинета (client.html)
└── scripts/backup.sh         # Локальное резервное копирование
```

---

## 📋 Системные требования

* **ОС:** Ubuntu 22.04 / 24.04 LTS или Debian 11 / 12.
* **Сборка:** компилятор Go (автоматически скачивается `install.sh` при отсутствии; для готовых бинарников внешние рантаймы не нужны).
* **Docker:** Docker Engine + VPN-контейнер AmneziaWG (`amnezia-awg2` или совместимый `amnezia-awg` / `wg`).
* **Системные пакеты:** `iproute2`, `curl`, `gnupg` (для шифрованных бэкапов).

---

## 🚀 Быстрая установка

### 1. Клонирование репозитория
```bash
git clone https://github.com/KJZNNetX/Bot-Amnezia-WG.git /opt/vpn_bot
cd /opt/vpn_bot
```

### 2. Автоматический установщик
```bash
chmod +x install.sh update.sh
./install.sh
```
Установщик проверит системные пакеты и Docker, при необходимости установит Go, соберёт статические бинарники `bin/vpn-control` и `bin/vpn-node-agent`, подготовит каталоги (`data/` с правами `700`, `.env` с правами `600`) и запустит мастер первоначальной настройки.

### 3. Консольный мастер управления (`bin/vpn-control`)
```bash
./bin/vpn-control setup         # Настройка .env (автогенерация WEBHOOK_SECRET, ADMIN_API_KEY, BACKUP_ENCRYPTION_KEY)
./bin/vpn-control add-node      # Интерактивное добавление VPN-ноды (с GeoIP-подсказкой локации)
./bin/vpn-control list-nodes    # Список всех нод и их доступность
./bin/vpn-control test          # Диагностика окружения, .env, SQLite и нод
./bin/vpn-control set-webhook   # Обновление URL вебхука Telegram (например, из хука туннеля)
```

### 4. Запуск служб
```bash
sudo systemctl restart vpn-webapp vpn-bot
```

---

## 🖥️ Управление нодами и mTLS-агент

Система поддерживает **до 20 локальных и удалённых нод** (`NODE_1`..`NODE_20`) в формате:
```dotenv
NODE_1="⚡ Entry Node (Main)|local|22|root|amnezia-awg2|awg0"
NODE_2="🛡️ Exit Node 2|198.51.100.20|2223|vpn_remote|amnezia-awg|awg0"
```

### Вариант 1: Рекомендуемый — через mTLS Node-Agent
1. Скопируйте статический бинарник `bin/vpn-node-agent` в `/opt/vpn-node-agent/vpn-node-agent` на удалённой ноде и запустите его как `systemd`-сервис под непривилегированным пользователем с узким `sudoers` и личным CA/сертификатом.
2. Укажите на управляющем сервере в `.env`:
   ```dotenv
   NODE_AGENT_CA=/path/to/certs/ca.crt
   NODE_AGENT_CERT=/path/to/certs/controller.crt
   NODE_AGENT_KEY=/path/to/certs/controller.key
   NODE_2_AGENT=https://198.51.100.20:9443
   ```
3. Откройте порт `9443/tcp` в firewall (и укажите `AGENT_ALLOWED_CLIENT_IP`) только с IP управляющего сервера. После этого SSH-ключи с управляющего узла на удалённую ноду можно отозвать.

### Вариант 2: Через SSH ControlMaster
Перед добавлением удалённой ноды (`./bin/vpn-control add-node`) добавьте её отпечаток в `known_hosts`:
```bash
ssh-keyscan -p ПОРТ IP_СЕРВЕРА >> ~/.ssh/known_hosts
```

---

## ⚙️ Конфигурация (.env)

| Переменная | Обязательная | Описание |
| :--- | :---: | :--- |
| `BOT_TOKEN` | **Да** | Токен Telegram-бота от [@BotFather](https://t.me/BotFather). |
| `ADMIN_ID` | **Да** | Числовой Telegram ID главного администратора (узнать в [@userinfobot](https://t.me/userinfobot)). |
| `ADMIN_IDS` | Нет | Несколько ID администраторов через запятую (`12345,67890`). |
| `WEBHOOK_SECRET` | **Да** | Секретный токен проверки заголовка вебхука Telegram (`X-Telegram-Bot-Api-Secret-Token`). |
| `ADMIN_API_KEY` | Рекоменд. | Ключ для входа в WebApp через браузер (`/api/auth/login`) и заголовка `X-API-Key`. |
| `BACKUP_ENCRYPTION_KEY` | Рекоменд. | Парольная фраза для GPG AES-256 шифрования бэкапов БД (при пустом значении отправка БД отключена). |
| `WEBHOOK_URL` | Нет | Публичный HTTPS-адрес панели (домен или Cloudflare Tunnel) для кнопок WebApp и вебхука. |
| `VPN_SUBNET` | Нет | Подсеть VPN-адресов клиентов (по умолчанию `10.8.0.0/16`). |
| `GROUP_CHAT_ID` | Нет | ID закрытой группы Telegram для проверки подписки, иначе `0`. |
| `NODE_1`..`NODE_20` | Нет | Ноды в формате `ИМЯ\|HOST\|PORT\|USER\|CONTAINER\|IFACE`. |
| `NODE_1_AGENT`..`NODE_20_AGENT` | No | URL mTLS Node-Agent для соответствующей ноды (`https://IP:9443`). |
| `NODE_AGENT_CA` / `CERT` / `KEY` | Нет | Пути к CA и клиентской паре сертификат/ключ для mTLS-агентов. |
| `CF_VLESS_UUID` / `CF_VPN_URL_FILE` | Нет | UUID и путь к файлу URL быстрого туннеля для кнопки `Cloudflare VLESS` в боте. |
| `PROJECT_NAME` / `DEVELOPER_*` | Нет | Бренд проекта (`KJZNNET`), имя и ссылка разработчика в интерфейсе. |
| `PAYMENT_BANK` / `DETAILS` / `AMOUNT` | Нет | Банк, реквизиты и тариф по умолчанию (могут переопределяться в настройках WebApp). |

---

## 🌐 Настройка WebApp в Telegram

1. **Опубликуйте локальный порт `127.0.0.1:8080` по HTTPS** (через свой домен с Nginx/Caddy или Cloudflare Tunnel):
   ```bash
   cloudflared tunnel --url http://127.0.0.1:8080
   ```
   Укажите полученный HTTPS-адрес в переменной `WEBHOOK_URL` в `.env`.
2. **Подключите кнопку меню в [@BotFather](https://t.me/BotFather):**
   * `/mybots` ➔ выберите бота ➔ **Bot Settings** ➔ **Menu Button** ➔ **Configure menu button**.
   * Адрес WebApp: `https://ваш-домен` (для админов) или `https://ваш-домен/client` (для клиентского кабинета — кнопка `/start` для клиентов формирует ссылку автоматически).

---

## 🔄 Обновление

```bash
cd /opt/vpn_bot
./update.sh
```
Подробная техническая документация доступна в [docs/project_documentation.md](docs/project_documentation.md).

---

## 📄 Лицензия

Проект распространяется под лицензией [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).

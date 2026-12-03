# Документация проекта KJZNNETx VPN (Bot + WebApp)

Этот документ описывает архитектуру, технические детали, местоположение файлов и полный функционал системы управления VPN-пользователями.

## 1. Инфраструктура и Хостинг

Система развернута на двух VPS-нодах: **SE1 (Primary / Bot + WebApp + Exit)** и **RU (Bridge / Entry VPN Node)**.
Детальная карта сервисов, портов, контейнеров, бэкапов и применённого харденинга приведена в [servers_infrastructure.md](./servers_infrastructure.md).

*   **Директория проекта (SE1):** `/home/vpn_bot_user/vpn_bot/`
*   **Конфигурация:** секреты (`BOT_TOKEN`, `ADMIN_ID`/`ADMIN_IDS`, `WEBHOOK_SECRET`, `ADMIN_API_KEY`, `BACKUP_ENCRYPTION_KEY`, `NODE_1`, `NODE_2`) хранятся в `/home/vpn_bot_user/vpn_bot/.env` (`0600`).

> ⚠️ IP-адреса серверов и приватные ключи не публикуются в документации из соображений безопасности.

### Системные сервисы (systemd)
На **SE1**:
1.  `vpn-bot.service` — Telegram-бот (`bot.py`, webhook/polling, клиентское меню, inline-админка).
2.  `vpn-webapp.service` — FastAPI бэкенд для Admin CRM и Client Mini App `/client` (`uvicorn` на `127.0.0.1:8080`, планировщик `tasks.py`).
3.  `cloudflared.service` — Cloudflare Quick Tunnel для WebApp + `ExecStartPost=/usr/local/bin/cf_url_updater.sh` (`root:root`, автосинхронизация `WEBHOOK_URL`).
4.  `cloudflared-vpn.service` — Cloudflare Quick Tunnel для VLESS-WS VPN (`127.0.0.1:2082`) + `/usr/local/bin/cf_vpn_url_updater.sh` (`root:root`).
5.  `haproxy.service`, `nginx.service` (`127.0.0.1:8880` decoy + `/sub/` + `/redacted-proxy-path/`), `dnsmasq.service`, `fail2ban.service`, `docker.service`.
6.  *Отключено в целях безопасности:* `cloudflared-3xui.service` (прямой туннель в админку 3X-UI) остановлен и отключён; легаси-юнит `cloudflared-tunnel.service` удалён.

На **RU**:
1.  `awg-monitor.service` — скрипт `/usr/local/bin/awg_monitor.sh` (`chmod 700`, PID в `/run/xray_last_pid`), мониторинг клиентов и PID Xray.
2.  `dnsmasq.service` (`10.8.1.0:53`), `fail2ban.service`, `docker.service` (`amnezia-awg2`, `xray`), `unattended-upgrades.service`.

### Безопасность хостов (аудит 2026-12-03)
*   SSH на нестандартных портах (`2223` на SE1, `2222` на RU), вход только по `ssh-ed25519` ключам (`PasswordAuthentication no` в `/etc/ssh/sshd_config.d/50-cloud-init.conf` и `00-security-hardening.conf`), `PermitRootLogin no`, `X11Forwarding no`, `AllowAgentForwarding no`, `LogLevel VERBOSE`, `MaxAuthTries 3`.
*   UFW (`DROP` по умолчанию) + очистка обходных правил в `/etc/iptables/rules.v4`: порт `20530/tcp` (панель 3X-UI) закрыт полностью (включая доступ со стороны RU), доступ к панели осуществляется только через SSH-туннель (`ssh -L 20530:127.0.0.1:20530 ...`) или локальный Nginx.
*   Ядро и ОС (`Lynis` index: **SE1 = 64**, **RU = 65**): отключены core dumps (`* hard core 0`, `fs.suid_dumpable = 0`), ограничены `kptr_restrict = 2` и `dmesg_restrict = 1`, отключены модули `dccp/sctp/rds/tipc`.
*   Fail2Ban (`/etc/fail2ban/jail.local`, `/etc/fail2ban/jail.d/custom-ssh.conf` с правами `root:root 644`).

---

## 2. Структура файлов

Все файлы проекта находятся в папке `/home/vpn_bot_user/vpn_bot/`. Виртуальное окружение Python находится в `.venv/`.

### Бэкенд и База Данных (Корень проекта)
*   `bot.py` — Точка входа для Telegram-бота (инициализация `telebot`, graceful shutdown, single-instance lock, экспоненциальный backoff).
*   `config.py` — Конфигурационный файл (dataclass Config + dotenv + RotatingFileHandler).
*   `database.py` — Модуль для работы с SQLite (WAL mode, контекстный менеджер, миграции, CRUD, whitelist полей для защиты от SQL-инъекций).
*   `data/vpn_bot.db` — БД SQLite (WAL mode, busy_timeout=30000).
*   `data/bot.log` — Лог-файл (RotatingFileHandler, 5MB × 3 файла).
*   `data/metrics.csv` — Метрики для графиков.
*   `vpn_engine.py` — Интеграция с VPN-серверами (SSH ControlMaster, docker exec, tc/htb QoS, ThreadPoolExecutor, кэш 30с).
*   `tasks.py` — Планировщик (сохранение виджетов, авто-карцер, утренние дайджесты, сбор метрик).
*   `requirements.txt` — Зависимости Python.

### Обработчики Telegram-бота (`handlers/`)
*   `handlers/admin.py` — Текстовая панель администратора (`/start`, `/search`, серверы, бэкапы, журнал).
*   `handlers/client.py` — Клиентская часть (личный кабинет, тикеты, генерация ключей).
*   `handlers/decorators.py` — Декораторы проверки прав (`@admin_only`, `@group_member_only`, `@rate_limit`).

### Telegram Mini App (`webapp/`)
Полноценная CRM для администратора.
*   `webapp/main.py` — Асинхронный сервер на FastAPI (API, валидация initData, aiogram для рассылки, rate-limit на опасные действия).
*   `webapp/static/index.html` — SPA-интерфейс (HTML + Vanilla JS).
*   `webapp/static/index.css` — Стилизация (Glassmorphism, градиенты, тёмная тема).
*   `webapp/static/chart.js` — Библиотека графиков.

### Служебные директории
*   `data/` — БД, логи, метрики, PID-файл.
*   `backups/` — Автоматические ежедневные бэкапы БД (cron, хранение 30 дней).
*   `legacy/` — Архив старых/тестовых файлов (не используется в production).
*   `.venv/` — Виртуальное окружение Python.

---

## 3. Схема базы данных

### users
| Поле | Тип | По умолчанию | PK |
|------|------|-------------|-----|
| ip_address | TEXT | - | ✅ |
| alias | TEXT | 'Новый пользователь' | - |
| protocol | TEXT | - | - |
| created_at | TIMESTAMP | CURRENT_TIMESTAMP | - |
| speed_limit | TEXT | 'max' | - |
| tg_user_id | INTEGER | NULL | - |
| paid_until | TEXT | NULL | - |
| client_alias | TEXT | NULL | - |

### audit_log
| Поле | Тип | По умолчанию | PK |
|------|------|-------------|-----|
| id | INTEGER | AUTO | ✅ |
| timestamp | TEXT | - | - |
| action | TEXT | - | - |
| target_ip | TEXT | - | - |
| details | TEXT | - | - |
| admin_id | INTEGER | - | - |

### tickets
| Поле | Тип | По умолчанию | PK |
|------|------|-------------|-----|
| id | INTEGER | AUTO | ✅ |
| tg_user_id | INTEGER | - | - |
| alias | TEXT | - | - |
| messages | TEXT (JSON) | - | - |
| status | TEXT | 'open' | - |
| created_at | TEXT | - | - |

### server_stats
| Поле | Тип | По умолчанию | PK |
|------|------|-------------|-----|
| id | INTEGER | AUTO | ✅ |
| timestamp | INTEGER | - | - |
| server_name | TEXT | - | - |
| cpu | REAL | - | - |
| ram | REAL | - | - |
| rx_speed | REAL | - | - |
| tx_speed | REAL | - | - |

### settings
| Поле | Тип | По умолчанию | PK |
|------|------|-------------|-----|
| key | TEXT | - | ✅ |
| value | TEXT | - | - |

### schema_version
| Поле | Тип | По умолчанию | PK |
|------|------|-------------|-----|
| version | INTEGER | - | ✅ |

---

## 4. Детальный функционал системы

Система разделена на три логических блока: Клиентский Бот, Админский Бот (пульт) и WebApp CRM.

### A. Клиентский Бот (Для абонентов)
1. **Регистрация / Привязка:** Пользователь привязывает свой Telegram-аккаунт к IP-адресу в VPN (или админ делает это вручную через `/bind`).
2. **Личный кабинет:** Команда `/start` показывает пользователю его выделенный IP, сервер (SE/RU), статус оплаты (до какого числа) и объем потраченного трафика.
3. **Поддержка (Тикеты):** Пользователь может отправить текстовое сообщение боту, и оно автоматически сформирует тикет. Ответ администратора придет пользователю сообщением от лица бота.

### B. Telegram Админка (Пульт администратора в боте)
Взаимодействие происходит напрямую в чате с ботом.
1. **Быстрый дашборд (`/start`):** Выводит онлайн-статус пользователей, загрузку CPU/RAM главного сервера и статус RU-ноды. Содержит кнопку запуска WebApp.
2. **Мониторинг Серверов ("📡 Серверы"):**
   * *Статус* — текстовые progress-бары использования ресурсов серверов.
   * *Нагрузка* — генерация суточных графиков (через matplotlib).
   * *Пинг* — измерение пинга с RU-сервера до Google, Telegram и т.д.
   * *Рестарт SE / RU* — принудительная перезагрузка Docker-контейнеров `amnezia-awg` с предварительным подтверждением.
3. **Обслуживание ("🛠 Сервис"):**
   * *Бэкап* — скачивание актуальной базы данных файлом в чат.
   * *Журнал действий* — просмотр логов администратора.
   * *Дайджест* — принудительный вызов утреннего отчета.
4. **Быстрый поиск ("🔍 Поиск" / `/search`):** Найти абонента по IP и узнать, какому Alias он принадлежит.

### C. WebApp (CRM Система)
Основной инструмент управления бизнесом. Открывается внутри Telegram как встроенное мини-приложение.

#### 1. Дашборд (Главная)
* Кольцевые диаграммы с онлайн/офлайн статусом и долей просроченных подписок.
* Круговые диаграммы утилизации серверов (Трафик, подключенные устройства по странам: SE vs RU).
* Зал ожидания (Waiting Room) — IP-адреса, подключенные к VPN, но не привязанные к TG-аккаунтам.

#### 2. Абоненты
* Карточный список всех клиентов с "умным" поиском.
* Быстрые фильтры: "Все", "Онлайн", "Истекают" (<3 дней), "Должники" (просрочено).
* Управление через **Карточку абонента**:
  * Изменение Alias.
  * Установка лимита скорости (10 / 30 / 50 / 100 Мбит/с, Максимум или Карцер/Punish).
  * Управление подпиской: +1/+3/+6 месяцев, дата рассчитывается автоматически.
  * Отвязка TG-аккаунта.
* **Массовая рассылка**: Асинхронная рассылка всем привязанным пользователям.
* **Экспорт**: CSV-выгрузка и скачивание бэкапа БД.

#### 3. Поддержка (Тикеты)
* Единая переписка с каждым пользователем, группировка в один чат.
* Разделение на "Открытые" и "Закрытые".
* Ответ клиенту (через Telegram от имени бота), закрытие и удаление тикетов.
* При новом ответе клиента закрытый тикет автоматически откроется снова.

#### 4. Журнал Аудита
* Логирование всех действий админа с метками времени.

#### 5. Мониторинг серверов
* CPU, RAM, Disk, Uptime серверов SE и RU.
* Ping до внешних сервисов.
* Перезапуск контейнеров и серверов (с cooldown 30 секунд).
* История нагрузки (графики).

#### 6. Настройки
* Пороги мониторинга (CPU, RAM).
* Параметры биллинга (дни предупреждения).

---

## 5. API Эндпоинты WebApp (FastAPI)

Все эндпоинты требуют заголовок `X-Telegram-Init-Data` с криптографической подписью.

| Метод | Путь | Описание |
|-------|------|----------|
| GET | `/api/users` | Список всех абонентов с VPN-статистикой |
| GET | `/api/user/{ip}` | Детали абонента по IP |
| POST | `/api/user/{ip}/speed` | Установка лимита скорости |
| POST | `/api/user/{ip}/rename` | Изменение Alias |
| POST | `/api/user/{ip}/extend` | Продление подписки |
| POST | `/api/user/{ip}/bind` | Привязка TG-аккаунта |
| POST | `/api/user/{ip}/unbind` | Отвязка TG-аккаунта |
| DELETE | `/api/user/{ip}/peer` | Удаление пира из WireGuard |
| GET | `/api/servers` | Метрики серверов SE и RU |
| GET | `/api/ping` | Пинг с RU-ноды |
| GET | `/api/server/{side}/history` | История нагрузки сервера |
| POST | `/api/server/{side}/{action}` | Действие с сервером (restart, reboot, ping) |
| GET | `/api/waiting_room` | Неприватные IP |
| GET | `/api/audit` | Журнал аудита |
| GET | `/api/tickets` | Список тикетов |
| POST | `/api/ticket/{id}/reply` | Ответ на тикет |
| POST | `/api/ticket/{id}/close` | Закрытие тикета |
| POST | `/api/ticket/{id}/delete` | Удаление тикета |
| POST | `/api/broadcast` | Массовая рассылка |
| GET | `/api/export/csv` | Экспорт CSV |
| GET | `/api/export/backup` | Скачивание бэкапа БД |
| GET | `/api/settings` | Получение настроек |
| POST | `/api/settings` | Сохранение настроек |

---

## 6. Защита и Безопасность

* **Авторизация Admin WebApp CRM:** проверка `X-Telegram-Init-Data` (HMAC-SHA256 + `auth_date` freshness), `X-API-Key` (`hmac.compare_digest`), или HttpOnly session cookie (`/api/auth/session` с CSRF-проверкой `Origin` и rate-limit).
* **Авторизация Client Mini App (`/client`, `/api/client/*`):** проверка `X-Telegram-Init-Data`, строгий scoping устройств по `tg_user_id` (защита от IDOR), проверка magic-bytes при загрузке чека (`/api/client/receipt`).
* **Telegram Webhook:** обязательный заголовок `X-Telegram-Bot-Api-Secret-Token` (`WEBHOOK_SECRET`, fail-closed при пустом секрете).
* **Telegram-бот:**
  * IDOR-защита переименования устройств (`cb_rename_do`, `_process_rename`) через `validate_vpn_ip()` и сверку владельца `tg_user_id`.
  * `@admin_only`, `@admin_only_callback`, `@group_member_only` (для `Message` и `CallbackQuery`) и `@rate_limit` с автоочисткой кэшей.
  * Экранирование `html.escape()` в HTML-сообщениях бота и тикетов; валидация и `shlex.quote` интерфейса в `vpn/qos.py`.
* **SQL-инъекции и CSV:** параметризованные SQLite-запросы, whitelist `ALLOWED_FIELDS`, защита от CSV formula injection.
* **Бэкапы:**
  * Локально: `scripts/backup.sh` и `/usr/local/bin/se-daily-backup.sh` (горячий `.backup` `vpn_bot.db` + `x-ui.db` + `configs` в `~/backups`, права `0600`, ротация 14 дней).
  * В Telegram (`tasks.py` `send_backup_archive`): горячий SQLite `.backup` упаковывается в `.tar.gz.gpg` (GPG AES-256 с ключом `BACKUP_ENCRYPTION_KEY`); без ключа отправка открытых `.db` блокируется.

---

## 7. Деплой и обновление

### Установка зависимостей
```bash
cd /home/vpn_bot_user/vpn_bot
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Обновление кода
```bash
cd /home/vpn_bot_user/vpn_bot
# Внести изменения в код
git add -A && git commit -m "описание изменений"
sudo systemctl restart vpn-bot.service vpn-webapp.service
```

### Просмотр логов после обновления
```bash
journalctl -u vpn-bot.service -n 50 -f
journalctl -u vpn-webapp.service -n 20 -f
```

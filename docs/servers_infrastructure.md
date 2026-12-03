# Инфраструктура и безопасность серверов SE1 и RU

Актуальное состояние двухсерверной VPN-инфраструктуры **KJZNNET** после аудита и харденинга от **2026-12-03** (с применением `Nmap`, `Lynis` и Blue Team проверок).

> ⚠️ Конкретные публичные IP-адреса, пароли, токены, UUID и приватные ключи в этот файл не включаются.

---

## 1. Топология узлов (`NODE_1` и `NODE_2`)

| Узел | Роль в системе | Контейнеры Docker | Ключевые интерфейсы и службы |
| :--- | :--- | :--- | :--- |
| **SE1 (`NODE_1`)** | Основной сервер: Telegram-бот, FastAPI WebApp CRM & `/client`, выходная VPN-нода (Швеция), 3X-UI / Xray Bridge Exit | `amnezia-awg2` (`NetMode=bridge`, `CAP_NET_ADMIN`, `CAP_SYS_MODULE`), `3x-ui` (`NetMode=host`) | `awg0` (подсеть `10.8.5.x`), `amn0`, `vpn-bot.service`, `vpn-webapp.service`, `cloudflared.service`, `cloudflared-vpn.service`, `haproxy`, `nginx`, `dnsmasq`, `fail2ban` |
| **RU (`NODE_2`)** | Входной VPN-сервер (Россия) + Xray-мост на SE1 | `amnezia-awg2` (`NetMode=host`), `xray` (`NetMode=host`, `teddysun/xray:latest`) | `awg0` (подсеть `10.8.1.x`), `amn0`, `awg-monitor.service`, `dnsmasq` (`10.8.1.0:53`), `fail2ban`, `unattended-upgrades` |

### Взаимодействие между узлами
- **VPN Bridge (RU → SE1):** `xray` на RU устанавливает исходящие подключения к `443/tcp` на SE1.
- **Управление и QoS (SE1 → RU):** бот и `vpn/qos.py` (`_resolve_target_node`, `apply_limit`, `check_and_restore_qos`) подключаются с SE1 на RU по SSH (`49222/tcp`, ключ `vpnuser` → `alex`, `StrictHostKeyChecking=yes`) для опроса пиров (`awg show`), применения `tc htb`/`ingress` и перезапуска контейнера `amnezia-awg2`.

---

## 2. Сетевой периметр, порты и Firewall (`UFW` / `iptables`)

### SE1 (`NODE_1`)
- **Входящие порты в UFW (`Anywhere`):**
  - `49223/tcp` — SSH (только по ключу `ssh-ed25519`);
  - `46688/udp` — AmneziaWG (`amnezia-awg2`);
  - `2096/tcp` — 3X-UI подписки;
  - `46893/tcp` — `mtg-linux-amd64` (MTProto);
  - `8443/tcp`, `56870/tcp` — резервные/дополнительные правила UFW.
- **Ограничено по IP RU-моста:** `443/tcp` разрешён только с IP RU-сервера (`# Bridge RUMSK only`).
- **Локальные слушатели (`127.0.0.1` / `::1`, закрыты снаружи):**
  - `127.0.0.1:8080` — `uvicorn` (`vpn-webapp.service`, публикуется через `cloudflared.service`);
  - `127.0.0.1:2082` — `xray` VLESS-WS (публикуется через `cloudflared-vpn.service`);
  - `127.0.0.1:8880` — `nginx` (decoy-сайт + прокси `/sub/` → `:2096/sub/` и `/kzn-7e2b8c9d41a5/` → `:40676`);
  - `127.0.0.1:11111`, `127.0.0.1:62789` — локальные порты Xray/3X-UI.
- **Закрыто в ходе аудита (2026-12-03):**
  - Удалены правила UFW для `40676/tcp` (IPv4/IPv6) и отключён/остановлен юнит `cloudflared-3xui.service` (файлы `/home/vpnuser/3xui_url.txt` и `/var/log/cloudflared-3xui.url` удалены).
  - Из живого `iptables` и `/etc/iptables/rules.v4` удалены сырые обходные правила `-A INPUT -s <RU_IP>/32 -j ACCEPT` (бэкап `/etc/iptables/rules.v4.bak.audit`) и `-A INPUT -p tcp --dport 2082 -j ACCEPT`. Порт `40676` теперь недоступен ни с интернета, ни с RU.
  - **Как открывать панель 3X-UI:** только через SSH-туннель `ssh -L 40676:127.0.0.1:40676 -p 49223 <user>@<SE1_HOST>` (и далее локально `http://127.0.0.1:40676`) либо через локальный Nginx `/kzn-7e2b8c9d41a5/`.

### RU (`NODE_2`)
- **Входящие порты в UFW (`Anywhere`):**
  - `49222/tcp` — SSH (только по ключу `ssh-ed25519`);
  - `48521/udp` — AmneziaWG (`amnezia-awg2`).
- **Ограничено интерфейсом `awg0`:**
  - `12345` (TCP/UDP, Xray Inbound from AWG);
  - `12346/udp` (Xray TPROXY Inbound from AWG);
  - `FORWARD` между `awg0` и `eth0`.
- **Локально / VPN-only:** `dnsmasq` слушает только `10.8.1.0:53`, SOCKS на `127.0.0.1:1080`; скрипт `/usr/local/bin/vpn-firewall.sh` управляет DNS-редиректом и блокировкой UDP-утечек на `amn0`.

---

## 3. Системные скрипты, права и бэкапы

### SE1 `/usr/local/bin/` и права доступа
- `/usr/local/bin/cf_url_updater.sh`, `cf_3xui_url_updater.sh`, `cf_vpn_url_updater.sh`, `awg-sync-peers.sh`, `awg-sync-peers.py`, `se-daily-backup.sh` — владелец `root:root`, права `755` (устранено повышение привилегий `vpnuser` → `root` в `cloudflared.service`).
- `/usr/local/bin/cf_vpn_url_updater.sh` сохраняет QR в защищённый `/home/vpnuser/vpn_bot/data/cf_vpn_qr.png` (`600`), читает `CF_VLESS_UUID` и рассылает обновления всем `ADMIN_IDS`.
- Удалён неиспользуемый юнит `cloudflared-tunnel.service` и `/tmp/cloudflared.log`.
- Закрыты правами `0600`: `/opt/3x-ui/db/x-ui.db.bak*`, `system_metrics.gob`, `test_xhttp.json`, `/etc/cloudflared/config.yml.bak`, `data/bot.log*`, `/home/vpnuser/vpn_url.txt`, `/var/log/cloudflared-vpn.url`.
- `/etc/fail2ban/jail.d/custom-ssh.conf` переведён в собственность `root:root` (`644`), добавлен `/etc/fail2ban/jail.local`.

### RU скрипты и права доступа
- `/usr/local/bin/awg_monitor.sh` — права `700`, `PID_FILE=/run/xray_last_pid` (перенесён из `/tmp/xray_last_pid`).
- Каталоги `/home/alex/awg-backup`, `/home/alex/awg-config` (`700`), `/home/alex/awg0.conf` (`600`), `/usr/local/bin/dib-init-system` (`755`).
- `/etc/fail2ban/jail.local` настроен.

### Резервное копирование
1. **Локальное (SE1):** `scripts/backup.sh` и `/usr/local/bin/se-daily-backup.sh` делают горячие `.backup`-снимки `vpn_bot.db` и `/opt/3x-ui/db/x-ui.db` + архив `configs` в `~/backups` (`0700`/`0600`) с ротацией 14 дней.
2. **В Telegram (`tasks.py`, `handlers/admin.py`):** `send_backup_archive()` делает горячие SQLite-снимки, архивирует и шифрует их через `gpg --symmetric --cipher-algo AES256` с ключом `BACKUP_ENCRYPTION_KEY` из `.env`. Расшифровка: `gpg -d <archive>.tar.gz.gpg | tar -xz`.

---

## 4. Итоги харденинга (SSH, Kernel, `Lynis`)

- **SSH (SE1 и RU):** в `/etc/ssh/sshd_config.d/50-cloud-init.conf` отключён унаследованный `PasswordAuthentication yes`; в `/etc/ssh/sshd_config.d/00-security-hardening.conf` зафиксированы `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitRootLogin no`, `X11Forwarding no`, `AllowAgentForwarding no`, `Compression no`, `LogLevel VERBOSE`, `MaxAuthTries 3`, `ClientAliveCountMax 2` (на SE1 оставлен `AllowTcpForwarding yes` для SSH-туннелей). В `authorized_keys` обоих хостов только 3 доверенных `ssh-ed25519` ключа.
- **Ядро и ОС (SE1 и RU):**
  - `/etc/sysctl.d/99-security-hardening.conf`: `fs.suid_dumpable = 0`, `kernel.kptr_restrict = 2`, `kernel.dmesg_restrict = 1` (плюс существующие `rp_filter=2`, `tcp_syncookies=1`, `accept_redirects=0`, `send_redirects=0`).
  - `/etc/security/limits.d/99-disable-coredumps.conf`: `* hard core 0`.
  - `/etc/modprobe.d/disable-unused-net.conf`: отключены `dccp`, `sctp`, `rds`, `tipc`.
  - Заполнены `/etc/issue` и `/etc/issue.net`.
- **Индекс защиты `Lynis`:** SE1 — **`64`** (было `59`), RU — **`65`** (было `61`).
- **Ограничение скорости (QoS):** проверено на живых контейнерах `amnezia-awg2`: на SE1 работают 3 класса/полисера (`10.8.5.1–3`), на RU — 12 классов/полисеров (`10.8.1.x`); при старте `vpn-webapp` применяется `15/18`.

---

## 5. Отложенные задачи (требуют короткого окна обслуживания)
1. **SE1 (`KRNL-5830`, `PKGS-7392`):** установлено ядро `5.15.0-204-generic` (активно `5.15.0-203-generic`), ожидается плановый `reboot` + обновление 4 пакетов `docker-ce*` и очистка старых пакетов ядер.
2. **RU (`PKGS-7392`):** ожидает обновление ~28 пакетов (включая `docker-ce`, `containerd.io`, `amneziawg-dkms`, `dnsmasq`) в окно обслуживания.
3. **Опционально на будущее:** перевод `sudoers` с `NOPASSWD: ALL` на узкий whitelist команд (`docker`, `tc`, `awg`) и ротация/аудит неиспользуемых сервисных юнитов.

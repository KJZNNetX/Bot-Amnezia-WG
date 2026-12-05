<div align="center">

# 🚀 KJZNNETx VPN Control Plane & WebApp (v1.1.0)

**Multi-server VPN infrastructure control plane (`AmneziaWG`, `WireGuard`, `Xray`) built with FastAPI, Telegram Mini Apps, deterministic Linux `tc` traffic shaping, and Zero-Shell mTLS Node-Agents.**

[![CI](https://github.com/KJZNNetX/Bot-Amnezia-WG/actions/workflows/ci.yml/badge.svg)](https://github.com/KJZNNetX/Bot-Amnezia-WG/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Control%20Plane-009688?style=flat-square&logo=fastapi&logoColor=white)
![Transport](https://img.shields.io/badge/Transport-Zero--Shell%20mTLS-10b981?style=flat-square)
![License](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)

🇺🇸 **English** · [🇷🇺 Русская версия](./README_RU.md)

[Architecture](#-architecture--security) · [Traffic Shaping (`tc`)](#-traffic-shaping-linux-tc) · [Features](#-core-capabilities) · [Showcase](#-interface-showcase) · [Deployment](#-quick-start) · [Configuration](#-environment-configuration)

</div>

---

## 🏗️ Architecture & Security

KJZNNETx separates the **central control plane** (Telegram bot + FastAPI WebApp + SQLite WAL state) from **managed VPN nodes**, minimizing lateral-movement risk and eliminating interactive shell execution between hosts.

```text
┌───────────────────────────────┐        mTLS (TLS 1.3 / X.509)         ┌────────────────────────────────┐
│   Controller Node             │ ────────────────────────────────────▶ │   Managed VPN Node             │
│                               │   LifoQueue keep-alive + TCP_NODELAY  │                                │
│  • Telegram Bot (bot.py)      │   Strict JSON Operation Allowlist     │  • agent/node_agent.py (:9443) │
│  • FastAPI CRM & /client UI   │ ◀──────────────────────────────────── │  • Least-privilege sudoers     │
│  • SQLite (WAL) + Scheduler   │        Host & Peer Telemetry          │  • WireGuard / AmneziaWG       │
│  • GPG AES-256 Backups        │                                       │  • Linux tc (HTB + Ingress)    │
└───────────────────────────────┘   (SSH ControlMaster fallback opt.)   └────────────────────────────────┘
```

### 1. Zero-Shell mTLS Node-Agent (`agent/node_agent.py`, `vpn/agent_client.py`)
* **No Interactive SSH Required:** Managed nodes expose a lightweight HTTPS server authenticated via mutual TLS (`NODE_AGENT_CA`, `NODE_AGENT_CERT`, `NODE_AGENT_KEY`). Once mTLS is active, controller SSH keys on remote nodes can be revoked entirely.
* **Low-Latency Connection Pooling:** `vpn/agent_client.py` maintains a thread-safe `queue.LifoQueue` pool of persistent HTTP/1.1 keep-alive TLS sockets with `TCP_NODELAY`, avoiding TLS handshake overhead across concurrent FastAPI workers.
* **Strict Allowlist Execution:** The agent validates every parameter (interface name, container name, IPv4 CIDR/address, traffic-control profile) and dispatches only allowlisted operations (`awg`/`wg show`, peer management, `tc` shaping rules, host metrics, and systemd/Docker service lifecycle) with zero shell interpolation.
* **SSH ControlMaster Fallback (`vpn/transport.py`):** Nodes without `NODE_X_AGENT` automatically fall back to multiplexed SSH with mandatory `StrictHostKeyChecking=yes` verified against `known_hosts`.

### 2. Traffic Shaping (`Linux tc`) (`vpn/qos.py`)
Per-peer bandwidth governance runs natively in the Linux kernel using `iproute2` (`tc`):
* **Egress / Download (`HTB`):** Hierarchical Token Bucket classes configured with strict `rate == ceil` to prevent burst overbooking and stabilize throughput under shared load.
* **Ingress / Upload (`Ingress Policing`):** Per-IP ingress filters with `action drop` above configured rate tiers (`10`, `30`, `50`, `100` Mbps, unlimited, or suspended).
* **Boot-Time Reconciliation:** Stored per-peer limits are automatically re-applied across all active nodes on WebApp startup.

### 3. Control Plane Security & Persistence
* **Dual Authentication (`webapp/auth.py`):**
  * **Telegram Mini App:** Cryptographic HMAC-SHA256 validation of `X-Telegram-Init-Data` with `auth_date` freshness checks.
  * **Browser CRM Session:** `POST /api/auth/login` exchanges `ADMIN_API_KEY` (via constant-time `hmac.compare_digest`) for a signed `HttpOnly`, `SameSite=Lax` cookie, protected by per-IP sliding-window rate limiting and lockout.
* **HTTP Hardening (`webapp/main.py`):** Strict `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, and `Referrer-Policy` headers; localhost-only Uvicorn binding (`127.0.0.1:8080`) behind a TLS reverse proxy.
* **Encrypted Backups (`tasks.py`, `scripts/backup.sh`):** Hot SQLite `.backup` snapshots packaged and encrypted with GPG AES-256 (`BACKUP_ENCRYPTION_KEY`); plaintext database transmission is blocked by default when no key is configured.
* **Systemd Sandboxing & CI:** Production units use `NoNewPrivileges=true` and `ProtectSystem=full`; [ci.yml](.github/workflows/ci.yml) enforces `ruff`, `compileall`, `bandit` SAST, and `23` `pytest` security & CRM tests.

---

## 🌟 Core Capabilities

### 📱 Admin WebApp CRM (`/`)
* **Real-Time Fleet Telemetry:** Live CPU, RAM, disk, RX/TX bandwidth counters, service health, active connection counts, and 24-hour historical system/network charts per node.
* **Subscriber & Key Lifecycle:** Search, dynamic per-node filtering, bulk actions, peer metadata cards, `.conf` / `vpn://` / QR export, and key regeneration.
* **Waiting Room & Peer Discovery:** Automatic name import from `/opt/amnezia/awg/clientsTable`, unbound peer queue, and Telegram user registration workflow.
* **Operations & Audit:** Support ticket queue with Telegram delivery, targeted broadcasts, searchable admin audit log (`audit`), threshold alerts, and formula-injection-safe CSV exports.

### 👤 Client Portal (`/client`) & Telegram Bot (`bot.py`)
* **Self-Service Mini App:** Unified subscription status, per-device traffic telemetry, IDOR-protected device renaming, platform setup guides, and integrated support chat.
* **Admin Bot Commands:** Live cluster status summary, 24h utilization charts, multi-target latency diagnostics, and manual encrypted backup trigger.

---

## 📸 Interface Showcase

<div align="center">

| 🤖 Telegram Bot (`/start`) | 📱 WebApp Dashboard (`v1.1.0`) |
|:---:|:---:|
| <img src="docs/screenshots/01_telegram_bot.png" width="380" alt="Telegram Bot" /> | <img src="docs/screenshots/02_dashboard.png" width="380" alt="Dashboard" /> |

| 👥 Subscriber Directory & Node Filters | 📦 Bulk Subscriber Actions |
|:---:|:---:|
| <img src="docs/screenshots/03_subscribers.png" width="380" alt="Subscribers" /> | <img src="docs/screenshots/10_batch_operations.png" width="380" alt="Batch Operations" /> |

| ⚙️ Node Services & Diagnostics | 📊 24h System Telemetry (CPU / RAM) |
|:---:|:---:|
| <img src="docs/screenshots/04_server_control.png" width="380" alt="Server Control" /> | <img src="docs/screenshots/05_chart_system.png" width="380" alt="CPU and RAM Chart" /> |

| 🌐 24h Network Throughput (RX / TX) | 👤 Subscriber Card & Telemetry |
|:---:|:---:|
| <img src="docs/screenshots/06_chart_network.png" width="380" alt="Network Bandwidth Chart" /> | <img src="docs/screenshots/07_user_card.png" width="380" alt="User Details Card" /> |

| 📄 Configuration Export (`.conf`) | 📲 QR Provisioning |
|:---:|:---:|
| <img src="docs/screenshots/11_user_config_text.png" width="380" alt="User Config Text" /> | <img src="docs/screenshots/12_user_config_qr.png" width="380" alt="User Config QR" /> |

| 🚪 Waiting Room & Peer Queue | 💬 Support Tickets |
|:---:|:---:|
| <img src="docs/screenshots/13_waiting_room.png" width="380" alt="Waiting Room" /> | <img src="docs/screenshots/14_tickets_list.png" width="380" alt="Tickets List" /> |

| 🧑‍💻 Ticket Conversation | 📢 System Broadcast |
|:---:|:---:|
| <img src="docs/screenshots/15_ticket_chat.png" width="380" alt="Ticket Chat" /> | <img src="docs/screenshots/16_broadcast.png" width="380" alt="Broadcast" /> |

| 📋 Security Audit Log | ⚙️ Thresholds, Sync & Encrypted Backups |
|:---:|:---:|
| <img src="docs/screenshots/17_audit_log.png" width="380" alt="Audit Log" /> | <img src="docs/screenshots/18_settings_backups.png" width="380" alt="Settings and Backups" /> |

| 🔐 API-Key Browser Login (`HttpOnly`) | 📱 Client Portal (`/client`) |
|:---:|:---:|
| <img src="docs/screenshots/19_admin_login.png" width="380" alt="Admin Login" /> | <img src="docs/screenshots/20_client_cabinet.png" width="380" alt="Client Mini App Cabinet" /> |

</div>

---

## 📁 Project Structure

```text
├── agent/node_agent.py       # Isolated mTLS HTTP agent for managed VPN nodes
├── bot.py                    # Telegram bot entrypoint (webhook / polling)
├── config.py                 # Typed environment loader & dynamic NODE_1..20 parser
├── manage.py                 # CLI wizard (setup, add-node, list-nodes, test) + GeoIP name suggestion
├── tasks.py                  # Background scheduler (metrics, alerts, encrypted backups)
├── db/                       # Modular SQLite (WAL) layer (users, tickets, audit, system)
├── handlers/                 # Telegram admin & client handlers with RBAC decorators
├── vpn/                      # Node transport (mTLS pool + SSH), peer sync, tc QoS, monitoring
├── webapp/                   # FastAPI app, HMAC/session auth, modular routers/, static/ UI
├── scripts/backup.sh         # Local encrypted snapshot script
└── tests/                    # Automated security & CRM test suite (pytest)
```

---

## 📋 Requirements

* **OS:** Ubuntu 22.04 / 24.04 LTS or Debian 11 / 12
* **Python:** 3.10, 3.11, or 3.12
* **Container Runtime:** Docker Engine + WireGuard / AmneziaWG container (`amnezia-awg2`, `amnezia-awg`, or `wg`)
* **System Packages:** `iproute2`, `qrencode`, `curl`, `gnupg`

---

## 🚀 Quick Start

```bash
git clone https://github.com/KJZNNetX/Bot-Amnezia-WG.git /opt/vpn_bot
cd /opt/vpn_bot
chmod +x install.sh update.sh
./install.sh
```

`install.sh` verifies dependencies, creates `.venv`, initializes restricted directories (`data/` `0700`, `.env` `0600`), and launches the setup wizard (`manage.py`).

### CLI Management (`manage.py`)
```bash
python3 manage.py setup       # Interactive setup & automatic cryptographic secret generation
python3 manage.py add-node    # Enroll a local/remote node (with GeoIP country auto-suggestion)
python3 manage.py list-nodes  # Inspect configured nodes and live availability
python3 manage.py test        # Run environment, database, and connectivity diagnostics
```

### Start Services
```bash
sudo systemctl restart vpn-bot vpn-webapp
```

---

## 🖥️ Dynamic Nodes & mTLS Agent

Up to **20 nodes** (`NODE_1`..`NODE_20`) can be registered declaratively:

```dotenv
NODE_1="⚡ Entry Node (Main)|local|22|root|amnezia-awg2|awg0"
NODE_2="🛡️ Exit Node 2|198.51.100.20|2223|vpn_remote|amnezia-awg|awg0"
```

### Enabling Zero-Shell mTLS
1. Deploy `agent/node_agent.py` on the target node as a dedicated systemd service running under an unprivileged user with a narrow `sudoers` policy and mTLS certificates.
2. Configure controller credentials in `.env`:
   ```dotenv
   NODE_AGENT_CA=/path/to/certs/ca.crt
   NODE_AGENT_CERT=/path/to/certs/controller.crt
   NODE_AGENT_KEY=/path/to/certs/controller.key
   NODE_2_AGENT=https://198.51.100.20:9443
   ```
3. Restrict TCP port `9443` in your firewall to the controller's IP address, then revoke controller SSH access on the target node.

---

## ⚙️ Environment Configuration

| Variable | Required | Description |
| :--- | :---: | :--- |
| `BOT_TOKEN` | **Yes** | Telegram Bot API token from `@BotFather`. |
| `ADMIN_ID` | **Yes** | Primary administrator numeric Telegram ID. |
| `ADMIN_IDS` | No | Comma-separated list of authorized admin Telegram IDs. |
| `WEBHOOK_SECRET` | **Yes** | Secret token validating `X-Telegram-Bot-Api-Secret-Token`. |
| `ADMIN_API_KEY` | Recommended | API key for browser CRM login (`/api/auth/login`) and API calls. |
| `BACKUP_ENCRYPTION_KEY` | Recommended | Passphrase for GPG AES-256 encrypted database backups. |
| `WEBHOOK_URL` | No | Public HTTPS origin of the WebApp reverse proxy. |
| `VPN_SUBNET` | No | Allowed VPN IPv4 subnet (default: `10.8.0.0/16`). |
| `GROUP_CHAT_ID` | No | Optional Telegram group ID for membership enforcement (`0` to disable). |
| `NODE_1`..`NODE_20` | No | Node definitions (`ALIAS\|HOST\|PORT\|USER\|CONTAINER\|IFACE`). |
| `NODE_1_AGENT`..`NODE_20_AGENT` | No | mTLS Node-Agent URL (`https://IP:9443`) per node. |
| `NODE_AGENT_CA` / `CERT` / `KEY` | No | Certificate authority and client TLS credentials for mTLS agents. |
| `PROJECT_NAME` / `DEVELOPER_*` | No | Branding and attribution metadata displayed in the UI. |

---

## 🧪 Testing & CI

Run the security and CRM test suite locally or on the controller host:

```bash
BOT_TOKEN="123:dummy_bot_token" ADMIN_ID="1" ADMIN_API_KEY="ci_test_key_ci_test_key_ci_test_key" \
  NODE_1="Node|local|22|root|amnezia-awg|awg0" .venv/bin/pytest -v
```

---

## 📄 License

Distributed under the [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).

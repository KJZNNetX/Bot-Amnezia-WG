<div align="center">

# 🚀 KJZNNETx VPN Control Plane & WebApp (v2.0.0 — Pure Go)

**Multi-server VPN infrastructure control plane (`AmneziaWG`, `WireGuard`, `Xray`) compiled into zero-dependency static Go binaries (`CGO_ENABLED=0`) with embedded Telegram Mini Apps, deterministic Linux `tc` traffic shaping, and Zero-Shell mTLS Node-Agents.**

[![CI](https://github.com/KJZNNetX/Bot-Amnezia-WG/actions/workflows/ci.yml/badge.svg)](https://github.com/KJZNNetX/Bot-Amnezia-WG/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-Static%20CGO__ENABLED%3D0-00ADD8?style=flat-square&logo=go&logoColor=white)
![Memory](https://img.shields.io/badge/RAM-~15%20MB%20Control%20%7C%201.4%20MB%20Agent-10b981?style=flat-square)
![Transport](https://img.shields.io/badge/Transport-Zero--Shell%20mTLS-0ea5e9?style=flat-square)
![License](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)

🇺🇸 **English** · [🇷🇺 Русская версия](./README_RU.md)

[Architecture](#-architecture--security) · [Traffic Shaping (`tc`)](#-traffic-shaping-linux-tc) · [Features](#-core-capabilities) · [Showcase](#-interface-showcase) · [Deployment](#-quick-start) · [Configuration](#-environment-configuration)

</div>

---

## 🏗️ Architecture & Security

KJZNNETx separates the **central control plane** (single static Go binary `vpn-control` embedding the Admin CRM, `/client` portal, Telegram Bot router, pure-Go PNG chart renderer, and SQLite WAL engine) from **managed VPN nodes** (`vpn-node-agent`), eliminating runtime interpreter overhead (~15 MB total RAM on the controller, ~1.4 MB RAM on edge nodes) and removing interactive shell execution between hosts.

```text
┌──────────────────────────────────┐       mTLS (TLS 1.3 / X.509)        ┌─────────────────────────────────┐
│   Controller Node (vpn-control)  │ ───────────────────────────────────▶ │   Managed VPN Node              │
│                                  │   net/http keep-alive + TCP_NODELAY  │                                 │
│  • HTTP CRM & /client (embed.FS) │   Strict JSON Operation Allowlist    │  • bin/vpn-node-agent (:9443)   │
│  • Telegram Webhook & Bot Router │ ◀─────────────────────────────────── │  • Least-privilege sudoers      │
│  • Pure-Go SQLite (WAL) + Cron   │        Host & Peer Telemetry         │  • WireGuard / AmneziaWG        │
│  • Pure-Go PNG Charts + GPG AES  │                                      │  • Linux tc (HTB + Ingress)     │
└──────────────────────────────────┘   (SSH ControlMaster fallback opt.)  └─────────────────────────────────┘
```

### 1. Zero-Shell mTLS Node-Agent (`cmd/vpn-node-agent`, `internal/nodeagent`)
* **No Interactive SSH Required:** Managed nodes run a ~7 MB static Go binary exposing an HTTPS endpoint authenticated via mutual TLS (`tls.RequireAndVerifyClientCert` using `NODE_AGENT_CA`, `NODE_AGENT_CERT`, `NODE_AGENT_KEY`) and optional source-IP pinning (`AGENT_ALLOWED_CLIENT_IP`). Once mTLS is active, controller SSH keys on remote nodes can be revoked entirely.
* **Low-Latency Connection Pooling:** `internal/vpn` uses a persistent Go `http.Transport` pool with keep-alive TLS sockets and `TCP_NODELAY`, eliminating TLS handshake latency across concurrent requests.
* **Strict Allowlist Execution:** Every input parameter (interface name, container name, IPv4 CIDR/address, traffic-control profile) is validated before invoking `exec.CommandContext` directly (never `/bin/sh`) across a narrow allowlist (`awg`/`wg show`, peer lifecycle, `tc` shaping rules, `/proc` host telemetry, and service status/restart).
* **SSH ControlMaster Fallback:** Nodes without `NODE_X_AGENT` automatically fall back to multiplexed SSH with mandatory `StrictHostKeyChecking=yes` verified against `known_hosts`.

### 2. Traffic Shaping (`Linux tc`) (`internal/vpn`)
Per-peer bandwidth governance runs natively in the Linux kernel using `iproute2` (`tc`):
* **Egress / Download (`HTB`):** Deterministic Hierarchical Token Bucket class derivation (`GetClassId`) configured with strict `rate == ceil` to prevent burst overbooking and stabilize throughput under shared load.
* **Ingress / Upload (`Ingress Policing`):** Per-IP ingress filters with `action drop` above configured rate tiers (`10`, `30`, `50`, `100` Mbps, unlimited, or restricted).
* **Boot-Time Reconciliation:** Stored per-peer limits are automatically reconciled across all active nodes on controller startup.

### 3. Control Plane Security & Persistence
* **Dual Authentication (`internal/webapp/auth.go`):**
  * **Telegram Mini App:** Cryptographic HMAC-SHA256 validation of `X-Telegram-Init-Data` with `auth_date` freshness checks.
  * **Browser CRM Session:** `POST /api/auth/login` exchanges `ADMIN_API_KEY` (via `subtle.ConstantTimeCompare`, header-only — URL query keys are rejected) for a signed `HttpOnly`, `SameSite=Lax` cookie, protected by per-IP lockout (`429`) and sliding-window API rate limiting.
* **HTTP Hardening (`internal/webapp/server.go`):** Strict `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy` headers; localhost-only listener (`127.0.0.1:8080`) behind a TLS reverse proxy, with static UI assets compiled directly into the binary via `//go:embed`.
* **Pure-Go SQLite WAL & Encrypted Backups (`internal/db`, `internal/tasks`):** Cgo-free SQLite (`modernc.org/sqlite`) configured with `WAL` and `busy_timeout`, paired with hot snapshots encrypted via GPG AES-256 (`BACKUP_ENCRYPTION_KEY`); unencrypted database transmission is blocked by default.
* **Systemd Sandboxing & CI:** Production units run under `NoNewPrivileges=true` and `ProtectSystem=full`; [ci.yml](.github/workflows/ci.yml) enforces `gofmt -s`, `go vet`, `staticcheck`, `go test -race ./...`, and static `CGO_ENABLED=0` builds.

---

## 🌟 Core Capabilities

### 📱 Admin WebApp CRM (`/`)
* **Real-Time Fleet Telemetry:** Concurrent live CPU, RAM, disk, RX/TX bandwidth sampling, service health, active connection counts, and 24-hour historical system/network charts per node.
* **Subscriber & Key Lifecycle:** Search, dynamic per-node filtering, bulk actions, peer metadata cards, `.conf` / `vpn://` (`qCompress`) / pure-Go QR PNG export, and key regeneration.
* **Waiting Room & Peer Discovery:** Automatic name import from `/opt/amnezia/awg/clientsTable`, unbound peer queue, and Telegram user registration workflow.
* **Operations & Audit:** Support ticket queue with attachment path-traversal protection and Telegram delivery, targeted broadcasts, searchable admin audit log (`audit`), threshold alerts, and formula-injection-safe CSV exports.

### 👤 Client Portal (`/client`) & Telegram Bot (`internal/bot`)
* **Self-Service Mini App:** Unified subscription status, per-device traffic telemetry, IDOR-protected device renaming, platform setup guides, and integrated support chat.
* **Admin Bot Commands:** Live cluster status summary, pure-Go rendered 24h utilization PNG charts (zero Python/Matplotlib dependencies), multi-target latency diagnostics, and manual encrypted backup trigger.

---

## 📸 Interface Showcase

<div align="center">

| 🤖 Telegram Bot (`/start`) | 📱 WebApp Dashboard |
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
├── cmd/
│   ├── vpn-control/          # Unified controller binary (serve, bot, set-webhook, setup, add-node, list-nodes, test)
│   └── vpn-node-agent/       # Standalone Zero-Shell mTLS agent binary for managed VPN nodes (:9443)
├── internal/
│   ├── bot/                  # Telegram Bot webhook/polling router, RBAC, multi-step admin & client flows
│   ├── charts/               # Pure-Go 24h CPU/RAM PNG chart renderer
│   ├── cli/                  # Interactive setup wizard, diagnostics, and GeoIP node name suggestion
│   ├── config/               # Typed .env loader & dynamic NODE_1..20 parser
│   ├── db/                   # Cgo-free SQLite (WAL) store, auto-migrations, users, tickets, audit
│   ├── nodeagent/            # Strict mTLS server, operation allowlists, /proc metrics, tc & Docker runner
│   ├── tasks/                # Background telemetry sampler, webhook self-healing monitor, GPG backups
│   ├── tgapi/                # Lightweight Telegram Bot API HTTP client
│   ├── vpn/                  # mTLS keep-alive client pool, SSH fallback, peer sync, tc QoS, vpn:// builder
│   └── webapp/               # Hardened net/http CRM & /client API routers, HMAC/cookie auth, rate limiters
├── webapp/
│   ├── embed.go              # //go:embed static/* bundle compiled into vpn-control
│   └── static/               # Frontend UI assets for Admin CRM (index.html) and Client Portal (client.html)
└── scripts/backup.sh         # Local encrypted snapshot utility
```

---

## 📋 Requirements

* **OS:** Ubuntu 22.04 / 24.04 LTS or Debian 11 / 12
* **Build Toolchain:** Go (automatically installed by `install.sh` if absent; zero runtime dependencies once built)
* **Container Runtime:** Docker Engine + WireGuard / AmneziaWG container (`amnezia-awg2`, `amnezia-awg`, or `wg`)
* **System Packages:** `iproute2`, `curl`, `gnupg`

---

## 🚀 Quick Start

```bash
git clone https://github.com/KJZNNetX/Bot-Amnezia-WG.git /opt/vpn_bot
cd /opt/vpn_bot
chmod +x install.sh update.sh
./install.sh
```

`install.sh` verifies system packages, compiles static binaries (`bin/vpn-control` and `bin/vpn-node-agent`), initializes restricted directories (`data/` `0700`, `.env` `0600`), and launches the setup wizard.

### CLI Management (`bin/vpn-control`)
```bash
./bin/vpn-control setup         # Interactive setup & automatic cryptographic secret generation
./bin/vpn-control add-node      # Enroll a local/remote node (with GeoIP country auto-suggestion)
./bin/vpn-control list-nodes    # Inspect configured nodes and live availability
./bin/vpn-control test          # Run environment, database, and connectivity diagnostics
./bin/vpn-control set-webhook   # Update Telegram webhook URL (e.g. from tunnel rotation hooks)
```

### Start Services
```bash
sudo systemctl restart vpn-webapp vpn-bot
```

---

## 🖥️ Dynamic Nodes & mTLS Agent

Up to **20 nodes** (`NODE_1`..`NODE_20`) can be registered declaratively:

```dotenv
NODE_1="⚡ Entry Node (Main)|local|22|root|amnezia-awg2|awg0"
NODE_2="🛡️ Exit Node 2|198.51.100.20|2223|vpn_remote|amnezia-awg|awg0"
```

### Enabling Zero-Shell mTLS
1. Copy the static `bin/vpn-node-agent` binary to `/opt/vpn-node-agent/vpn-node-agent` on the target node and run it as a dedicated systemd service under an unprivileged user with a narrow `sudoers` policy and mTLS certificates.
2. Configure controller credentials in `.env`:
   ```dotenv
   NODE_AGENT_CA=/path/to/certs/ca.crt
   NODE_AGENT_CERT=/path/to/certs/controller.crt
   NODE_AGENT_KEY=/path/to/certs/controller.key
   NODE_2_AGENT=https://198.51.100.20:9443
   ```
3. Restrict TCP port `9443` in your firewall (and `AGENT_ALLOWED_CLIENT_IP`) to the controller's IP address, then revoke controller SSH access on the target node.

---

## ⚙️ Environment Configuration

| Variable | Required | Description |
| :--- | :---: | :--- |
| `BOT_TOKEN` | **Yes** | Telegram Bot API token from `@BotFather`. |
| `ADMIN_ID` | **Yes** | Primary administrator numeric Telegram ID. |
| `ADMIN_IDS` | No | Comma-separated list of authorized admin Telegram IDs. |
| `WEBHOOK_SECRET` | **Yes** | Secret token validating `X-Telegram-Bot-Api-Secret-Token`. |
| `ADMIN_API_KEY` | Recommended | API key for browser CRM login (`/api/auth/login`) and `X-API-Key` header requests. |
| `BACKUP_ENCRYPTION_KEY` | Recommended | Passphrase for GPG AES-256 encrypted database backups. |
| `WEBHOOK_URL` | No | Public HTTPS origin of the WebApp reverse proxy. |
| `VPN_SUBNET` | No | Allowed VPN IPv4 subnet (default: `10.8.0.0/16`). |
| `GROUP_CHAT_ID` | No | Optional Telegram group ID for membership enforcement (`0` to disable). |
| `NODE_1`..`NODE_20` | No | Node definitions (`ALIAS\|HOST\|PORT\|USER\|CONTAINER\|IFACE`). |
| `NODE_1_AGENT`..`NODE_20_AGENT` | No | mTLS Node-Agent URL (`https://IP:9443`) per node. |
| `NODE_AGENT_CA` / `CERT` / `KEY` | No | Certificate authority and client TLS credentials for mTLS agents. |
| `PROJECT_NAME` / `DEVELOPER_*` | No | Branding and attribution metadata displayed in the UI. |

---

## 🧪 Testing & Static Build

Run the unit, security, and race-detector test suite and compile static binaries:

```bash
go vet ./...
go test -v -race ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/vpn-control ./cmd/vpn-control
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/vpn-node-agent ./cmd/vpn-node-agent
```

---

## 📄 License

Distributed under the [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).

#!/bin/bash
# ==============================================================================
# VPN Control Plane & WebApp (Go) — Автоматический установщик (Debian/Ubuntu)
# ==============================================================================

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${BLUE}=====================================================${NC}"
echo -e "${BLUE}    🚀 Установка KJZNNETx VPN Control Plane (Go)     ${NC}"
echo -e "${BLUE}=====================================================${NC}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CURRENT_USER="$(whoami)"

echo -e "${YELLOW}📂 Рабочая директория:${NC} $SCRIPT_DIR"
echo -e "${YELLOW}👤 Пользователь:${NC} $CURRENT_USER"

echo -e "\n${BLUE}📦 [1/5] Проверка и установка системных пакетов...${NC}"
sudo apt update -y
sudo apt install -y git curl gnupg iproute2 ca-certificates tar

if ! command -v docker &> /dev/null; then
    echo -e "${YELLOW}⚠️ Docker не обнаружен! Устанавливаем официальный Docker...${NC}"
    curl -fsSL https://get.docker.com | sh
    sudo usermod -aG docker "$CURRENT_USER"
    echo -e "${GREEN}✓ Docker установлен, пользователь $CURRENT_USER добавлен в группу docker${NC}"
else
    echo -e "${GREEN}✓ Docker уже установлен${NC}"
fi

echo -e "\n${BLUE}🐹 [2/5] Получение статических бинарников (GitHub Release или локальная сборка)...${NC}"
mkdir -p "$SCRIPT_DIR/bin"
ARCH="$(dpkg --print-architecture)"
case "$ARCH" in
    amd64|arm64) ;;
    *) ARCH="amd64" ;;
esac

DOWNLOADED=0
REL_BASE="https://github.com/KJZNNetX/Bot-Amnezia-WG/releases/latest/download"
if curl -fsSL "${REL_BASE}/SHA256SUMS" -o /tmp/vpn_sha256sums 2>/dev/null \
   && curl -fsSL "${REL_BASE}/vpn-control-linux-${ARCH}" -o "/tmp/vpn-control-linux-${ARCH}" 2>/dev/null \
   && curl -fsSL "${REL_BASE}/vpn-node-agent-linux-${ARCH}" -o "/tmp/vpn-node-agent-linux-${ARCH}" 2>/dev/null; then
    if (cd /tmp && grep -E "linux-${ARCH}$" /tmp/vpn_sha256sums | sha256sum -c - >/dev/null 2>&1); then
        mv -f "/tmp/vpn-control-linux-${ARCH}" "$SCRIPT_DIR/bin/vpn-control"
        mv -f "/tmp/vpn-node-agent-linux-${ARCH}" "$SCRIPT_DIR/bin/vpn-node-agent"
        chmod 755 "$SCRIPT_DIR/bin/vpn-control" "$SCRIPT_DIR/bin/vpn-node-agent"
        DOWNLOADED=1
        echo -e "${GREEN}✓ Готовые бинарники скачаны из GitHub Releases и проверены по SHA-256${NC}"
    fi
    rm -f /tmp/vpn_sha256sums "/tmp/vpn-control-linux-${ARCH}" "/tmp/vpn-node-agent-linux-${ARCH}"
fi

if [ "$DOWNLOADED" -eq 0 ]; then
    export PATH="/usr/local/go/bin:$HOME/.local/go/bin:$PATH"
    if ! command -v go &> /dev/null; then
        GO_JSON="$(curl -fsSL 'https://go.dev/dl/?mode=json')"
        GO_VER="$(printf '%s' "$GO_JSON" | grep -oE '"version": *"go[0-9.]+"' | head -n1 | cut -d'"' -f4)"
        echo -e "${YELLOW}⬇️ Устанавливаем ${GO_VER} (${ARCH})...${NC}"
        curl -fsSL "https://go.dev/dl/${GO_VER}.linux-${ARCH}.tar.gz" -o /tmp/go.tar.gz
        sudo rm -rf /usr/local/go
        sudo tar -C /usr/local -xzf /tmp/go.tar.gz
        rm -f /tmp/go.tar.gz
        export PATH="/usr/local/go/bin:$PATH"
    fi
    cd "$SCRIPT_DIR"
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$SCRIPT_DIR/bin/vpn-control" ./cmd/vpn-control
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$SCRIPT_DIR/bin/vpn-node-agent" ./cmd/vpn-node-agent
    chmod 755 "$SCRIPT_DIR/bin/vpn-control" "$SCRIPT_DIR/bin/vpn-node-agent"
    echo -e "${GREEN}✓ Статические бинарники bin/vpn-control и bin/vpn-node-agent собраны локально${NC}"
fi

echo -e "\n${BLUE}⚙️ [3/5] Подготовка директорий и конфигурации...${NC}"
mkdir -p "$SCRIPT_DIR/data/configs"
chmod 700 "$SCRIPT_DIR/data"

if [ ! -f "$SCRIPT_DIR/.env" ]; then
    cp "$SCRIPT_DIR/.env.example" "$SCRIPT_DIR/.env"
    chmod 600 "$SCRIPT_DIR/.env"
    echo -e "${YELLOW}⚙️ Файл .env создан из шаблона.${NC}"
    read -p "Хотите пройти пошаговую настройку токена и серверов прямо сейчас? (Y/n): " RUN_SETUP
    RUN_SETUP=${RUN_SETUP:-y}
    if [[ "$RUN_SETUP" =~ ^[YyДд]$ ]]; then
        "$SCRIPT_DIR/bin/vpn-control" setup
    else
        echo -e "${YELLOW}⚠️ Настройте .env вручную перед запуском, либо выполните: ./bin/vpn-control setup${NC}"
    fi
else
    echo -e "${GREEN}✓ Файл .env уже существует${NC}"
    echo -e "${BLUE}💡 Для управления серверами используйте:${NC} ./bin/vpn-control add-node"
fi

echo -e "\n${BLUE}🔧 [4/5] Настройка единой системной службы Systemd (vpn-webapp)...${NC}"

sudo bash -c "cat <<EOF > /etc/systemd/system/vpn-webapp.service
[Unit]
Description=KJZNNETx VPN Control Plane, WebApp & Bot (Go)
After=network.target docker.service

[Service]
Type=simple
User=$CURRENT_USER
WorkingDirectory=$SCRIPT_DIR
ExecStart=$SCRIPT_DIR/bin/vpn-control serve --host 127.0.0.1 --port 8080
Restart=always
RestartSec=3
MemoryMax=256M
NoNewPrivileges=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
EOF"

sudo systemctl daemon-reload
sudo systemctl enable vpn-webapp
if systemctl is-enabled vpn-bot >/dev/null 2>&1; then
    sudo systemctl disable --now vpn-bot || true
fi

echo -e "${GREEN}✓ Единая служба vpn-webapp (WebApp + Bot + Scheduler + Webhook Monitor) настроена${NC}"

echo -e "\n${BLUE}🏁 [5/5] Завершение установки...${NC}"
echo -e "${GREEN}=====================================================${NC}"
echo -e "${GREEN}  🎉 Установка успешно завершена!                   ${NC}"
echo -e "${GREEN}=====================================================${NC}"
echo -e "Чтобы запустить сервис прямо сейчас, выполните:"
echo -e "${YELLOW}  sudo systemctl restart vpn-webapp${NC}"
echo -e "Для просмотра логов:"
echo -e "${YELLOW}  journalctl -u vpn-webapp -f${NC}"

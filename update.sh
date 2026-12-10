#!/bin/bash
# ==============================================================================
# VPN Control Plane & WebApp (Go) — Скрипт быстрого обновления
# ==============================================================================

set -e

GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
export PATH="/usr/local/go/bin:$HOME/.local/go/bin:$PATH"

echo -e "${BLUE}🔄 Получение обновлений из Git...${NC}"
git pull

echo -e "\n${BLUE}🐹 Обновление статических Go-бинарников...${NC}"
mkdir -p "$SCRIPT_DIR/bin"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
REL_BASE="https://github.com/KJZNNetX/Bot-Amnezia-WG/releases/latest/download"
UPDATED=0
if curl -fsSL "${REL_BASE}/SHA256SUMS" -o /tmp/vpn_sha256sums 2>/dev/null \
   && curl -fsSL "${REL_BASE}/vpn-control-linux-${ARCH}" -o "/tmp/vpn-control-linux-${ARCH}" 2>/dev/null \
   && curl -fsSL "${REL_BASE}/vpn-node-agent-linux-${ARCH}" -o "/tmp/vpn-node-agent-linux-${ARCH}" 2>/dev/null; then
    if (cd /tmp && grep -E "linux-${ARCH}$" /tmp/vpn_sha256sums | sha256sum -c - >/dev/null 2>&1); then
        chmod 755 "/tmp/vpn-control-linux-${ARCH}" "/tmp/vpn-node-agent-linux-${ARCH}"
        mv -f "/tmp/vpn-control-linux-${ARCH}" "$SCRIPT_DIR/bin/vpn-control"
        mv -f "/tmp/vpn-node-agent-linux-${ARCH}" "$SCRIPT_DIR/bin/vpn-node-agent"
        UPDATED=1
        echo -e "${GREEN}✓ Бинарники обновлены из GitHub Releases (SHA-256 OK)${NC}"
    fi
    rm -f /tmp/vpn_sha256sums "/tmp/vpn-control-linux-${ARCH}" "/tmp/vpn-node-agent-linux-${ARCH}"
fi
if [ "$UPDATED" -eq 0 ]; then
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$SCRIPT_DIR/bin/vpn-control.new" ./cmd/vpn-control
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$SCRIPT_DIR/bin/vpn-node-agent.new" ./cmd/vpn-node-agent
    chmod 755 "$SCRIPT_DIR/bin/vpn-control.new" "$SCRIPT_DIR/bin/vpn-node-agent.new"
    mv -f "$SCRIPT_DIR/bin/vpn-control.new" "$SCRIPT_DIR/bin/vpn-control"
    mv -f "$SCRIPT_DIR/bin/vpn-node-agent.new" "$SCRIPT_DIR/bin/vpn-node-agent"
fi

echo -e "\n${BLUE}🚀 Перезапуск службы vpn-webapp...${NC}"
sudo systemctl restart vpn-webapp

echo -e "\n${GREEN}✓ Обновление успешно установлено!${NC}"
sudo systemctl status vpn-webapp --no-pager -l | head -n 12

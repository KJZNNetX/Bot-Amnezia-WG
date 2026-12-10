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

echo -e "\n${BLUE}🐹 Пересборка статических Go-бинарников...${NC}"
mkdir -p "$SCRIPT_DIR/bin"
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$SCRIPT_DIR/bin/vpn-control.new" ./cmd/vpn-control
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$SCRIPT_DIR/bin/vpn-node-agent.new" ./cmd/vpn-node-agent
chmod 755 "$SCRIPT_DIR/bin/vpn-control.new" "$SCRIPT_DIR/bin/vpn-node-agent.new"
mv -f "$SCRIPT_DIR/bin/vpn-control.new" "$SCRIPT_DIR/bin/vpn-control"
mv -f "$SCRIPT_DIR/bin/vpn-node-agent.new" "$SCRIPT_DIR/bin/vpn-node-agent"

echo -e "\n${BLUE}🚀 Перезапуск служб...${NC}"
sudo systemctl restart vpn-webapp vpn-bot

echo -e "\n${GREEN}✓ Обновление успешно установлено!${NC}"
sudo systemctl status vpn-webapp --no-pager -l | head -n 12
echo "---"
sudo systemctl status vpn-bot --no-pager -l | head -n 12

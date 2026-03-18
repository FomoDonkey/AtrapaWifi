#!/bin/bash
# ============================================
# AtrapaWifi - Kali Linux Installer
# ============================================

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${CYAN}"
echo "╔══════════════════════════════════════════╗"
echo "║       AtrapaWifi - Installer             ║"
echo "║       WiFi Security Auditing Tool        ║"
echo "╚══════════════════════════════════════════╝"
echo -e "${NC}"

# Check root
if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}[!] Run as root: sudo bash install.sh${NC}"
    exit 1
fi

echo -e "${YELLOW}[*] Updating package lists...${NC}"
apt-get update -qq

echo -e "${YELLOW}[*] Installing system dependencies...${NC}"
apt-get install -y -qq \
    aircrack-ng \
    hashcat \
    hcxdumptool \
    hcxtools \
    wireless-tools \
    net-tools \
    iw \
    python3 \
    python3-pip \
    python3-venv \
    macchanger \
    2>/dev/null

echo -e "${YELLOW}[*] Installing Python dependencies...${NC}"
pip3 install flask flask-socketio eventlet --break-system-packages 2>/dev/null || \
pip3 install flask flask-socketio eventlet

# Create captures directory
mkdir -p captures
chmod 777 captures

# Symlink to Kali's rockyou if our copy doesn't exist
ROCKYOU_KALI="/usr/share/wordlists/rockyou.txt"
ROCKYOU_LOCAL="wordlists/rockyou.txt"
if [ ! -f "$ROCKYOU_LOCAL" ]; then
    if [ -f "$ROCKYOU_KALI" ]; then
        echo -e "${YELLOW}[*] Linking Kali's rockyou.txt...${NC}"
        ln -sf "$ROCKYOU_KALI" "$ROCKYOU_LOCAL"
    elif [ -f "${ROCKYOU_KALI}.gz" ]; then
        echo -e "${YELLOW}[*] Extracting Kali's rockyou.txt...${NC}"
        gunzip -k "${ROCKYOU_KALI}.gz" 2>/dev/null || true
        ln -sf "$ROCKYOU_KALI" "$ROCKYOU_LOCAL"
    fi
fi

# Verify tools
echo ""
echo -e "${CYAN}[*] Verifying installed tools:${NC}"
for tool in airmon-ng airodump-ng aireplay-ng aircrack-ng hashcat hcxdumptool hcxpcapngtool; do
    if command -v $tool &>/dev/null; then
        ver=$($tool --help 2>&1 | head -1 || echo "installed")
        echo -e "  ${GREEN}[✓] $tool${NC}"
    else
        echo -e "  ${RED}[✗] $tool - NOT FOUND${NC}"
    fi
done

echo ""
echo -e "${GREEN}╔══════════════════════════════════════════╗"
echo -e "║  Installation complete!                  ║"
echo -e "║  Run: sudo python3 app.py                ║"
echo -e "║  Open: http://localhost:5000              ║"
echo -e "╚══════════════════════════════════════════╝${NC}"

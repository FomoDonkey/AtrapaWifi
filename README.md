<p align="center">
  <img src="https://img.shields.io/badge/Platform-Kali%20Linux-557C94?style=for-the-badge&logo=kalilinux&logoColor=white" alt="Kali Linux"/>
  <img src="https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+"/>
  <img src="https://img.shields.io/badge/Flask-3.1-000000?style=for-the-badge&logo=flask&logoColor=white" alt="Flask"/>
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="License"/>
  <img src="https://img.shields.io/badge/Version-2.0-blueviolet?style=for-the-badge" alt="Version"/>
</p>

<h1 align="center">AtrapaWifi v2.0</h1>

<p align="center">
  <strong>Professional WiFi Security Auditing Tool with Real-Time Web Interface</strong>
</p>

<p align="center">
  A modular penetration testing framework that unifies <code>aircrack-ng</code>, <code>hashcat</code>, and <code>hcxdumptool</code> into a single cyberpunk-themed dashboard for authorized WiFi security assessments.
</p>

---

## Overview

AtrapaWifi automates the full WPA/WPA2 auditing workflow — from monitor mode and network discovery to handshake/PMKID capture and GPU-accelerated cracking — through a real-time web UI powered by Flask and Socket.IO.

**Key value:** Reduces the multi-tool CLI workflow to a guided, visual process while preserving full control over attack parameters.

### What it can audit

| Target | Method | Feasibility |
|--------|--------|-------------|
| WPA2-PSK with weak passwords | Dictionary / Rules / Brute-force | High |
| ISP default passwords (pattern-based) | Targeted wordlists + masks | High |
| Short numeric passwords (8-10 digits) | Mask attack `?d?d?d?d?d?d?d?d` | Medium |
| WPA2 with strong random passwords (15+ chars) | Any | Very Low |
| WPA3 (SAE) | Not applicable | Not vulnerable |
| WPA2-Enterprise (802.1X) | Not applicable | Out of scope |

---

## Features

### Dual Capture Paths

- **4-Way Handshake** — Deauthentication-based capture via `aireplay-ng` + `airodump-ng`. Requires at least one connected client.
- **PMKID Attack** — Clientless extraction via `hcxdumptool`. Works on ~60% of routers (2018 technique).

### Dual Cracking Engines

| Engine | Mode | Speed | Best For |
|--------|------|-------|----------|
| **aircrack-ng** | CPU dictionary | ~2K-10K keys/s | Quick checks with small wordlists |
| **hashcat** | GPU dictionary | ~50K-500K+ keys/s | Large wordlists (rockyou) |
| **hashcat** | GPU + rules | ×64 multiplier | Variations (capitalize, append digits, etc.) |
| **hashcat** | GPU mask/brute-force | Pattern-dependent | Numeric or known-length passwords |

### Real-Time Web Dashboard

Six-tab interface with live Socket.IO updates:

| Tab | Purpose |
|-----|---------|
| **Setup** | Interface selection, monitor mode, GPU info |
| **Scanner** | Network discovery with signal strength, security type, client count |
| **Capture** | Handshake & PMKID capture with live status |
| **Crack** | Attack configuration with real-time progress (speed, %, ETA) |
| **Terminal** | Color-coded operation log |
| **Learn** | Educational content on WiFi security, protection, and legal info |

---

## Architecture

```
AtrapaWifi/
├── app.py                     # Flask + Socket.IO server, REST API, WebSocket events
├── install.sh                 # Automated Kali Linux installer
├── requirements.txt           # Python dependencies
├── modules/
│   ├── interface.py           # Monitor mode management (airmon-ng)
│   ├── scanner.py             # Network discovery (airodump-ng / iw fallback)
│   ├── handshake.py           # Handshake + PMKID capture
│   └── cracker.py             # aircrack-ng + hashcat attack orchestration
├── templates/
│   └── index.html             # Single-page application
├── static/
│   ├── css/style.css          # Cyberpunk theme (glassmorphism, neon accents)
│   └── js/app.js              # Frontend logic + Socket.IO client
├── wordlists/                 # Bundled dictionaries
│   ├── rockyou.txt            # 14.3M passwords
│   ├── wifi_routers_default.txt
│   ├── top_wifi_passwords.txt
│   ├── spanish_common.txt
│   └── numeric_8digit.txt
└── captures/                  # Generated .cap / .hc22000 files
```

### Data Flow

```
Monitor Mode → Scan Networks → Select Target → Capture (Handshake | PMKID)
                                                         ↓
                                              .cap / .hc22000 file
                                                         ↓
                                        Crack (aircrack-ng | hashcat)
                                                         ↓
                                           Password Found | Exhausted
```

### Module Responsibilities

| Module | Class | External Tools | Role |
|--------|-------|----------------|------|
| `interface.py` | `InterfaceManager` | `airmon-ng`, `iw` | Enable/disable monitor mode, list adapters |
| `scanner.py` | `WiFiScanner` | `airodump-ng`, `iw` | Network discovery, signal analysis, client detection |
| `handshake.py` | `HandshakeCapture` | `airodump-ng`, `aireplay-ng`, `hcxdumptool`, `hcxpcapngtool` | 4-way handshake + PMKID capture, format conversion |
| `cracker.py` | `WiFiCracker` | `aircrack-ng`, `hashcat` | Dictionary, rules, and brute-force attacks with progress parsing |

---

## Installation

### Prerequisites

- **Kali Linux** (recommended) or any Debian-based distro with wireless tools
- **WiFi adapter** with monitor mode and packet injection support
- **Python 3.10+**
- **GPU** (optional, for hashcat acceleration)

### Quick Start

```bash
git clone https://github.com/FomoDonkey/AtrapaWifi.git
cd AtrapaWifi
sudo bash install.sh
sudo python3 app.py
```

Open **http://localhost:5000** in your browser.

### What `install.sh` does

1. Installs system packages: `aircrack-ng`, `hashcat`, `hcxdumptool`, `hcxtools`, `wireless-tools`, `iw`, `net-tools`
2. Installs Python dependencies from `requirements.txt`
3. Creates the `captures/` directory
4. Links Kali's bundled `rockyou.txt` if no local copy exists
5. Verifies all tools are available

### Manual Installation

```bash
# System dependencies
sudo apt update && sudo apt install -y aircrack-ng hashcat hcxdumptool hcxtools wireless-tools iw net-tools python3 python3-pip

# Python dependencies
pip3 install flask flask-socketio eventlet

# Wordlists
sudo gunzip /usr/share/wordlists/rockyou.txt.gz 2>/dev/null
cp /usr/share/wordlists/rockyou.txt wordlists/ 2>/dev/null

# Run
sudo python3 app.py
```

---

## Usage

### 1. Setup

Select your wireless interface and enable monitor mode. The tool will kill interfering processes automatically.

### 2. Scan

Choose a scan duration (3-60 seconds) and discover nearby networks. Results show SSID, signal strength, encryption type, channel, and connected clients.

### 3. Capture

Select a target network, then choose your capture method:

- **Handshake** — Best when clients are connected. Sends deauth packets to force re-authentication.
- **PMKID** — Use when no clients are visible. Extracts PMKID directly from the router.

### 4. Crack

Select a capture file and configure your attack:

| Attack Type | When to Use |
|-------------|-------------|
| **aircrack-ng + wordlist** | Quick test with small wordlist |
| **hashcat dictionary** | Large wordlist with GPU acceleration |
| **hashcat + rules** | Expand wordlist ×64 with transformations |
| **hashcat mask** | Known password pattern (e.g., 8 digits) |

### 5. Results

On success, the password is displayed in a modal with copy functionality. All operations are logged in the Terminal tab.

---

## API Reference

### REST Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/interfaces` | List wireless adapters |
| `POST` | `/api/monitor/start` | Enable monitor mode |
| `POST` | `/api/monitor/stop` | Disable monitor mode |
| `POST` | `/api/scan` | Start network scan |
| `POST` | `/api/scan/stop` | Stop active scan |
| `GET` | `/api/wordlists` | List available dictionaries |
| `GET` | `/api/captures` | List capture files |
| `GET` | `/api/hashcat/info` | hashcat version and GPU info |

### Socket.IO Events

| Direction | Event | Description |
|-----------|-------|-------------|
| Client → Server | `capture_handshake` | Start handshake capture |
| Client → Server | `capture_pmkid` | Start PMKID capture |
| Client → Server | `stop_capture` | Stop active capture |
| Client → Server | `crack_aircrack` | Start aircrack-ng attack |
| Client → Server | `crack_hashcat` | Start hashcat attack |
| Client → Server | `stop_crack` | Stop active attack |
| Server → Client | `capture_status` | Capture progress update |
| Server → Client | `crack_progress` | Attack progress (speed, %, ETA) |
| Server → Client | `crack_success` | Password found |
| Server → Client | `crack_failed` | Wordlist exhausted |
| Server → Client | `crack_error` | Error occurred |

---

## Security Considerations

### Input Validation

- **BSSID**: Regex-validated MAC address format
- **Interface names**: Alphanumeric characters only
- **Wordlist paths**: `os.path.basename()` prevents path traversal
- **Hashcat masks**: Whitelist of valid mask characters (`?d`, `?l`, `?u`, `?a`, `?s`, `?h`)
- **Capture files**: Restricted to the `captures/` directory

### Process Management

- Subprocesses created with `os.setsid` for clean group termination
- All child processes killed via `os.killpg` on stop/timeout
- SIGKILL fallback after SIGTERM timeout

---

## Legal Disclaimer

> **This tool is intended for authorized security testing and educational purposes only.**
>
> Unauthorized access to computer networks is illegal under the Computer Fraud and Abuse Act (CFAA), the Computer Misuse Act, and equivalent laws worldwide. **Always obtain explicit written authorization** before testing any network you do not own.
>
> The authors assume no liability for misuse. Use responsibly and ethically.

---

## Tech Stack

| Layer | Technology |
|-------|------------|
| Backend | Python 3.10+, Flask 3.1, Flask-SocketIO 5.5, eventlet |
| Frontend | HTML5, CSS3 (custom properties, glassmorphism), Vanilla JS, Socket.IO |
| Fonts | Orbitron, Rajdhani, JetBrains Mono |
| WiFi Tools | aircrack-ng, hashcat, hcxdumptool, hcxtools, airmon-ng |
| Platform | Kali Linux (Debian-based) |

---

## Contributing

Contributions are welcome. Please open an issue first to discuss proposed changes.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/your-feature`)
3. Commit your changes
4. Push to the branch
5. Open a Pull Request

---

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

---

<p align="center">
  <sub>Built for educational purposes and authorized penetration testing.</sub>
</p>

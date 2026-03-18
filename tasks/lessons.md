# AtrapaWifi v2.0 - Lessons Learned

## Architecture (Kali Edition)
- airmon-ng sometimes creates `wlan0mon`, sometimes renames to `wlan0` in monitor mode — must detect dynamically
- airodump-ng CSV output has two sections separated by blank lines: APs first, then clients
- `os.setsid` + `os.killpg` is the reliable way to kill subprocess groups on Linux
- hashcat output parsing needs status lines; use `--status --status-timer 2` for periodic updates
- hashcat returns exit code 0=cracked, 1=exhausted — also check potfile with `--show`

## Attack Methods
- **Handshake capture**: Need client connected. Deauth forces reconnect → capture 4-way handshake
- **PMKID**: No client needed! hcxdumptool grabs PMKID from AP's first EAPOL frame (2018 technique)
- **aircrack-ng**: CPU-only, ~2K-10K passwords/sec, reliable
- **hashcat**: GPU-accelerated, 50K-500K+/sec, supports rules that multiply wordlist effectiveness
- **hashcat rules (best64.rule)**: Applies 64 transformations per password (capitalize, reverse, append digits, etc.)

## Effectiveness Reality
- With rockyou.txt (14M passwords) + hashcat GPU: ~70%+ of weak WiFi passwords crack
- PMKID works on ~60% of WPA2 routers (depends on manufacturer)
- WPA3 (SAE) is immune to offline dictionary attacks
- Strong random passwords (15+ chars) are practically uncrackable
- ISP default passwords that are random hex/numeric are NOT in wordlists

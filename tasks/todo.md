# AtrapaWifi v2.0 - Kali Linux Edition

## Completed
- [x] Full rewrite for Kali Linux with professional tools
- [x] Interface manager (monitor mode via airmon-ng)
- [x] Network scanner (airodump-ng with CSV parsing)
- [x] 4-way handshake capture (airodump-ng + aireplay-ng deauth)
- [x] PMKID attack (hcxdumptool - no client needed)
- [x] aircrack-ng cracker (CPU dictionary attack)
- [x] hashcat cracker (GPU-accelerated: dictionary, rules, brute-force/mask)
- [x] Automatic .cap to .hc22000 conversion (hcxpcapngtool)
- [x] Real-time progress parsing from aircrack-ng and hashcat
- [x] Cyberpunk UI with all new tabs (Setup, Scanner, Capture, Crack, Terminal, Learn)
- [x] Wordlists: rockyou.txt (14.3M), wifi defaults, spanish, numeric, top wifi
- [x] Install script for Kali (install.sh)
- [x] Educational "Learn" section with honest limitations
- [x] Socket.IO real-time events with eventlet background tasks

## To Test on Kali
- [ ] Test monitor mode enable/disable
- [ ] Test airodump-ng scan + CSV parsing
- [ ] Test handshake capture + deauth
- [ ] Test PMKID capture
- [ ] Test aircrack-ng cracking
- [ ] Test hashcat GPU cracking

"""
WiFi Network Scanner - Kali Linux Edition
Uses airodump-ng for professional network discovery.
Falls back to iw/iwlist on non-monitor interfaces.
"""

import subprocess
import re
import os
import time
import signal
import tempfile
import shutil


class WiFiScanner:
    def __init__(self):
        self._scan_process = None
        self._networks = []
        self._clients = {}

    def scan(self, interface, duration=10):
        """Scan for networks using airodump-ng (monitor mode) or iw (managed)."""
        if not interface:
            return []

        try:
            check = subprocess.run(
                ["iw", "dev", interface, "info"],
                capture_output=True, text=True, timeout=5
            )
            if "monitor" in check.stdout.lower():
                return self._scan_airodump(interface, duration)
            else:
                return self._scan_iw(interface)
        except Exception:
            return self._scan_iw(interface)

    def _scan_airodump(self, interface, duration=10):
        """Scan using airodump-ng with CSV output parsing."""
        tmpdir = tempfile.mkdtemp(prefix="atrapa_")
        prefix = os.path.join(tmpdir, "scan")
        proc = None

        try:
            proc = subprocess.Popen(
                [
                    "airodump-ng",
                    "--write", prefix,
                    "--write-interval", "1",
                    "--output-format", "csv",
                    "--band", "abg",
                    interface
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                preexec_fn=os.setsid
            )

            self._scan_process = proc
            time.sleep(duration)

            # Stop airodump
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            except (ProcessLookupError, OSError):
                try:
                    proc.terminate()
                except Exception:
                    pass

            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)

        except Exception:
            if proc and proc.poll() is None:
                try:
                    proc.kill()
                    proc.wait(timeout=3)
                except Exception:
                    pass

        # Parse CSV output
        csv_file = f"{prefix}-01.csv"
        networks = []
        clients = {}

        if os.path.exists(csv_file):
            networks, clients = self._parse_airodump_csv(csv_file)

        # Cleanup temp files
        try:
            shutil.rmtree(tmpdir, ignore_errors=True)
        except Exception:
            pass

        self._networks = networks
        self._clients = clients
        return networks

    def _parse_airodump_csv(self, csv_file):
        """Parse airodump-ng CSV output file."""
        networks = []
        clients = {}
        section = "ap"

        try:
            with open(csv_file, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()

                    if not line:
                        continue

                    if line.startswith("Station MAC"):
                        section = "client"
                        continue
                    if line.startswith("BSSID"):
                        section = "ap"
                        continue

                    parts = [p.strip() for p in line.split(",")]

                    if section == "ap" and len(parts) >= 14:
                        bssid = parts[0].strip()
                        if not re.match(r'^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$', bssid):
                            continue

                        try:
                            power = int(parts[8].strip())
                        except (ValueError, IndexError):
                            power = -100
                        signal_pct = min(max(2 * (power + 100), 0), 100)

                        try:
                            channel = int(parts[3].strip())
                        except (ValueError, IndexError):
                            channel = 0

                        speed = parts[4].strip() if len(parts) > 4 else ""
                        encryption = parts[5].strip() if len(parts) > 5 else ""
                        cipher = parts[6].strip() if len(parts) > 6 else ""
                        auth = parts[7].strip() if len(parts) > 7 else ""
                        ssid = parts[13].strip() if len(parts) > 13 else ""

                        if not ssid:
                            ssid = f"[Hidden: {bssid}]"

                        security = self._get_security_string(encryption, cipher, auth)

                        networks.append({
                            "ssid": ssid,
                            "bssid": bssid,
                            "signal": signal_pct,
                            "power": power,
                            "channel": channel,
                            "speed": speed,
                            "encryption": encryption,
                            "cipher": cipher,
                            "auth": auth,
                            "security": security,
                            "clients": 0,
                            "has_client": False,
                        })

                    elif section == "client" and len(parts) >= 6:
                        client_mac = parts[0].strip()
                        ap_bssid = parts[5].strip() if len(parts) > 5 else ""

                        if re.match(r'^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$', client_mac):
                            if ap_bssid not in clients:
                                clients[ap_bssid] = []
                            clients[ap_bssid].append({
                                "mac": client_mac,
                                "power": parts[3].strip() if len(parts) > 3 else "N/A",
                            })

            # Update client counts
            for net in networks:
                bssid = net["bssid"]
                if bssid in clients:
                    net["clients"] = len(clients[bssid])
                    net["has_client"] = True

        except Exception:
            pass

        networks.sort(key=lambda x: x["signal"], reverse=True)
        return networks, clients

    def _get_security_string(self, encryption, cipher, auth):
        if "WPA3" in encryption or "SAE" in auth:
            return "WPA3"
        if "WPA2" in encryption:
            if "WPA" in encryption and "WPA2" in encryption:
                return f"WPA/WPA2 {cipher}"
            return f"WPA2 {cipher}"
        if "WPA" in encryption:
            return f"WPA {cipher}"
        if "WEP" in encryption:
            return "WEP"
        if "OPN" in encryption:
            return "Open"
        return encryption

    def _scan_iw(self, interface):
        """Fallback scan using iw (no monitor mode needed)."""
        try:
            result = subprocess.run(
                ["iw", "dev", interface, "scan"],
                capture_output=True, text=True, timeout=30
            )
            return self._parse_iw_output(result.stdout)
        except Exception:
            try:
                result = subprocess.run(
                    ["iwlist", interface, "scan"],
                    capture_output=True, text=True, timeout=30
                )
                return self._parse_iwlist_output(result.stdout)
            except Exception:
                return []

    def _parse_iw_output(self, output):
        networks = []
        current = {}

        for line in output.split("\n"):
            line = line.strip()

            bss_match = re.match(r"BSS\s+([0-9a-fA-F:]+)", line)
            if bss_match:
                if current.get("bssid"):
                    networks.append(current)
                current = {
                    "ssid": "", "bssid": bss_match.group(1), "signal": 0,
                    "power": -100, "channel": 0, "security": "Open",
                    "clients": 0, "has_client": False, "encryption": "",
                    "cipher": "", "auth": "", "speed": "",
                }
                continue

            if "SSID:" in line:
                ssid = line.split("SSID:", 1)[-1].strip()
                if ssid:
                    current["ssid"] = ssid

            if "signal:" in line:
                sig_match = re.search(r"(-?\d+\.?\d*)\s*dBm", line)
                if sig_match:
                    power = float(sig_match.group(1))
                    current["power"] = int(power)
                    current["signal"] = min(max(int(2 * (power + 100)), 0), 100)

            if "primary channel:" in line or "channel" in line.lower():
                ch_match = re.search(r"(\d+)", line)
                if ch_match:
                    current["channel"] = int(ch_match.group(1))

            if "WPA" in line:
                current["security"] = "WPA2" if "Version: 2" in line else "WPA"
            if "RSN" in line:
                current["security"] = "WPA2"
            if "WEP" in line:
                current["security"] = "WEP"

        if current.get("bssid"):
            networks.append(current)

        for net in networks:
            if not net["ssid"]:
                net["ssid"] = f"[Hidden: {net['bssid']}]"

        networks.sort(key=lambda x: x["signal"], reverse=True)
        return networks

    def _parse_iwlist_output(self, output):
        networks = []
        current = {}

        for line in output.split("\n"):
            line = line.strip()

            if "Cell" in line and "Address:" in line:
                if current.get("bssid"):
                    networks.append(current)
                bssid = line.split("Address:")[-1].strip()
                current = {
                    "ssid": "", "bssid": bssid, "signal": 0, "power": -100,
                    "channel": 0, "security": "Open", "clients": 0,
                    "has_client": False, "encryption": "", "cipher": "",
                    "auth": "", "speed": "",
                }

            if "ESSID:" in line:
                ssid = line.split("ESSID:")[-1].strip().strip('"')
                current["ssid"] = ssid

            if "Signal level" in line:
                sig_match = re.search(r"(-?\d+)\s*dBm", line)
                if sig_match:
                    power = int(sig_match.group(1))
                    current["power"] = power
                    current["signal"] = min(max(2 * (power + 100), 0), 100)

            if "Channel:" in line:
                ch_match = re.search(r"Channel:(\d+)", line)
                if ch_match:
                    current["channel"] = int(ch_match.group(1))

            if "WPA2" in line:
                current["security"] = "WPA2"
            elif "WPA" in line:
                current["security"] = "WPA"
            elif "WEP" in line:
                current["security"] = "WEP"

        if current.get("bssid"):
            networks.append(current)

        networks.sort(key=lambda x: x["signal"], reverse=True)
        return networks

    def get_clients_for_network(self, bssid):
        return self._clients.get(bssid, [])

    def stop_scan(self):
        if self._scan_process and self._scan_process.poll() is None:
            try:
                os.killpg(os.getpgid(self._scan_process.pid), signal.SIGTERM)
            except (ProcessLookupError, OSError):
                try:
                    self._scan_process.kill()
                except Exception:
                    pass

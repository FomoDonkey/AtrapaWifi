"""
WiFi Interface Manager
Handles monitor mode enable/disable, interface detection, and MAC changing.
Requires: airmon-ng, iw, macchanger
"""

import subprocess
import re
import os


class InterfaceManager:
    def __init__(self):
        self.original_iface = None
        self.monitor_iface = None
        self.monitor_active = False

    def get_interfaces(self):
        """List all wireless interfaces."""
        interfaces = []
        try:
            result = subprocess.run(
                ["iw", "dev"],
                capture_output=True, text=True, timeout=5
            )
            current = {}
            for line in result.stdout.split("\n"):
                line = line.strip()
                if line.startswith("Interface"):
                    if current.get("name"):
                        interfaces.append(current)
                    current = {"name": line.split()[-1], "mode": "managed", "mac": "", "channel": ""}
                elif "type" in line:
                    current["mode"] = line.split()[-1]
                elif "addr" in line:
                    current["mac"] = line.split()[-1]
                elif "channel" in line:
                    ch_match = re.search(r"channel\s+(\d+)", line)
                    if ch_match:
                        current["channel"] = ch_match.group(1)
            if current.get("name"):
                interfaces.append(current)
        except Exception:
            # Fallback: parse /proc/net/wireless
            try:
                with open("/proc/net/wireless", "r") as f:
                    for line in f.readlines()[2:]:
                        iface = line.split(":")[0].strip()
                        if iface:
                            interfaces.append({
                                "name": iface,
                                "mode": "managed",
                                "mac": "",
                                "channel": ""
                            })
            except Exception:
                pass
        return interfaces

    def enable_monitor(self, interface):
        """Enable monitor mode on an interface."""
        try:
            # Kill interfering processes
            subprocess.run(
                ["airmon-ng", "check", "kill"],
                capture_output=True, text=True, timeout=10
            )

            # Enable monitor mode
            result = subprocess.run(
                ["airmon-ng", "start", interface],
                capture_output=True, text=True, timeout=15
            )

            output = result.stdout + result.stderr

            # Determine monitor interface name
            # airmon-ng may create wlan0mon or rename to wlan0mon
            mon_match = re.search(r"monitor mode.*enabled.*on\s+(\w+)", output, re.IGNORECASE)
            if mon_match:
                self.monitor_iface = mon_match.group(1)
            else:
                # Common naming conventions
                candidates = [f"{interface}mon", interface]
                for candidate in candidates:
                    check = subprocess.run(
                        ["iw", "dev", candidate, "info"],
                        capture_output=True, text=True, timeout=5
                    )
                    if "monitor" in check.stdout.lower():
                        self.monitor_iface = candidate
                        break

            if not self.monitor_iface:
                # Try manual approach
                subprocess.run(["ip", "link", "set", interface, "down"],
                              capture_output=True, timeout=5)
                subprocess.run(["iw", interface, "set", "monitor", "control"],
                              capture_output=True, timeout=5)
                subprocess.run(["ip", "link", "set", interface, "up"],
                              capture_output=True, timeout=5)
                self.monitor_iface = interface

            self.original_iface = interface
            self.monitor_active = True

            return {
                "success": True,
                "interface": self.monitor_iface,
                "message": f"Monitor mode enabled on {self.monitor_iface}"
            }

        except Exception as e:
            return {"success": False, "message": str(e)}

    def disable_monitor(self):
        """Disable monitor mode and restore managed mode."""
        if not self.monitor_iface:
            return {"success": False, "message": "No monitor interface active"}

        try:
            result = subprocess.run(
                ["airmon-ng", "stop", self.monitor_iface],
                capture_output=True, text=True, timeout=15
            )

            # Restart network manager
            subprocess.run(
                ["systemctl", "start", "NetworkManager"],
                capture_output=True, timeout=10
            )

            self.monitor_active = False
            iface = self.monitor_iface
            self.monitor_iface = None

            return {
                "success": True,
                "message": f"Monitor mode disabled on {iface}"
            }

        except Exception as e:
            return {"success": False, "message": str(e)}

    def get_status(self):
        """Get current interface status."""
        return {
            "monitor_active": self.monitor_active,
            "monitor_iface": self.monitor_iface,
            "original_iface": self.original_iface,
        }

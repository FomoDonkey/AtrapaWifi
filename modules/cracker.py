"""
WiFi Password Cracker - Kali Linux Edition
Uses aircrack-ng (CPU) and hashcat (GPU) for high-speed offline cracking.
"""

import subprocess
import os
import re
import time
import signal


class WiFiCracker:
    def __init__(self, socketio):
        self.socketio = socketio
        self._running = False
        self._process = None
        self._hashcat_available = self._check_hashcat()

    def _check_hashcat(self):
        try:
            result = subprocess.run(
                ["hashcat", "--version"],
                capture_output=True, text=True, timeout=5
            )
            return result.returncode == 0
        except Exception:
            return False

    def _emit(self, event, data):
        try:
            self.socketio.emit(event, data)
            self.socketio.sleep(0)
        except Exception:
            pass

    def stop(self):
        """Stop current cracking process."""
        self._running = False
        if self._process and self._process.poll() is None:
            try:
                os.killpg(os.getpgid(self._process.pid), signal.SIGTERM)
            except (ProcessLookupError, OSError):
                try:
                    self._process.terminate()
                except Exception:
                    pass
            try:
                self._process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    self._process.kill()
                    self._process.wait(timeout=3)
                except Exception:
                    pass

    def crack_aircrack(self, cap_file, wordlist_path, bssid=None):
        """Crack using aircrack-ng (CPU-based dictionary attack)."""
        self._running = True

        if not os.path.isfile(cap_file):
            self._emit("crack_error", {"message": "Capture file not found"})
            return

        if not os.path.isfile(wordlist_path):
            self._emit("crack_error", {"message": "Wordlist not found"})
            return

        # Count passwords in wordlist
        total = 0
        try:
            wc = subprocess.run(["wc", "-l", wordlist_path],
                               capture_output=True, text=True, timeout=30)
            parts = wc.stdout.strip().split()
            if parts:
                total = int(parts[0])
        except (IndexError, ValueError, Exception):
            total = 0

        self._emit("crack_started", {
            "attack": "aircrack-ng",
            "total": total,
            "wordlist": os.path.basename(wordlist_path),
            "cap_file": os.path.basename(cap_file),
        })

        try:
            cmd = ["aircrack-ng", "-w", wordlist_path, "-l", "/dev/stdout"]
            if bssid:
                cmd.extend(["-b", bssid])
            cmd.append(cap_file)

            self._process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                preexec_fn=os.setsid,
                bufsize=1,
                universal_newlines=True
            )

            password = None
            last_progress_time = time.time()
            start_time = time.time()

            for line in iter(self._process.stdout.readline, ''):
                if not self._running:
                    self.stop()
                    self._emit("crack_stopped", {"message": "Stopped by user"})
                    return

                line = line.strip()
                if not line:
                    continue

                # Parse progress: "[00:00:11] 1234567/9999999 keys tested (1234.56 k/s)"
                progress_match = re.search(
                    r'\[(\d+:\d+:\d+)\]\s+([\d]+)/([\d]+)\s+keys.*?\(([\d.]+)\s*k/s\)',
                    line
                )
                if progress_match:
                    current = int(progress_match.group(2))
                    total_keys = int(progress_match.group(3))
                    speed = progress_match.group(4)
                    elapsed_str = progress_match.group(1)

                    percent = round(current / total_keys * 100, 2) if total_keys > 0 else 0

                    now = time.time()
                    if now - last_progress_time >= 0.5:
                        last_progress_time = now
                        self._emit("crack_progress", {
                            "current": current,
                            "total": total_keys,
                            "percent": percent,
                            "speed": f"{speed} k/s",
                            "elapsed": elapsed_str,
                            "password": "",
                        })

                # KEY FOUND! [ password123 ]
                key_match = re.search(r'KEY FOUND!\s*\[\s*(.+?)\s*\]', line)
                if key_match:
                    password = key_match.group(1)
                    break

                # Current passphrase: xyz
                pass_match = re.search(r'Current passphrase:\s*(.+)', line)
                if pass_match:
                    now = time.time()
                    if now - last_progress_time >= 0.3:
                        last_progress_time = now
                        self._emit("crack_progress", {
                            "current": 0,
                            "total": total,
                            "percent": 0,
                            "speed": "...",
                            "elapsed": "",
                            "password": pass_match.group(1).strip(),
                        })

            try:
                self._process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.stop()

            self._running = False
            elapsed = int(time.time() - start_time)

            if password:
                self._emit("crack_success", {
                    "password": password,
                    "method": "aircrack-ng",
                    "elapsed": elapsed,
                    "total": total,
                })
            else:
                self._emit("crack_failed", {
                    "total": total,
                    "message": "Password not found in wordlist",
                    "method": "aircrack-ng",
                    "elapsed": elapsed,
                })

        except Exception as e:
            self._running = False
            self._emit("crack_error", {"message": f"aircrack-ng error: {str(e)}"})

    def crack_hashcat(self, hash_file, wordlist_path, attack_mode="dictionary",
                      rules=False, mask=None):
        """Crack using hashcat (GPU-accelerated). Mode 22000 = WPA-PBKDF2-PMKID+EAPOL."""
        self._running = True

        if not self._hashcat_available:
            self._emit("crack_error", {"message": "hashcat not installed"})
            return

        if not os.path.isfile(hash_file):
            self._emit("crack_error", {"message": "Hash file not found"})
            return

        cmd = [
            "hashcat",
            "-m", "22000",
            hash_file,
            "--status",
            "--status-timer", "2",
            "--force",
            "-O",
        ]

        if attack_mode == "dictionary":
            if not wordlist_path or not os.path.isfile(wordlist_path):
                self._emit("crack_error", {"message": "Wordlist not found"})
                return
            cmd.extend(["-a", "0", wordlist_path])
            if rules:
                rules_file = "/usr/share/hashcat/rules/best64.rule"
                if os.path.isfile(rules_file):
                    cmd.extend(["-r", rules_file])

        elif attack_mode == "bruteforce":
            if mask:
                cmd.extend(["-a", "3", mask])
            else:
                cmd.extend(["-a", "3", "?d?d?d?d?d?d?d?d"])

        elif attack_mode == "combinator":
            if not wordlist_path or not os.path.isfile(wordlist_path):
                self._emit("crack_error", {"message": "Wordlist not found"})
                return
            cmd.extend(["-a", "1", wordlist_path, wordlist_path])

        self._emit("crack_started", {
            "attack": f"hashcat ({attack_mode})",
            "total": 0,
            "wordlist": os.path.basename(wordlist_path) if wordlist_path else mask or "N/A",
            "hash_file": os.path.basename(hash_file),
            "gpu": True,
        })

        try:
            self._process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                preexec_fn=os.setsid,
                bufsize=1,
                universal_newlines=True
            )

            password = None
            start_time = time.time()
            last_emit = 0

            for line in iter(self._process.stdout.readline, ''):
                if not self._running:
                    self.stop()
                    self._emit("crack_stopped", {"message": "Stopped by user"})
                    return

                line = line.strip()
                if not line:
                    continue

                # Parse hashcat status lines
                speed_match = re.search(r'Speed\.#\d+.*?:\s+([\d.]+\s*\w?H/s)', line)
                progress_match = re.search(r'Progress\.+:\s+(\d+)/(\d+)', line)
                eta_match = re.search(r'Time\.Estimated\.+:\s+(.+)', line)

                now = time.time()
                if now - last_emit >= 1:
                    last_emit = now
                    status = {}

                    if speed_match:
                        status["speed"] = speed_match.group(1)
                    if progress_match:
                        current = int(progress_match.group(1))
                        total_h = int(progress_match.group(2))
                        status["current"] = current
                        status["total"] = total_h
                        status["percent"] = round(current / total_h * 100, 2) if total_h > 0 else 0
                    if eta_match:
                        status["eta"] = eta_match.group(1).strip()

                    if status:
                        status["elapsed"] = f"{int(now - start_time)}s"
                        status["password"] = ""
                        self._emit("crack_progress", status)

                # KEY FOUND! style detection won't work for hashcat
                # hashcat prints cracked result as: full_hash:password
                # We rely on potfile check instead (more reliable)

            try:
                self._process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.stop()

            self._running = False
            elapsed = int(time.time() - start_time)

            # Always check potfile for cracked password (most reliable method)
            password = self._check_hashcat_potfile(hash_file)

            if password:
                self._emit("crack_success", {
                    "password": password,
                    "method": f"hashcat ({attack_mode})",
                    "elapsed": elapsed,
                    "total": 0,
                })
            else:
                exit_code = self._process.returncode if self._process else -1
                if exit_code == 1:
                    msg = "Exhausted - password not in wordlist"
                else:
                    msg = f"Password not found (exit code: {exit_code})"

                self._emit("crack_failed", {
                    "total": 0,
                    "message": msg,
                    "method": f"hashcat ({attack_mode})",
                    "elapsed": elapsed,
                })

        except Exception as e:
            self._running = False
            self._emit("crack_error", {"message": f"hashcat error: {str(e)}"})

    def _check_hashcat_potfile(self, hash_file):
        """Check hashcat potfile for cracked passwords."""
        try:
            result = subprocess.run(
                ["hashcat", "-m", "22000", hash_file, "--show", "--force"],
                capture_output=True, text=True, timeout=10
            )
            if result.stdout.strip():
                for line in result.stdout.strip().split("\n"):
                    parts = line.split(":")
                    if len(parts) >= 2:
                        password = parts[-1].strip()
                        if password:
                            return password
        except Exception:
            pass
        return None

    def get_hashcat_info(self):
        info = {
            "available": self._hashcat_available,
            "version": "",
            "devices": [],
        }

        if not self._hashcat_available:
            return info

        try:
            result = subprocess.run(
                ["hashcat", "--version"],
                capture_output=True, text=True, timeout=5
            )
            info["version"] = result.stdout.strip()
        except Exception:
            pass

        try:
            result = subprocess.run(
                ["hashcat", "-I", "--force"],
                capture_output=True, text=True, timeout=10
            )
            for line in result.stdout.split("\n"):
                if "Device" in line and "#" in line:
                    info["devices"].append(line.strip())
        except Exception:
            pass

        return info

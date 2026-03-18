"""
AtrapaWifi - WiFi Security Auditing Tool (Kali Linux Edition)
Professional-grade WiFi security auditor using aircrack-ng + hashcat.
Educational project for university.
"""

import os
import re
import subprocess
from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO, emit
from modules.interface import InterfaceManager
from modules.scanner import WiFiScanner
from modules.handshake import HandshakeCapture
from modules.cracker import WiFiCracker

app = Flask(__name__)
app.config["SECRET_KEY"] = os.urandom(24).hex()
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="eventlet")

iface_mgr = InterfaceManager()
scanner = WiFiScanner()
handshake = HandshakeCapture(socketio)
cracker = WiFiCracker(socketio)

# Valid BSSID pattern
BSSID_RE = re.compile(r'^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$')


def _resolve_wordlist(name):
    """Resolve wordlist name to safe path. Returns path or None."""
    if not name:
        return None
    base = os.path.basename(name)  # prevent path traversal
    path = os.path.join(os.path.dirname(__file__), "wordlists", base)
    if os.path.isfile(path):
        return path
    return None


def _validate_bssid(bssid):
    return bool(bssid and BSSID_RE.match(bssid))


# ==================== Pages ====================
@app.route("/")
def index():
    return render_template("index.html")


# ==================== Interface API ====================
@app.route("/api/interfaces", methods=["GET"])
def get_interfaces():
    interfaces = iface_mgr.get_interfaces()
    status = iface_mgr.get_status()
    return jsonify({"success": True, "interfaces": interfaces, "status": status})


@app.route("/api/monitor/start", methods=["POST"])
def start_monitor():
    data = request.json or {}
    iface = data.get("interface", "")
    if not iface or not re.match(r'^[\w]+$', iface):
        return jsonify({"success": False, "message": "Valid interface name required"})
    result = iface_mgr.enable_monitor(iface)
    return jsonify(result)


@app.route("/api/monitor/stop", methods=["POST"])
def stop_monitor():
    result = iface_mgr.disable_monitor()
    return jsonify(result)


# ==================== Scanner API ====================
@app.route("/api/scan", methods=["POST"])
def scan_networks():
    data = request.json or {}
    duration = min(max(int(data.get("duration", 10)), 3), 60)
    status = iface_mgr.get_status()
    iface = status.get("monitor_iface") or status.get("original_iface")

    if not iface:
        interfaces = iface_mgr.get_interfaces()
        if interfaces:
            iface = interfaces[0]["name"]
        else:
            return jsonify({"success": False, "message": "No WiFi interface found"})

    networks = scanner.scan(iface, duration=duration)
    return jsonify({
        "success": True,
        "networks": networks,
        "interface": iface,
        "monitor": status.get("monitor_active", False),
    })


@app.route("/api/scan/stop", methods=["POST"])
def stop_scan():
    scanner.stop_scan()
    return jsonify({"success": True})


# ==================== Handshake Capture API ====================
@socketio.on("capture_handshake")
def handle_capture(data):
    ssid = data.get("ssid", "")
    bssid = data.get("bssid", "")
    channel = data.get("channel", 1)

    if not ssid or not _validate_bssid(bssid):
        emit("capture_status", {"status": "error", "message": "Valid SSID and BSSID required"})
        return

    try:
        channel = int(channel)
    except (ValueError, TypeError):
        channel = 1

    status = iface_mgr.get_status()
    iface = status.get("monitor_iface")
    if not iface:
        emit("capture_status", {
            "status": "error",
            "message": "Monitor mode required. Enable it first."
        })
        return

    socketio.start_background_task(
        handshake.capture_handshake, iface, bssid, channel, ssid
    )


@socketio.on("capture_pmkid")
def handle_pmkid(data):
    ssid = data.get("ssid", "")
    bssid = data.get("bssid", "")
    channel = data.get("channel", 1)

    if not ssid or not _validate_bssid(bssid):
        emit("capture_status", {"status": "error", "message": "Valid SSID and BSSID required"})
        return

    try:
        channel = int(channel)
    except (ValueError, TypeError):
        channel = 1

    status = iface_mgr.get_status()
    iface = status.get("monitor_iface")
    if not iface:
        emit("capture_status", {
            "status": "error",
            "message": "Monitor mode required. Enable it first."
        })
        return

    socketio.start_background_task(
        handshake.capture_pmkid, iface, bssid, channel, ssid
    )


@socketio.on("stop_capture")
def handle_stop_capture():
    handshake.stop()
    emit("capture_status", {"status": "stopped", "message": "Capture stopped"})


# ==================== Cracker API ====================
@app.route("/api/wordlists", methods=["GET"])
def get_wordlists():
    wordlist_dir = os.path.join(os.path.dirname(__file__), "wordlists")
    wordlists = []
    if os.path.exists(wordlist_dir):
        for f in sorted(os.listdir(wordlist_dir)):
            if f.endswith(".txt"):
                path = os.path.join(wordlist_dir, f)
                size = os.path.getsize(path)
                if size == 0:
                    continue  # skip empty files
                count = 0
                try:
                    wc = subprocess.run(
                        ["wc", "-l", path],
                        capture_output=True, text=True, timeout=30
                    )
                    parts = wc.stdout.strip().split()
                    if parts:
                        count = int(parts[0])
                except Exception:
                    count = 0
                wordlists.append({"name": f, "size": size, "passwords": count})
    return jsonify({"success": True, "wordlists": wordlists})


@app.route("/api/captures", methods=["GET"])
def get_captures():
    captures = handshake.list_captures()
    return jsonify({"success": True, "captures": captures})


@app.route("/api/hashcat/info", methods=["GET"])
def hashcat_info():
    info = cracker.get_hashcat_info()
    return jsonify({"success": True, "info": info})


@socketio.on("crack_aircrack")
def handle_crack_aircrack(data):
    cap_file = data.get("cap_file", "")
    wordlist = data.get("wordlist", "")
    bssid = data.get("bssid", "")

    if not cap_file:
        emit("crack_error", {"message": "Capture file required"})
        return

    # Validate cap_file exists and is under captures dir
    captures_dir = os.path.join(os.path.dirname(__file__), "captures")
    if not os.path.isfile(cap_file) or not os.path.abspath(cap_file).startswith(os.path.abspath(captures_dir)):
        emit("crack_error", {"message": "Invalid capture file"})
        return

    wordlist_path = _resolve_wordlist(wordlist)
    if not wordlist_path:
        emit("crack_error", {"message": "Wordlist not found"})
        return

    if bssid and not _validate_bssid(bssid):
        bssid = None

    socketio.start_background_task(
        cracker.crack_aircrack, cap_file, wordlist_path, bssid
    )


@socketio.on("crack_hashcat")
def handle_crack_hashcat(data):
    hash_file = data.get("hash_file", "")
    wordlist = data.get("wordlist", "")
    mode = data.get("mode", "dictionary")
    rules = bool(data.get("rules", False))
    mask = data.get("mask", "")

    if not hash_file:
        emit("crack_error", {"message": "Hash file required"})
        return

    captures_dir = os.path.join(os.path.dirname(__file__), "captures")
    if not os.path.isfile(hash_file) or not os.path.abspath(hash_file).startswith(os.path.abspath(captures_dir)):
        emit("crack_error", {"message": "Invalid hash file"})
        return

    if mode not in ("dictionary", "bruteforce", "combinator"):
        emit("crack_error", {"message": "Invalid attack mode"})
        return

    wordlist_path = ""
    if wordlist:
        wordlist_path = _resolve_wordlist(wordlist)
        if not wordlist_path:
            emit("crack_error", {"message": "Wordlist not found"})
            return

    # Sanitize mask (only allow hashcat mask chars)
    if mask and not re.match(r'^[\?dluhsa\w]+$', mask):
        emit("crack_error", {"message": "Invalid mask pattern"})
        return

    socketio.start_background_task(
        cracker.crack_hashcat, hash_file, wordlist_path, mode, rules, mask
    )


@socketio.on("stop_crack")
def handle_stop_crack():
    cracker.stop()
    emit("crack_stopped", {"message": "Attack stopped by user"})


if __name__ == "__main__":
    print("\n" + "=" * 60)
    print("  AtrapaWifi v2.0 - Kali Linux Edition")
    print("  WiFi Security Auditing Tool")
    print("  aircrack-ng + hashcat powered")
    print("=" * 60)
    print("  Open http://localhost:5000 in your browser")
    print("  Run as root: sudo python3 app.py")
    print("=" * 60 + "\n")
    socketio.run(app, host="0.0.0.0", port=5000, debug=False)

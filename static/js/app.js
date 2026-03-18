/**
 * AtrapaWifi v2.0 - Kali Linux Edition
 * Professional WiFi Security Auditor
 */

const socket = io();
let selectedNetwork = null;
let selectedInterface = null;
let isCracking = false;
let lastCapFile = null;
let lastHashFile = null;

// ============ Utilities (defined first so they're available everywhere) ============
function esc(t) {
    if (t == null) return '';
    const d = document.createElement('div');
    d.textContent = String(t);
    return d.innerHTML;
}

function escAttr(t) {
    if (t == null) return '';
    return String(t).replace(/&/g,'&amp;').replace(/"/g,'&quot;').replace(/'/g,'&#39;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

function formatNum(n) {
    if (n == null || isNaN(n)) return '0';
    n = Number(n);
    if (n >= 1e6) return (n/1e6).toFixed(1)+'M';
    if (n >= 1e3) return (n/1e3).toFixed(1)+'K';
    return n.toLocaleString();
}

function formatSize(b) {
    if (b == null || isNaN(b)) return '0 B';
    b = Number(b);
    if (b >= 1073741824) return (b/1073741824).toFixed(1)+' GB';
    if (b >= 1048576) return (b/1048576).toFixed(1)+' MB';
    if (b >= 1024) return (b/1024).toFixed(1)+' KB';
    return b+' B';
}

function getSignalBars(signal) {
    const level = signal > 75 ? 4 : signal > 50 ? 3 : signal > 25 ? 2 : 1;
    const cls = level >= 3 ? 'active' : level === 2 ? 'medium' : 'weak';
    return [1,2,3,4].map(i => `<div class="signal-bar ${i <= level ? cls : ''}"></div>`).join('');
}

function $(id) { return document.getElementById(id); }

// ============ Tab Navigation (delegated) ============
document.querySelector('.nav-tabs').addEventListener('click', (e) => {
    const tab = e.target.closest('.nav-tab');
    if (!tab) return;
    const target = $(tab.dataset.tab);
    if (!target) return;
    document.querySelectorAll('.nav-tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    tab.classList.add('active');
    target.classList.add('active');
});

// ============ Interface Management ============
async function loadInterfaces() {
    try {
        const res = await fetch('/api/interfaces');
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();

        const list = $('interfaceList');
        if (!data.interfaces || data.interfaces.length === 0) {
            list.innerHTML = '<div class="empty-state"><p>No wireless interfaces found. Is your WiFi adapter connected?</p></div>';
            return;
        }

        list.innerHTML = data.interfaces.map(iface => {
            const name = escAttr(iface.name);
            return `
            <div class="network-item iface-item" data-name="${name}" style="grid-template-columns:1fr 120px 120px">
                <div class="network-ssid">
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/></svg>
                    <div>
                        <div>${esc(iface.name)}</div>
                        <div class="network-bssid">${esc(iface.mac || 'N/A')}</div>
                    </div>
                </div>
                <div class="network-auth ${iface.mode === 'monitor' ? 'auth-wpa2' : 'auth-open'}">${esc(iface.mode)}</div>
                <div class="network-channel">${iface.channel ? 'CH ' + iface.channel : ''}</div>
            </div>`;
        }).join('');

        // Click handled by delegated listener on #interfaceList (see init)

        // Update monitor status
        if (data.status && data.status.monitor_active) {
            $('monitorStatus').style.display = 'flex';
            $('monitorLabel').textContent = `MONITOR: ${data.status.monitor_iface}`;
            $('enableMonitorBtn').style.display = 'none';
            $('disableMonitorBtn').style.display = 'inline-flex';
        } else {
            $('monitorStatus').style.display = 'none';
            $('enableMonitorBtn').style.display = 'inline-flex';
            $('disableMonitorBtn').style.display = 'none';
        }
    } catch (e) {
        addLog(`Error loading interfaces: ${e.message}`, 'error');
    }
}

async function enableMonitor() {
    if (!selectedInterface) return;
    addLog(`Enabling monitor mode on ${selectedInterface}...`, 'info');
    showToast('Enabling monitor mode...', 'info');

    try {
        const res = await fetch('/api/monitor/start', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({interface: selectedInterface})
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();

        addLog(data.message || 'Done', data.success ? 'success' : 'error');
        showToast(data.message || 'Done', data.success ? 'success' : 'error');
    } catch (e) {
        addLog(`Error: ${e.message}`, 'error');
        showToast('Failed to enable monitor mode', 'error');
    }
    loadInterfaces();
}

async function disableMonitor() {
    addLog('Disabling monitor mode...', 'info');
    try {
        const res = await fetch('/api/monitor/stop', {method: 'POST'});
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        addLog(data.message || 'Done', data.success ? 'success' : 'error');
        showToast(data.message || 'Done', data.success ? 'success' : 'error');
    } catch (e) {
        addLog(`Error: ${e.message}`, 'error');
    }
    loadInterfaces();
}

// ============ Network Scanning ============
async function scanNetworks() {
    const btn = $('scanBtn');
    btn.disabled = true;
    btn.innerHTML = '<div class="radar" style="width:16px;height:16px"></div> SCANNING...';
    $('scanAnimation').classList.add('active');
    $('networkList').innerHTML = Array(5).fill('<div class="skeleton"></div>').join('');

    const duration = $('scanDuration').value;
    addLog(`Scanning for ${duration}s...`, 'info');

    try {
        const res = await fetch('/api/scan', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({duration: parseInt(duration)})
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();

        if (data.success) {
            displayNetworks(data.networks);
            $('networkCount').textContent = data.networks.length;
            addLog(`Found ${data.networks.length} networks${data.monitor ? ' (monitor mode)' : ' (managed mode)'}`, 'success');
            showToast(`${data.networks.length} networks found`, 'success');
        } else {
            addLog(`Scan failed: ${data.message || 'Unknown error'}`, 'error');
            showToast(data.message || 'Scan failed', 'error');
            $('networkList').innerHTML = '<div class="empty-state"><p>Scan failed. Check monitor mode.</p></div>';
        }
    } catch (e) {
        addLog(`Scan error: ${e.message}`, 'error');
        showToast('Scan error', 'error');
        $('networkList').innerHTML = '<div class="empty-state"><p>Connection error. Is the server running?</p></div>';
    }

    btn.disabled = false;
    btn.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/></svg> SCAN';
    $('scanAnimation').classList.remove('active');
}

function displayNetworks(networks) {
    const list = $('networkList');
    if (!networks || !networks.length) {
        list.innerHTML = '<div class="empty-state"><h3>No Networks Found</h3><p>Make sure monitor mode is enabled.</p></div>';
        return;
    }

    list.innerHTML = `
        <div class="network-list-header" style="grid-template-columns:1fr 100px 80px 110px 60px 60px">
            <span>SSID</span><span>BSSID</span><span>SIGNAL</span><span>SECURITY</span><span>CH</span><span>CLIENTS</span>
        </div>
    ` + networks.map((n, i) => {
        const signalBars = getSignalBars(n.signal);
        const secClass = n.security && n.security.includes('WPA') ? 'auth-wpa2' : n.security === 'WEP' ? 'auth-wpa' : 'auth-open';
        const lock = n.security === 'Open' ? '<span class="open-icon">&#9679;</span>' : '<span class="lock-icon">&#128274;</span>';
        const clientBadge = n.has_client ? `<span style="color:var(--neon-green)">${n.clients}</span>` : `<span style="color:var(--text-dim)">0</span>`;

        return `
        <div class="network-item net-item" style="grid-template-columns:1fr 100px 80px 110px 60px 60px;animation-delay:${i*0.03}s"
             data-ssid="${escAttr(n.ssid)}" data-bssid="${escAttr(n.bssid)}" data-channel="${n.channel}"
             data-security="${escAttr(n.security || '')}" data-clients="${n.clients}">
            <div class="network-ssid">${lock}<div><div>${esc(n.ssid)}</div><div class="network-bssid">${esc(n.bssid)}</div></div></div>
            <div class="network-bssid" style="display:none">${esc(n.bssid)}</div>
            <div class="network-signal"><div class="signal-bars">${signalBars}</div><span class="signal-text">${n.signal}%</span></div>
            <div class="network-auth ${secClass}">${esc(n.security || 'Unknown')}</div>
            <div class="network-channel">${n.channel}</div>
            <div style="text-align:center">${clientBadge}</div>
        </div>`;
    }).join('');

    // Click handled by delegated listener on #networkList (see init)
}

function selectNetwork(el) {
    document.querySelectorAll('.net-item').forEach(n => n.classList.remove('selected'));
    el.classList.add('selected');

    selectedNetwork = {
        ssid: el.dataset.ssid,
        bssid: el.dataset.bssid,
        channel: parseInt(el.dataset.channel) || 1,
        security: el.dataset.security,
        clients: parseInt(el.dataset.clients) || 0,
    };

    $('targetDisplay').classList.add('active');
    $('targetSSID').textContent = selectedNetwork.ssid;
    $('targetBSSID').textContent = `${selectedNetwork.bssid} | CH ${selectedNetwork.channel} | ${selectedNetwork.security} | ${selectedNetwork.clients} clients`;

    $('captureHandshakeBtn').disabled = false;
    $('capturePMKIDBtn').disabled = false;

    addLog(`Target: ${selectedNetwork.ssid} [${selectedNetwork.bssid}] CH:${selectedNetwork.channel}`, 'warning');

    // Switch to capture tab
    document.querySelectorAll('.nav-tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    document.querySelector('[data-tab="capture"]').classList.add('active');
    $('capture').classList.add('active');

    showToast(`Target: ${selectedNetwork.ssid}`, 'info');
}

// ============ Handshake Capture ============
function captureHandshake() {
    if (!selectedNetwork) return;
    $('stopCaptureBtn').style.display = 'inline-flex';
    $('captureStatusCard').style.display = 'block';
    addLog(`Starting handshake capture for ${selectedNetwork.ssid}...`, 'info');

    socket.emit('capture_handshake', {
        ssid: selectedNetwork.ssid,
        bssid: selectedNetwork.bssid,
        channel: selectedNetwork.channel,
    });
}

function capturePMKID() {
    if (!selectedNetwork) return;
    $('stopCaptureBtn').style.display = 'inline-flex';
    $('captureStatusCard').style.display = 'block';
    addLog(`Starting PMKID capture for ${selectedNetwork.ssid}...`, 'info');

    socket.emit('capture_pmkid', {
        ssid: selectedNetwork.ssid,
        bssid: selectedNetwork.bssid,
        channel: selectedNetwork.channel,
    });
}

function stopCapture() {
    socket.emit('stop_capture');
    $('stopCaptureBtn').style.display = 'none';
}

socket.on('capture_status', (data) => {
    const body = $('captureStatusBody');
    const card = $('captureStatusCard');
    if (card) card.style.display = 'block';

    const statusColors = {
        starting: 'var(--neon-cyan)', listening: 'var(--neon-cyan)',
        deauth: 'var(--neon-yellow)', capturing: 'var(--neon-purple)',
        success: 'var(--neon-green)', failed: 'var(--neon-red)',
        error: 'var(--neon-red)', stopped: 'var(--text-secondary)',
    };
    const color = statusColors[data.status] || 'var(--text-secondary)';
    body.innerHTML = `<span style="color:${color}">[${esc(data.status).toUpperCase()}]</span> ${esc(data.message)}`;

    const logType = data.status === 'success' ? 'success' : (data.status === 'error' || data.status === 'failed') ? 'error' : 'info';
    addLog(`[CAPTURE] ${data.message}`, logType);

    if (data.status === 'success') {
        showToast('Capture successful!', 'success');
        $('stopCaptureBtn').style.display = 'none';
        if (data.cap_file) lastCapFile = data.cap_file;
        if (data.hc22000_file) lastHashFile = data.hc22000_file;
        loadCaptures();
        setTimeout(loadCrackOptions, 500);
    } else if (data.status === 'failed' || data.status === 'error' || data.status === 'stopped') {
        showToast(data.message, data.status === 'stopped' ? 'info' : 'error');
        $('stopCaptureBtn').style.display = 'none';
    }
});

// ============ Cracking ============
function startAircrack() {
    const capFile = $('aircrackCapFile').value;
    const wordlist = $('aircrackWordlist').value;
    if (!capFile || !wordlist) {
        showToast('Select capture file and wordlist', 'error');
        return;
    }
    isCracking = true;
    toggleCrackUI(true);
    addLog(`Starting aircrack-ng: ${wordlist}`, 'info');

    socket.emit('crack_aircrack', {
        cap_file: capFile,
        wordlist: wordlist,
        bssid: selectedNetwork ? selectedNetwork.bssid : null,
    });
}

function startHashcat() {
    const hashFile = $('hashcatHashFile').value;
    const mode = $('hashcatMode').value;
    const wordlist = $('hashcatWordlist').value;
    const rules = $('hashcatRules').checked;
    const mask = $('hashcatMask').value;

    if (!hashFile) { showToast('Select hash file', 'error'); return; }
    if (mode === 'dictionary' && !wordlist) { showToast('Select wordlist', 'error'); return; }

    isCracking = true;
    toggleCrackUI(true);
    addLog(`Starting hashcat (${mode})`, 'info');

    socket.emit('crack_hashcat', {
        hash_file: hashFile,
        wordlist: wordlist,
        mode: mode,
        rules: rules,
        mask: mask,
    });
}

function stopCrack() {
    socket.emit('stop_crack');
    isCracking = false;
    toggleCrackUI(false);
    addLog('Attack stopped.', 'warning');
}

function toggleCrackUI(active) {
    $('stopCrackBtn').style.display = active ? 'inline-flex' : 'none';
    $('progressSection').classList.toggle('active', active);
    if (active) {
        $('progressBar').style.width = '0%';
        $('statSpeed').textContent = '...';
        $('statProgress').textContent = '0%';
        $('statTested').textContent = '0';
        $('statETA').textContent = '--';
    }
}

function toggleHashcatOptions() {
    const mode = $('hashcatMode').value;
    $('hashcatWordlistGroup').style.display = mode === 'dictionary' ? 'flex' : 'none';
    $('hashcatRulesGroup').style.display = mode === 'dictionary' ? 'flex' : 'none';
    $('hashcatMaskGroup').style.display = mode === 'bruteforce' ? 'flex' : 'none';
}

// ============ Socket Crack Events ============
socket.on('crack_started', (data) => {
    addLog(`Attack started: ${data.attack || 'unknown'}${data.gpu ? ' (GPU)' : ''} | ${data.wordlist || 'N/A'}`, 'info');
});

socket.on('crack_progress', (data) => {
    if (data.speed) $('statSpeed').textContent = data.speed;
    if (data.percent != null) {
        $('statProgress').textContent = data.percent + '%';
        $('progressBar').style.width = Math.min(data.percent, 100) + '%';
    }
    if (data.current != null) $('statTested').textContent = formatNum(data.current);
    if (data.eta) $('statETA').textContent = data.eta;
    else if (data.elapsed) $('statETA').textContent = data.elapsed;
    if (data.password) addLog(`Trying: ${data.password}`, 'attempt');
});

socket.on('crack_success', (data) => {
    isCracking = false;
    toggleCrackUI(false);
    addLog(`PASSWORD FOUND: ${data.password} (${data.method}, ${data.elapsed}s)`, 'success');
    showToast('Password cracked!', 'success');

    $('modalPassword').textContent = data.password;
    $('modalMethod').textContent = data.method || '';
    $('modalTime').textContent = `${data.elapsed}s`;
    $('modalOverlay').classList.add('active');
    createConfetti();
});

socket.on('crack_failed', (data) => {
    isCracking = false;
    toggleCrackUI(false);
    addLog(`Attack finished: ${data.message} (${data.method}, ${data.elapsed}s)`, 'error');
    showToast(data.message, 'error');
});

socket.on('crack_stopped', (data) => {
    isCracking = false;
    toggleCrackUI(false);
    addLog(data.message || 'Stopped', 'warning');
});

socket.on('crack_error', (data) => {
    isCracking = false;
    toggleCrackUI(false);
    addLog(`Error: ${data.message}`, 'error');
    showToast(data.message, 'error');
});

// ============ Data Loaders ============
async function loadWordlists() {
    try {
        const res = await fetch('/api/wordlists');
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        const selects = ['aircrackWordlist', 'hashcatWordlist'];

        selects.forEach(id => {
            const sel = $(id);
            sel.innerHTML = '<option value="">Select wordlist...</option>';
            if (data.wordlists) {
                data.wordlists.forEach(wl => {
                    const opt = document.createElement('option');
                    opt.value = wl.name;
                    opt.textContent = `${wl.name} (${formatNum(wl.passwords)} pw | ${formatSize(wl.size)})`;
                    sel.appendChild(opt);
                });
            }
        });
    } catch (e) {
        addLog(`Error loading wordlists: ${e.message}`, 'error');
    }
}

async function loadCaptures() {
    try {
        const res = await fetch('/api/captures');
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        const container = $('capturesList');

        if (!data.captures || data.captures.length === 0) {
            container.innerHTML = '<p style="color:var(--text-dim)">No captures yet.</p>';
            return;
        }

        container.innerHTML = data.captures.map(c => `
            <div style="padding:0.4rem 0;border-bottom:1px solid var(--border-color);display:flex;justify-content:space-between;align-items:center">
                <span style="color:${c.type === '.cap' ? 'var(--neon-cyan)' : c.type === '.hc22000' ? 'var(--neon-purple)' : 'var(--text-secondary)'}">${esc(c.name)}</span>
                <span style="color:var(--text-dim)">${formatSize(c.size)}</span>
            </div>
        `).join('');

        loadCrackOptions();
    } catch (e) { /* silently fail, non-critical */ }
}

async function loadCrackOptions() {
    try {
        const res = await fetch('/api/captures');
        if (!res.ok) return;
        const data = await res.json();
        if (!data.captures) return;

        const capSelect = $('aircrackCapFile');
        const hashSelect = $('hashcatHashFile');

        capSelect.innerHTML = '<option value="">Select .cap file...</option>';
        hashSelect.innerHTML = '<option value="">Select .hc22000 file...</option>';

        data.captures.forEach(c => {
            if (c.type === '.cap') {
                const opt = document.createElement('option');
                opt.value = c.path;
                opt.textContent = c.name;
                if (c.path === lastCapFile) opt.selected = true;
                capSelect.appendChild(opt);
            }
            if (c.type === '.hc22000') {
                const opt = document.createElement('option');
                opt.value = c.path;
                opt.textContent = c.name;
                if (c.path === lastHashFile) opt.selected = true;
                hashSelect.appendChild(opt);
            }
        });
    } catch (e) { /* silently fail */ }
}

async function loadHashcatInfo() {
    try {
        const res = await fetch('/api/hashcat/info');
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        const el = $('hashcatInfo');

        if (!data || !data.info) {
            el.innerHTML = '<span style="color:var(--text-dim)">Could not load hashcat info</span>';
            return;
        }

        if (data.info.available) {
            el.innerHTML = `
                <span style="color:var(--neon-green)">hashcat ${esc(data.info.version)} - Available</span><br>
                ${(data.info.devices || []).map(d => `<span style="color:var(--text-secondary)">${esc(d)}</span>`).join('<br>') || 'No GPU devices listed (CPU mode)'}
            `;
        } else {
            el.innerHTML = '<span style="color:var(--neon-red)">hashcat not found. Install: apt install hashcat</span>';
        }
    } catch (e) {
        $('hashcatInfo').textContent = 'Error loading hashcat info';
    }
}

// ============ Terminal ============
function addLog(message, type) {
    const body = $('terminalBody');
    if (!body) return;
    const time = new Date().toLocaleTimeString('en-GB');
    const entry = document.createElement('div');
    entry.className = 'log-entry';
    entry.innerHTML = `<span class="log-time">[${time}]</span><span class="log-msg ${type || ''}">${esc(message)}</span>`;
    body.appendChild(entry);
    body.scrollTop = body.scrollHeight;
    // Batch cleanup
    if (body.children.length > 2000) {
        const frag = document.createDocumentFragment();
        const keep = Array.from(body.children).slice(-1500);
        body.innerHTML = '';
        keep.forEach(el => frag.appendChild(el));
        body.appendChild(frag);
    }
}

// ============ Toast & Modal ============
function showToast(msg, type) {
    type = type || 'info';
    const container = $('toastContainer');
    if (!container) return;
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    const icons = {
        success: '<path d="M20 6L9 17l-5-5"/>',
        error: '<circle cx="12" cy="12" r="10"/><path d="M15 9l-6 6M9 9l6 6"/>',
        info: '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>'
    };
    toast.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">${icons[type] || icons.info}</svg>${esc(msg)}`;
    container.appendChild(toast);
    const duration = type === 'error' ? 5000 : 3500;
    setTimeout(() => toast.remove(), duration);
}

function closeModal() { $('modalOverlay').classList.remove('active'); }

function createConfetti() {
    const colors = ['#00f0ff','#00ff88','#b44aff','#ff006e','#ffe600'];
    if (!$('confettiStyle')) {
        const s = document.createElement('style');
        s.id = 'confettiStyle';
        s.textContent = '@keyframes confettiFall{0%{transform:translateY(0) rotate(0);opacity:1}100%{transform:translateY(100vh) rotate(720deg);opacity:0}}';
        document.head.appendChild(s);
    }
    for (let i = 0; i < 80; i++) {
        const c = document.createElement('div');
        c.style.cssText = `position:fixed;width:${4+Math.random()*8}px;height:${4+Math.random()*8}px;background:${colors[Math.floor(Math.random()*5)]};left:${Math.random()*100}vw;top:-10px;z-index:1001;border-radius:${Math.random()>.5?'50%':'0'};animation:confettiFall ${2+Math.random()*2}s ease-out ${Math.random()*.5}s forwards`;
        document.body.appendChild(c);
        setTimeout(() => c.remove(), 4500);
    }
}

// ============ Init ============
document.addEventListener('DOMContentLoaded', () => {
    addLog('AtrapaWifi v2.0 Kali Edition initialized', 'info');
    addLog('Powered by aircrack-ng + hashcat', 'info');
    loadInterfaces();
    loadWordlists();
    loadCaptures();
    loadHashcatInfo();

    // Delegated click: interface list
    $('interfaceList').addEventListener('click', (e) => {
        const el = e.target.closest('.iface-item');
        if (!el) return;
        $('interfaceList').querySelectorAll('.iface-item').forEach(n => n.classList.remove('selected'));
        el.classList.add('selected');
        selectedInterface = el.dataset.name;
        $('enableMonitorBtn').disabled = false;
        addLog(`Interface selected: ${selectedInterface}`, 'info');
    });

    // Delegated click: network list
    $('networkList').addEventListener('click', (e) => {
        const el = e.target.closest('.net-item');
        if (!el) return;
        selectNetwork(el);
    });

    // Modal click-outside-to-close
    $('modalOverlay').addEventListener('click', e => {
        if (e.target === e.currentTarget) closeModal();
    });

    // Socket connection status
    socket.on('connect', () => {
        $('connectionStatus').classList.remove('offline');
        addLog('Connected to server.', 'success');
    });
    socket.on('disconnect', () => {
        $('connectionStatus').classList.add('offline');
        if (isCracking) {
            isCracking = false;
            toggleCrackUI(false);
        }
        addLog('Disconnected from server.', 'error');
    });
});

// Expose functions needed by HTML onclick attributes
window.enableMonitor = enableMonitor;
window.disableMonitor = disableMonitor;
window.scanNetworks = scanNetworks;
window.captureHandshake = captureHandshake;
window.capturePMKID = capturePMKID;
window.stopCapture = stopCapture;
window.startAircrack = startAircrack;
window.startHashcat = startHashcat;
window.stopCrack = stopCrack;
window.toggleHashcatOptions = toggleHashcatOptions;
window.closeModal = closeModal;
window.loadInterfaces = loadInterfaces;
window.loadCaptures = loadCaptures;

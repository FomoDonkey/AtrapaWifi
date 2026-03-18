# AtrapaWifi v2.0 - Guía Completa de Uso
## Kali Linux Edition | aircrack-ng + hashcat

---

## ÍNDICE

1. [Requisitos Previos](#1-requisitos-previos)
2. [Instalación](#2-instalación)
3. [Iniciar la Aplicación](#3-iniciar-la-aplicación)
4. [Paso 1: Configurar Interfaz (Setup)](#4-paso-1-configurar-interfaz)
5. [Paso 2: Escanear Redes (Scanner)](#5-paso-2-escanear-redes)
6. [Paso 3: Capturar Handshake (Capture)](#6-paso-3-capturar-handshake)
7. [Paso 4: Crackear Password (Crack)](#7-paso-4-crackear-password)
8. [Ataques Avanzados con Hashcat](#8-ataques-avanzados-con-hashcat)
9. [Solución de Problemas](#9-solución-de-problemas)
10. [Resumen Rápido (Cheat Sheet)](#10-resumen-rápido)

---

## 1. REQUISITOS PREVIOS

### Hardware necesario
- **PC/Laptop con Kali Linux** (instalado o en USB live)
- **Adaptador WiFi USB con soporte a modo monitor** (IMPORTANTE: no todos lo soportan)

### Adaptadores WiFi recomendados (compatibles con modo monitor)
| Adaptador | Chipset | Precio aprox. |
|---|---|---|
| Alfa AWUS036ACH | RTL8812AU | ~$50 |
| Alfa AWUS036NHA | Atheros AR9271 | ~$30 |
| TP-Link TL-WN722N **v1** | Atheros AR9271 | ~$15 |
| Panda PAU09 | RT5572 | ~$20 |

> **IMPORTANTE**: El WiFi interno de la mayoría de laptops NO soporta modo monitor.
> Necesitas un adaptador USB externo de la lista anterior o similar.

### Verificar si tu adaptador soporta modo monitor
```bash
# Conecta tu adaptador USB y ejecuta:
sudo airmon-ng

# Debes ver tu adaptador listado (ej: wlan0, wlan1)
# Si no aparece, tu adaptador no es compatible
```

### Software necesario
- Kali Linux (2023 o superior) - viene con todo preinstalado
- Python 3.10+
- aircrack-ng suite
- hashcat
- hcxdumptool + hcxtools

---

## 2. INSTALACIÓN

### Opción A: Instalación automática (recomendada)
```bash
# 1. Copiar la carpeta AtrapaWifi a tu Kali Linux
#    (USB, SCP, git clone, etc.)

# 2. Entrar a la carpeta
cd AtrapaWifi

# 3. Ejecutar el instalador
sudo bash install.sh
```

El instalador automáticamente:
- Instala aircrack-ng, hashcat, hcxdumptool, hcxtools
- Instala dependencias de Python (Flask, SocketIO)
- Enlaza el wordlist rockyou.txt de Kali si no tienes el local
- Verifica que todas las herramientas estén disponibles

### Opción B: Instalación manual
```bash
# Instalar herramientas del sistema
sudo apt update
sudo apt install -y aircrack-ng hashcat hcxdumptool hcxtools wireless-tools iw python3 python3-pip

# Instalar dependencias de Python
pip3 install flask flask-socketio eventlet

# Descomprimir rockyou.txt (si no está ya)
sudo gunzip /usr/share/wordlists/rockyou.txt.gz 2>/dev/null

# Crear carpeta de capturas
mkdir -p captures
```

### Verificar instalación
```bash
# Todas estas herramientas deben responder:
airmon-ng --help
airodump-ng --help
aireplay-ng --help
aircrack-ng --help
hashcat --version
hcxdumptool --help
hcxpcapngtool --help
```

---

## 3. INICIAR LA APLICACIÓN

```bash
# IMPORTANTE: Siempre ejecutar como root (sudo)
cd AtrapaWifi
sudo python3 app.py
```

Verás esto en la terminal:
```
============================================================
  AtrapaWifi v2.0 - Kali Linux Edition
  WiFi Security Auditing Tool
  aircrack-ng + hashcat powered
============================================================
  Open http://localhost:5000 in your browser
  Run as root: sudo python3 app.py
============================================================
```

Abre tu navegador y ve a: **http://localhost:5000**

> Si usas Kali en una VM y quieres acceder desde tu host:
> `http://[IP-DE-KALI]:5000`

---

## 4. PASO 1: CONFIGURAR INTERFAZ

### 4.1 Abrir la pestaña "Setup"

Al abrir la app verás la pestaña **Setup** activa. Aquí se muestran tus interfaces WiFi.

### 4.2 Seleccionar tu adaptador

Haz clic en tu adaptador WiFi (generalmente `wlan0` o `wlan1`).

- Si ves **mode: managed** → es tu adaptador en modo normal
- Si ves **mode: monitor** → ya está en modo monitor

### 4.3 Activar Modo Monitor

Haz clic en **"ENABLE MONITOR MODE"**.

Esto ejecuta internamente:
```bash
airmon-ng check kill    # Mata procesos que interfieren
airmon-ng start wlan0   # Activa modo monitor
```

> **Nota**: Esto desconectará tu WiFi normal. Si estás conectado por WiFi a internet,
> perderás la conexión. Usa cable Ethernet o un segundo adaptador para internet.

Verás en el header: **MONITOR: wlan0mon** (o el nombre que le asigne)

### 4.4 Verificar hashcat

En la misma pestaña, abajo verás **"Hashcat GPU Info"** mostrando:
- Versión de hashcat
- Dispositivos GPU disponibles
- Si no tienes GPU, hashcat usará CPU (más lento pero funcional)

---

## 5. PASO 2: ESCANEAR REDES

### 5.1 Ir a la pestaña "Scanner"

### 5.2 Configurar duración del escaneo

Selecciona la duración en el dropdown:
- **5 seg** → Escaneo rápido, puede perder redes lejanas
- **10 seg** → Recomendado para la mayoría de casos
- **20-30 seg** → Escaneo exhaustivo, encuentra más redes

### 5.3 Hacer clic en "SCAN"

La herramienta ejecuta `airodump-ng` y muestra:

| Columna | Significado |
|---|---|
| **SSID** | Nombre de la red |
| **BSSID** | Dirección MAC del router |
| **SIGNAL** | Intensidad de señal (más alto = mejor = más cerca) |
| **SECURITY** | Tipo de seguridad (WPA2 CCMP, WPA, WEP, Open) |
| **CH** | Canal de la red |
| **CLIENTS** | Número de dispositivos conectados |

### 5.4 Elegir tu objetivo

Haz clic en la red que quieres atacar. Considera:

- **Signal alto** (>50%) → Mejor calidad de captura
- **Clients > 0** → Necesario para ataque de Handshake
- **Clients = 0** → Usa ataque PMKID en su lugar
- **WPA2** → El tipo más común, crackeable con estas herramientas
- **WPA3** → NO crackeable con estas herramientas
- **WEP** → Extremadamente fácil (casi no existe ya)
- **Open** → No tiene password

Al hacer clic, la app cambia automáticamente a la pestaña **Capture**.

---

## 6. PASO 3: CAPTURAR HANDSHAKE

Tienes DOS métodos. Elige según la situación:

### MÉTODO A: Captura de Handshake (4-Way)

**Cuándo usar:** Cuando la red tiene clientes conectados (columna CLIENTS > 0).

**Cómo funciona:**
1. La herramienta escucha el tráfico de la red objetivo
2. Envía paquetes de deautenticación (deauth) al router
3. Esto fuerza a los clientes a desconectarse momentáneamente
4. Cuando se reconectan, se captura el 4-way handshake
5. Con ese handshake, podemos probar passwords OFFLINE

**Pasos:**
1. Verifica que aparece tu red objetivo en la sección "Target"
2. Haz clic en **"CAPTURE HANDSHAKE"**
3. Observa el estado en "Capture Status":
   - `[LISTENING]` → Escuchando en el canal de la red
   - `[DEAUTH]` → Enviando paquetes de deauth (oleada #1, #2, etc.)
   - `[SUCCESS]` → ¡Handshake capturado!
   - `[FAILED]` → No se pudo capturar (ver solución de problemas)
4. El proceso toma entre **10 segundos y 2 minutos** normalmente
5. Al capturar, se genera:
   - Archivo `.cap` → Para aircrack-ng
   - Archivo `.hc22000` → Para hashcat

### MÉTODO B: Ataque PMKID

**Cuándo usar:** Cuando NO hay clientes conectados, o como primer intento.

**Cómo funciona:**
1. Solicita asociación con el router
2. El router responde con su primer mensaje EAPOL que contiene el PMKID
3. NO necesita que haya clientes conectados
4. Funciona en ~60% de routers WPA2 modernos

**Pasos:**
1. Haz clic en **"CAPTURE PMKID"**
2. Observa el estado:
   - `[CAPTURING]` → Intentando obtener PMKID
   - `[SUCCESS]` → PMKID capturado
   - `[FAILED]` → Este router no soporta PMKID (usa Método A)
3. Toma entre **5 y 60 segundos**
4. Genera archivo `.hc22000` para hashcat

### Verificar tus capturas

En la sección **"Captured Files"** verás los archivos generados:
- `.cap` → Captura completa del handshake (para aircrack-ng)
- `.hc22000` → Hash convertido (para hashcat)

> **TIP**: Si el handshake no se captura, intenta:
> - Acercarte más al router
> - Esperar a que haya clientes conectados
> - Intentar el método PMKID
> - Aumentar las oleadas de deauth (repetir la captura)

---

## 7. PASO 4: CRACKEAR PASSWORD

Ahora que tienes el handshake/PMKID capturado, ve a la pestaña **"Crack"**.

### OPCIÓN 1: aircrack-ng (CPU) - Rápido y sencillo

**Velocidad:** ~2,000 - 10,000 passwords/segundo (depende de tu CPU)

**Pasos:**
1. En **"Capture File (.cap)"** selecciona tu archivo de captura
2. En **"Wordlist"** selecciona un diccionario:
   - `rockyou.txt` → 14.3M passwords, la más completa
   - `wifi_routers_default.txt` → Defaults de ISPs
   - `top_wifi_passwords.txt` → Los más comunes
   - `spanish_common.txt` → Passwords en español
3. Haz clic en **"CRACK WITH AIRCRACK-NG"**
4. Observa el progreso:
   - **Speed:** Passwords probados por segundo
   - **Progress:** Porcentaje completado
   - **Tested:** Total de passwords probados
5. Si encuentra el password → Aparece el modal de éxito con confetti 🎉

**Tiempo estimado con rockyou.txt:**
- CPU normal: ~20-40 minutos
- CPU potente (i9/Ryzen 9): ~5-10 minutos

### OPCIÓN 2: hashcat (GPU) - Máxima velocidad

**Velocidad:** ~50,000 - 500,000+ passwords/segundo (depende de tu GPU)

**Pasos:**
1. En **"Hash File (.hc22000)"** selecciona tu archivo hash
2. En **"Attack Mode"** elige:
   - **Dictionary** → Prueba cada password del diccionario
   - **Brute Force (Mask)** → Prueba todas las combinaciones de un patrón
3. En **"Wordlist"** selecciona tu diccionario
4. (Opcional) Marca **"Apply Rules (best64.rule)"** → Multiplica x64 cada password
5. Haz clic en **"CRACK WITH HASHCAT (GPU)"**

**Tiempo estimado con rockyou.txt + GPU:**
- GPU básica (GTX 1060): ~3-5 minutos
- GPU media (RTX 3060): ~1-2 minutos
- GPU potente (RTX 4090): ~30 segundos

### Si no encuentra el password con diccionario

Prueba estos ataques adicionales:

---

## 8. ATAQUES AVANZADOS CON HASHCAT

### Ataque 1: Dictionary + Rules (MUY EFECTIVO)

Las rules transforman cada password del diccionario:
- `password` → `Password`, `PASSWORD`, `password1`, `password123`, `drowssap`, `p@ssword`, etc.

```
Con rockyou.txt (14M) + best64.rule = 896 MILLONES de combinaciones
```

**Cómo:**
1. Attack Mode: **Dictionary**
2. Wordlist: **rockyou.txt**
3. Marcar: **Apply Rules (best64.rule)** ✓
4. Click: CRACK WITH HASHCAT

### Ataque 2: Brute Force numérico (8 dígitos)

Para passwords de ISP que son solo números (ej: 45823791).

**Cómo:**
1. Attack Mode: **Brute Force (Mask)**
2. Mask Pattern: `?d?d?d?d?d?d?d?d`
3. Click: CRACK WITH HASHCAT

| Mask | Significado | Combinaciones | Tiempo (GPU media) |
|---|---|---|---|
| `?d?d?d?d?d?d?d?d` | 8 dígitos | 100,000,000 | ~5 min |
| `?d?d?d?d?d?d?d?d?d` | 9 dígitos | 1,000,000,000 | ~50 min |
| `?d?d?d?d?d?d?d?d?d?d` | 10 dígitos | 10,000,000,000 | ~8 horas |

### Ataque 3: Brute Force alfanumérico

Para passwords con letras minúsculas + números:

**Mask:** `?h?h?h?h?h?h?h?h` (donde `?h` = a-f + 0-9, hexadecimal)

### Referencia de caracteres de máscara

| Símbolo | Significado | Caracteres |
|---|---|---|
| `?d` | Dígitos | 0-9 (10) |
| `?l` | Minúsculas | a-z (26) |
| `?u` | Mayúsculas | A-Z (26) |
| `?s` | Especiales | !@#$%... (33) |
| `?a` | Todos | Todos los imprimibles (95) |
| `?h` | Hexadecimal | 0-9 a-f (16) |

### Estrategia de ataque recomendada (en orden)

```
1. Dictionary: top_wifi_passwords.txt       (~30 seg)
2. Dictionary: wifi_routers_default.txt     (~1 min)
3. Dictionary: spanish_common.txt           (~30 seg)
4. Dictionary: rockyou.txt                  (~2 min GPU)
5. Dictionary + Rules: rockyou.txt + best64 (~30 min GPU)
6. Brute Force: 8 dígitos (?d x8)          (~5 min GPU)
7. Brute Force: 9 dígitos (?d x9)          (~50 min GPU)
8. Brute Force: 10 dígitos (?d x10)        (~8 hrs GPU)
```

Si después de todo esto no lo encuentra → el password es fuerte. Misión cumplida
(el punto del proyecto: demostrar que passwords fuertes SÍ protegen).

---

## 9. SOLUCIÓN DE PROBLEMAS

### "No wireless interfaces found"
```bash
# Verificar que el adaptador está conectado
lsusb
# Debe aparecer tu adaptador WiFi USB

# Verificar drivers
sudo airmon-ng
# Si no aparece, el adaptador no tiene drivers compatibles
```

### "Monitor mode failed"
```bash
# Matar procesos que interfieren manualmente
sudo airmon-ng check kill

# Intentar activar manualmente
sudo ip link set wlan0 down
sudo iw wlan0 set monitor control
sudo ip link set wlan0 up
```

### "No networks found" en el scanner
- Verifica que el modo monitor está activo (indicador morado en header)
- Aumenta la duración del escaneo a 20-30 segundos
- Acércate al área donde hay redes WiFi

### "Handshake not captured"
- **No hay clientes** → Usa PMKID en vez de Handshake
- **Señal débil** → Acércate al router
- **Cliente no se reconecta** → Espera y reintenta (algunos dispositivos tardan)
- **Intenta múltiples veces** → A veces toma 2-3 intentos

### "PMKID not captured"
- No todos los routers soportan PMKID (~60% lo soportan)
- Usa el método de Handshake como alternativa
- Asegúrate de estar en el canal correcto

### "hashcat not found" o "No GPU"
```bash
sudo apt install hashcat
# hashcat funciona también sin GPU (en CPU, más lento)
# La flag --force se usa automáticamente
```

### "aircrack-ng: no matching network found"
- El archivo .cap no contiene un handshake válido
- Recaptura el handshake

### La app no abre en el navegador
```bash
# Verificar que está corriendo
sudo python3 app.py

# Si el puerto 5000 está ocupado
sudo lsof -i :5000
sudo kill [PID]

# O usar otro puerto editando app.py (última línea):
socketio.run(app, host="0.0.0.0", port=8080)
```

### Recuperar conexión WiFi normal después de usar la herramienta
```bash
# Desactivar monitor mode (también desde la UI)
sudo airmon-ng stop wlan0mon

# Reiniciar NetworkManager
sudo systemctl restart NetworkManager

# O reiniciar toda la red
sudo service networking restart
```

---

## 10. RESUMEN RÁPIDO

```
┌─────────────────────────────────────────────────────────┐
│                    CHEAT SHEET                          │
├─────────────────────────────────────────────────────────┤
│                                                         │
│  INSTALAR:                                              │
│  $ cd AtrapaWifi                                        │
│  $ sudo bash install.sh                                 │
│                                                         │
│  EJECUTAR:                                              │
│  $ sudo python3 app.py                                  │
│  → Abrir http://localhost:5000                          │
│                                                         │
│  FLUJO:                                                 │
│  1. Setup → Seleccionar interfaz → Monitor ON           │
│  2. Scanner → Scan 10s → Click en red objetivo          │
│  3. Capture → Handshake (si hay clientes)               │
│              → PMKID (si no hay clientes)               │
│  4. Crack → aircrack-ng + rockyou.txt (simple)          │
│           → hashcat + rockyou.txt + rules (potente)     │
│           → hashcat mask ?d?d?d?d?d?d?d?d (numérico)   │
│                                                         │
│  RESTAURAR WiFi:                                        │
│  → Click "DISABLE MONITOR MODE" en Setup                │
│  → O: sudo airmon-ng stop wlan0mon                      │
│                                                         │
└─────────────────────────────────────────────────────────┘
```

---

## DISCLAIMER LEGAL

Esta herramienta es **exclusivamente para fines educativos** y pruebas de seguridad
**autorizadas**. Solo úsala en redes que te pertenecen o para las que tienes
autorización escrita del propietario.

El acceso no autorizado a redes informáticas es ilegal bajo:
- **CFAA** (Computer Fraud and Abuse Act) - Estados Unidos
- **Computer Misuse Act** - Reino Unido
- **Ley 1273 de 2009** - Colombia
- **Código Penal Federal Art. 211** - México
- Y legislación equivalente en todos los países

**El autor no se hace responsable del uso indebido de esta herramienta.**

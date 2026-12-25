#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

mkdir -p build/verify docs/verification
OVMF_CODE="/usr/share/OVMF/OVMF_CODE_4M.fd"
OVMF_VARS_SRC="/usr/share/OVMF/OVMF_VARS_4M.fd"
SERIAL1="build/verify/serial-boot1.log"
SERIAL2="build/verify/serial-boot2.log"
TAMPER_LOG="build/verify/tamper-serial.log"
MON_SOCK="build/verify/qemu-mon.sock"
MON_SOCK2="build/verify/qemu-mon2.sock"
VAULT_DISK="build/verify/vault-test.img"

rm -f "$SERIAL1" "$SERIAL2" "$TAMPER_LOG" "$MON_SOCK" "$MON_SOCK2" "$VAULT_DISK" build/verify/*.ppm
dd if=/dev/zero of="$VAULT_DISK" bs=1M count=4 status=none
cp "$OVMF_VARS_SRC" build/verify/OVMF_VARS.fd

# Start local HTTP/1.1 (18080), RFC 1035 UDP DNS (15353), and PQC-Hybrid TLS 1.3 (18443) test servers
python3 - <<'PYEOF' &
import hashlib, hmac, http.server, os, socket, socketserver, struct, subprocess, threading

# --- 1. Local HTTP/1.1 Server (127.0.0.1:18080) ---
HTML_HTTP = b"""<html><head><title>FlowOS Live Web</title></head><body>
<h1>FlowOS Live Web Page (HTTP 200 OK)</h1>
<p>Fetched directly over FlowOS Native Intel e1000 NIC!</p>
<p>Stack: PCI -> Intel e1000 -> ARP -> IPv4 -> TCP -> HTTP</p>
<p>FlowGuard Net Filter: CLEAN (0 scripts, 0 threats)</p>
<h2>Zoesch Technologies - FlowBrowser v0.3</h2>
</body></html>
"""

class HttpHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(HTML_HTTP)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(HTML_HTTP)
    def log_message(self, *args):
        pass

def run_http():
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("127.0.0.1", 18080), HttpHandler) as httpd:
        httpd.serve_forever()

# --- 2. Local RFC 1035 UDP DNS Responder (127.0.0.1:15353) ---
def run_dns():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 15353))
    while True:
        data, addr = sock.recvfrom(512)
        if len(data) < 12:
            continue
        txid = data[0:2]
        # Find end of QNAME
        off = 12
        while off < len(data) and data[off] != 0:
            off += 1 + data[off]
        qend = off + 5
        question = data[12:qend]
        # Response header: QR=1, RD=1, RA=1 (0x8180), QDCOUNT=1, ANCOUNT=1
        hdr = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
        # Answer RR: pointer 0xC00C, Type A (1), Class IN (1), TTL 300, RDLEN 4, IP 10.0.2.2
        ans = struct.pack("!HHHLHBBBB", 0xC00C, 1, 1, 300, 4, 10, 0, 2, 2)
        sock.sendto(hdr + question + ans, addr)

# --- 3. Local PQC-Hybrid TLS 1.3 Server (127.0.0.1:18443) ---
# Exact RFC 8439 ChaCha20-Poly1305 + RFC 5869 HKDF-SHA256 + NIST FIPS 203 ML-KEM-768 (via FlowOS pqc_tool)
def rotl32(v, c):
    return ((v << c) & 0xffffffff) | (v >> (32 - c))

def chacha20_block(key, counter, nonce):
    st = list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key)) + [counter] + list(struct.unpack("<3I", nonce))
    w = st[:]
    def qr(a, b, c, d):
        w[a] = (w[a] + w[b]) & 0xffffffff; w[d] = rotl32(w[d] ^ w[a], 16)
        w[c] = (w[c] + w[d]) & 0xffffffff; w[b] = rotl32(w[b] ^ w[c], 12)
        w[a] = (w[a] + w[b]) & 0xffffffff; w[d] = rotl32(w[d] ^ w[a], 8)
        w[c] = (w[c] + w[d]) & 0xffffffff; w[b] = rotl32(w[b] ^ w[c], 7)
    for _ in range(10):
        qr(0,4,8,12); qr(1,5,9,13); qr(2,6,10,14); qr(3,7,11,15)
        qr(0,5,10,15); qr(1,6,11,12); qr(2,7,8,13); qr(3,4,9,14)
    return struct.pack("<16I", *((w[i] + st[i]) & 0xffffffff for i in range(16)))

def chacha20_xor(key, counter, nonce, data):
    out = bytearray(len(data))
    for i in range(0, len(data), 64):
        blk = chacha20_block(key, counter + (i // 64), nonce)
        chunk = data[i:i+64]
        for j, b in enumerate(chunk):
            out[i + j] = b ^ blk[j]
    return bytes(out)

def poly1305_mac(otk, msg):
    r = int.from_bytes(otk[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(otk[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        blk = msg[i:i+16]
        n = int.from_bytes(blk + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")

def aead_seal(key, nonce, aad, pt):
    otk = chacha20_block(key, 0, nonce)[:32]
    ct = chacha20_xor(key, 1, nonce, pt)
    pad_a = (16 - (len(aad) % 16)) % 16
    pad_c = (16 - (len(ct) % 16)) % 16
    mac_in = aad + (b"\x00" * pad_a) + ct + (b"\x00" * pad_c) + struct.pack("<QQ", len(aad), len(ct))
    tag = poly1305_mac(otk, mac_in)
    return ct, tag

def aead_open(key, nonce, aad, ct, tag):
    otk = chacha20_block(key, 0, nonce)[:32]
    pad_a = (16 - (len(aad) % 16)) % 16
    pad_c = (16 - (len(ct) % 16)) % 16
    mac_in = aad + (b"\x00" * pad_a) + ct + (b"\x00" * pad_c) + struct.pack("<QQ", len(aad), len(ct))
    if not hmac.compare_digest(poly1305_mac(otk, mac_in), tag):
        return None
    return chacha20_xor(key, 1, nonce, ct)

def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()

def hkdf_expand(prk, info, length):
    out = b""
    prev = b""
    ctr = 1
    while len(out) < length:
        prev = hmac.new(prk, prev + info + bytes([ctr]), hashlib.sha256).digest()
        out += prev
        ctr += 1
    return out[:length]

def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf

HTML_HTTPS = (
    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n"
    b"<html><head><title>FlowOS PQC-TLS 1.3</title></head><body>"
    b"<h1>FlowOS Quantum-Safe Web (HTTPS 200 OK)</h1>"
    b"<p>Encrypted end-to-end with FlowOS Native PQC-TLS 1.3!</p>"
    b"<p>Key Exchange: NIST FIPS 203 ML-KEM-768 (1184B ek / 1088B ct)</p>"
    b"<p>Key Schedule: NIST SHA-256 + RFC 5869 HKDF-SHA256</p>"
    b"<p>Record AEAD: RFC 8439 ChaCha20-Poly1305 (Authenticated)</p>"
    b"<p>DNS Resolved: flowos.local -> 10.0.2.2 (RFC 1035 UDP)</p>"
    b"<h2>Zoesch Technologies - FlowBrowser v0.3</h2>"
    b"<p>FlowGuard Net Filter: CLEAN (0 scripts, 0 threats)</p>"
    b"</body></html>"
)

def handle_tls(conn):
    try:
        hdr = recv_exact(conn, 5)
        if len(hdr) < 5 or hdr[0] != 22:
            return
        rlen = struct.unpack("!H", hdr[3:5])[0]
        ch_body = recv_exact(conn, rlen)
        if len(ch_body) < 1228 or ch_body[0] != 1:
            return
        ek = ch_body[44:44+1184]
        r32 = os.urandom(32)
        p = subprocess.run(
            ["./build/pqc/pqc_tool"],
            input=f"encaps\n{ek.hex()}\n{r32.hex()}\n".encode(),
            stdout=subprocess.PIPE,
            check=True,
        )
        ct_hex = ss_hex = ""
        for line in p.stdout.decode().splitlines():
            if line.startswith("CT="): ct_hex = line[3:].strip()
            if line.startswith("SS="): ss_hex = line[3:].strip()
        kct = bytes.fromhex(ct_hex)
        ss = bytes.fromhex(ss_hex)
        srand = os.urandom(32)
        sh_body = struct.pack("!BBHH", 2, 0, 1128, 0x0304) + srand + struct.pack("!HHH", 0x1303, 0x11EC, 1088) + kct
        sh_rec = struct.pack("!BBBH", 22, 3, 3, len(sh_body)) + sh_body
        conn.sendall(sh_rec)

        thash = hashlib.sha256(ch_body + sh_body).digest()
        prk = hkdf_extract(thash, ss)
        ckey = hkdf_expand(prk, b"flow-tls13 c ap key", 32)
        civ  = hkdf_expand(prk, b"flow-tls13 c ap iv", 12)
        skey = hkdf_expand(prk, b"flow-tls13 s ap key", 32)
        siv  = hkdf_expand(prk, b"flow-tls13 s ap iv", 12)

        ahdr = recv_exact(conn, 5)
        if len(ahdr) < 5 or ahdr[0] != 23:
            return
        alen = struct.unpack("!H", ahdr[3:5])[0]
        apay = recv_exact(conn, alen)
        if len(apay) < 17:
            return
        req_pt = aead_open(ckey, civ, ahdr, apay[:-16], apay[-16:])
        if req_pt is None or b"GET /" not in req_pt:
            return

        resp_hdr = struct.pack("!BBBH", 23, 3, 3, len(HTML_HTTPS) + 16)
        resp_ct, resp_tag = aead_seal(skey, siv, resp_hdr, HTML_HTTPS)
        conn.sendall(resp_hdr + resp_ct + resp_tag)
    finally:
        conn.close()

def run_tls():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 18443))
    srv.listen(8)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_tls, args=(conn,), daemon=True).start()

threading.Thread(target=run_http, daemon=True).start()
threading.Thread(target=run_dns, daemon=True).start()
run_tls()
PYEOF
SRV_PID=$!

QEMU_PID=""
cleanup() {
    [ -n "$QEMU_PID" ] && kill "$QEMU_PID" 2>/dev/null || true
    kill "$SRV_PID" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup EXIT
sleep 0.5

echo "=== [Test 1/3] Boot #1: PQC Signed Boot + GDT/IDT/CR3 + UDP DNS + PQC-TLS 1.3 + OOBE + Home Screen + FlowGuard ==="
qemu-system-x86_64     -machine q35 -cpu max -m 512M -display none -no-reboot -vga std     -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE"     -drive if=pflash,format=raw,file=build/verify/OVMF_VARS.fd     -drive format=raw,file=build/flowos.img     -device piix3-ide,id=ide0     -drive file="$VAULT_DISK",format=raw,if=none,id=vaultdisk     -device ide-hd,drive=vaultdisk,bus=ide0.0     -netdev user,id=net0     -device e1000,netdev=net0     -serial "file:$SERIAL1"     -monitor "unix:$MON_SOCK,server,nowait" &
QEMU_PID=$!

python3 - <<'PYEOF'
import os, socket, time
from PIL import Image

mon_sock = "build/verify/qemu-mon.sock"
serial_log = "build/verify/serial-boot1.log"

t0 = time.time()
while not os.path.exists(mon_sock):
    if time.time() - t0 > 10:
        raise RuntimeError("QEMU monitor socket did not appear")
    time.sleep(0.1)

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(mon_sock)
s.settimeout(2.0)
try: s.recv(4096)
except Exception: pass

def send_mon(cmd):
    s.sendall((cmd + "\n").encode())
    time.sleep(0.22)
    try: return s.recv(4096).decode(errors="replace")
    except Exception: return ""

def type_cmd(text):
    keymap = {"-": "minus", " ": "spc", ".": "dot", "/": "slash"}
    for ch in text:
        send_mon(f"sendkey {keymap.get(ch, ch)}")
    send_mon("sendkey ret")

def wait_marker(marker, timeout_s=35.0):
    t = time.time()
    while time.time() - t < timeout_s:
        if os.path.exists(serial_log):
            data = open(serial_log, errors="replace").read()
            if marker in data:
                return data
        time.sleep(0.1)
    cur = open(serial_log, errors="replace").read() if os.path.exists(serial_log) else "(no log)"
    raise RuntimeError(f"Timed out waiting for {marker}. Log:\n" + cur)

# 1. Capture Flow BIOS Portable screen
wait_marker("[FLOW-BIOS] UI_READY", 30.0)
time.sleep(0.2)
send_mon("screendump build/verify/flow-bios-boot.ppm")
send_mon("screendump build/verify/flow-boot-splash.ppm")

# 2. Wait for Kernel + GDT/IDT/CR3 + UDP DNS + PQC-TLS 1.3 + First-Time Setup (OOBE)!
wait_marker("[FLOW-KERNEL] READY_INTERACTIVE", 120.0)
wait_marker("[FLOW-OOBE] FIRST_BOOT_SETUP_STARTED", 10.0)
time.sleep(0.3)
send_mon("screendump build/verify/flow-oobe-setup.ppm")

# 3. Step through First-Time Setup Assistant (Steps 1 -> 2 -> 3 -> 4 -> Save & Launch!)
for _ in range(4):
    send_mon("sendkey ret")
    time.sleep(0.35)
wait_marker("[FLOW-OOBE] SETUP_COMPLETE_SAVED", 20.0)
wait_marker("[FLOW-UI] HOME_SCREEN_RENDERED", 10.0)
time.sleep(0.3)
send_mon("screendump build/verify/flow-home-screen.ppm")

# 4. Open Full-Window FlowBrowser v1.0 showing LIVE public-internet https://example.com/ (RFC 8446 TLS 1.3 + FlowCSS v1)!
type_cmd("open browser")
wait_marker("[FLOW-UI] ANIM_TRANSITION_OK", 15.0)
time.sleep(0.4)
send_mon("screendump build/verify/flow-browser-live.ppm")
send_mon("screendump build/verify/flow-desktop-boot.ppm")

# 4b. Verify FlowCSS v1 + FlowJS v1 live DOM mutation in FlowBrowser Lab!
type_cmd("browse-lab")
wait_marker("[FLOW-JS] SCRIPT_EXECUTED_OK", 15.0)
time.sleep(0.4)
send_mon("screendump build/verify/flow-browser-lab.ppm")

# 5. Persist user file to ATA disk, test FlowGuard unsigned exec block + EICAR quarantine + ps!
type_cmd("save")
time.sleep(0.6)
wait_marker("[VAULTFS] DISK_SAVED_OK", 15.0)
type_cmd("exec")
wait_marker("[FLOWGUARD] EXEC_BLOCKED_UNSIGNED", 15.0)
type_cmd("threat-sim")
wait_marker("[FLOWGUARD] FLOWGUARD_THREAT_QUARANTINED", 15.0)
type_cmd("ps")
wait_marker("[FLOW-KERNEL] PS_5_TASKS_ACTIVE", 15.0)
type_cmd("open guard")
time.sleep(1.0)
send_mon("screendump build/verify/flow-guard-view.ppm")
time.sleep(0.3)

# 6. FlowOS v0.6 95-Element UI Verification & Showcases!
type_cmd("ui-overlays")
wait_marker("[FLOW-UI95] OVERLAYS_SHOWCASE_OK", 15.0)
time.sleep(0.5)
send_mon("screendump build/verify/flow-overlays.ppm")

type_cmd("ui-multiwin")
wait_marker("[FLOW-UI95] MULTIWIN_WORKSPACE_OK", 15.0)
time.sleep(0.5)
send_mon("screendump build/verify/flow-mission-control.ppm")

type_cmd("ui-settings")
wait_marker("[FLOW-UI95] SETTINGS_OSK_OK", 15.0)
time.sleep(0.5)
send_mon("screendump build/verify/flow-settings-guard.ppm")

type_cmd("ui-verify-95")
wait_marker("[FLOW-UI95] ALL_95_ELEMENTS_VERIFIED", 25.0)
time.sleep(0.4)

# 7. FlowOS v0.7 FlowMedia & FlowWord Verification & Screenshots!
type_cmd("open media")
wait_marker("[FLOW-MEDIA] PHOTO_VIDEO_VERIFIED", 15.0)
time.sleep(0.5)
send_mon("screendump build/verify/flow-media-player.ppm")

type_cmd("open word")
wait_marker("[FLOW-WORD] RICH_DOC_VERIFIED", 15.0)
time.sleep(0.5)
send_mon("screendump build/verify/flow-word-editor.ppm")

# 8. FlowOS v0.8: FlowCode IDE, Fort Knox Security dashboard, Custom Wallpaper Upload + persistence
type_cmd("open code")
wait_marker("[FLOW-CODE] VIEW_RENDERED_OK", 30.0)
time.sleep(0.5)
send_mon("screendump build/verify/flow-code-ide.ppm")

type_cmd("wallpaper-picker")
wait_marker("[FLOW-UI] WALLPAPER_PICKER_RENDERED_OK", 30.0)
time.sleep(0.5)
send_mon("screendump build/verify/flow-wallpaper-picker.ppm")

type_cmd("wallpaper-upload")
wait_marker("[FLOW-UI] CUSTOM_WALLPAPER_UPLOAD_OK", 30.0)
wait_marker("[FLOW-UI] WALLPAPER_SCREEN_RENDERED_OK", 30.0)
time.sleep(0.5)
send_mon("screendump build/verify/flow-wallpaper-upload.ppm")

type_cmd("open fortknox")
time.sleep(1.5)
send_mon("screendump build/verify/flow-fort-knox.ppm")

# 9. FlowOS v1.1.0: Live multi-MB constant-RAM 64-bit streaming TLS 1.3 Speedtest
type_cmd("speedtest")
wait_marker("[FLOW-SPEEDTEST] DOWNLOAD_OK", 45.0)

send_mon("quit")
s.close()

for name in ("flow-bios-boot", "flow-boot-splash", "flow-oobe-setup", "flow-home-screen", "flow-overlays", "flow-mission-control", "flow-browser-live", "flow-browser-lab", "flow-desktop-boot", "flow-guard-view", "flow-settings-guard", "flow-media-player", "flow-word-editor", "flow-code-ide", "flow-wallpaper-picker", "flow-wallpaper-upload", "flow-fort-knox"):
    ppm = f"build/verify/{name}.ppm"
    png = f"docs/verification/{name}.png"
    if os.path.exists(ppm):
        Image.open(ppm).save(png)
        print(f"Saved {png}")
PYEOF

wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=""

for m in     "[FLOW-BIOS] PQC_SIG_VERIFIED"     "[FLOW-KERNEL] GDT_LOADED_OK"     "[FLOW-KERNEL] IDT_LOADED_OK"     "[FLOW-KERNEL] PAGING_CR3_VERIFIED"     "[FLOW-KERNEL] SCHEDULER_TASKS_READY"     "[FLOW-NET] NIC_E1000_READY"     "[FLOW-NET] DNS_RESOLVED"     "[FLOW-TLS] PQC_HANDSHAKE_OK"     "[FLOW-BROWSER] HTTPS_PQC_200_RENDERED"     "[FLOW-OOBE] FIRST_BOOT_SETUP_STARTED"     "[FLOW-OOBE] SETUP_COMPLETE_SAVED"     "[FLOW-UI] HOME_SCREEN_RENDERED"     "[VAULTFS] DISK_SAVED_OK"     "[FLOWGUARD] EXEC_BLOCKED_UNSIGNED"     "[FLOWGUARD] FLOWGUARD_THREAT_QUARANTINED"     "[FLOW-KERNEL] PS_5_TASKS_ACTIVE" "[FLOW-TLS] TLS13_HANDSHAKE_OK" "[FLOW-TLS] TLS13_LIVE_INTERNET_OK" "[FLOW-BROWSER] LIVE_PAGE_RENDERED" "[FLOW-CSS] STYLES_APPLIED_OK" "[FLOW-JS] SCRIPT_EXECUTED_OK" "[FLOW-UI] ANIM_TRANSITION_OK" "[FLOW-BIOS] BOOT_SPLASH_RENDERED" "[FLOW-UI95] THEME_ENGINE_READY" "[FLOW-UI95] ALL_95_ELEMENTS_VERIFIED" "[FLOW-PACK] DEDUP_OK" "[FLOW-PACK] COMPRESS_RATIO_OK" "[FLOW-IMG] LOSSLESS_ROUNDTRIP_OK" "[FLOW-VID] PLAYBACK_DECODE_OK" "[FLOW-MEDIA] PHOTO_VIDEO_VERIFIED" "[FLOW-WORD] RICH_DOC_VERIFIED" "[FLOW-CODE] COMPILE_AND_RUN_OK" "[FORT-KNOX] KERNEL_HARDENING_OK" "[FORT-KNOX] DEV_SIGNING_KEY_OK" "[FORT-KNOX] CAPABILITIES_FIREWALL_OK" "[FORT-KNOX] ARGON2_ZEROIZE_OK" "[FORT-KNOX] AUDIT_CHAIN_CANARY_OK" "[FLOW-UI] CUSTOM_WALLPAPER_UPLOAD_OK" "[FLOW-UI] CUSTOM_WALLPAPER_PERSISTED_OK" "[FLOW-USB-NET] IPHETH_DRIVER_READY VID=05AC" "[FLOW-USB-NET] DHCPV4_LEASE_OK IP=172.20.10.2 GW=172.20.10.1" "[FLOW-SPEEDTEST] DOWNLOAD_OK"; do
    grep -Fq "$m" "$SERIAL1" || { echo "FAIL: Boot #1 missing $m"; cat "$SERIAL1"; exit 1; }
done
echo "PASS: Boot #1 verified ALL Milestone 1–4 proofs!"

echo "=== [Test 2/3] Boot #2: Cold Reboot Persistence + Lock Screen Unlock ==="
cp "$OVMF_VARS_SRC" build/verify/OVMF_VARS2.fd
qemu-system-x86_64     -machine q35 -cpu max -m 512M -display none -no-reboot -vga std     -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE"     -drive if=pflash,format=raw,file=build/verify/OVMF_VARS2.fd     -drive format=raw,file=build/flowos.img     -device piix3-ide,id=ide0     -drive file="$VAULT_DISK",format=raw,if=none,id=vaultdisk     -device ide-hd,drive=vaultdisk,bus=ide0.0     -netdev user,id=net0     -device e1000,netdev=net0     -serial "file:$SERIAL2"     -monitor "unix:$MON_SOCK2,server,nowait" &
QEMU_PID=$!

python3 - <<'PYEOF'
import os, socket, time

mon_sock = "build/verify/qemu-mon2.sock"
serial_log = "build/verify/serial-boot2.log"

t0 = time.time()
while not os.path.exists(mon_sock):
    if time.time() - t0 > 10:
        raise RuntimeError("QEMU monitor2 socket did not appear")
    time.sleep(0.1)

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(mon_sock)
s.settimeout(2.0)
try: s.recv(4096)
except Exception: pass

def send_mon(cmd):
    s.sendall((cmd + "\n").encode())
    time.sleep(0.2)
    try: return s.recv(4096).decode(errors="replace")
    except Exception: return ""

def wait_marker(marker, timeout_s=35.0):
    t = time.time()
    while time.time() - t < timeout_s:
        if os.path.exists(serial_log):
            data = open(serial_log, errors="replace").read()
            if marker in data:
                return data
        time.sleep(0.1)
    cur = open(serial_log, errors="replace").read() if os.path.exists(serial_log) else "(no log)"
    raise RuntimeError(f"Timed out waiting for {marker}. Log:\n" + cur)

wait_marker("[FLOW-KERNEL] READY_INTERACTIVE", 120.0)
wait_marker("[FLOW-OOBE] LOCK_SCREEN_SHOWN", 10.0)
time.sleep(0.4)
send_mon("screendump build/verify/flow-lock-screen.ppm")
time.sleep(0.2)
from PIL import Image
if os.path.exists("build/verify/flow-lock-screen.ppm"):
    Image.open("build/verify/flow-lock-screen.ppm").save("docs/verification/flow-lock-screen.png")
    print("Saved docs/verification/flow-lock-screen.png")
send_mon("sendkey ret")
wait_marker("[FLOW-OOBE] LOCK_SCREEN_UNLOCKED", 15.0)
wait_marker("[FLOW-UI] HOME_SCREEN_RENDERED", 10.0)
send_mon("quit")
s.close()
PYEOF

wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=""

grep -Fq '[VAULTFS] PERSISTENT_READ_OK' "$SERIAL2" || { echo "FAIL: Boot #2 missing PERSISTENT_READ_OK"; cat "$SERIAL2"; exit 1; }
grep -Fq '[VAULTFS] XCHACHA20_PERSISTENT_OK' "$SERIAL2" || { echo "FAIL: Boot #2 missing XCHACHA20_PERSISTENT_OK"; cat "$SERIAL2"; exit 1; }
grep -Fq '[VAULTFS] PERSISTED_USER_FILE_VERIFIED' "$SERIAL2" || { echo "FAIL: Boot #2 missing PERSISTED_USER_FILE_VERIFIED"; cat "$SERIAL2"; exit 1; }
grep -Fq '[FLOW-OOBE] LOCK_SCREEN_SHOWN' "$SERIAL2" || { echo "FAIL: Boot #2 missing LOCK_SCREEN_SHOWN"; cat "$SERIAL2"; exit 1; }
grep -Fq '[FLOW-OOBE] LOCK_SCREEN_UNLOCKED' "$SERIAL2" || { echo "FAIL: Boot #2 missing LOCK_SCREEN_UNLOCKED"; cat "$SERIAL2"; exit 1; }
grep -Fq '[FLOW-UI] CUSTOM_WALLPAPER_PERSISTED_OK' "$SERIAL2" || { echo "FAIL: Boot #2 missing CUSTOM_WALLPAPER_PERSISTED_OK (custom wallpaper not reloaded from VaultFS)"; cat "$SERIAL2"; exit 1; }
echo "PASS: Boot #2 verified persistent VaultFS + Lock Screen Unlock -> Home Screen across full QEMU reboot!"

echo "=== [Test 3/3] Negative Tamper Test (1-byte flip in KERNEL.ELF must halt with PQC_SIG_FAILED) ==="
rm -rf build/verify/esp-tamper
cp -r build/esp build/verify/esp-tamper
python3 - <<'PYEOF'
p = "build/verify/esp-tamper/EFI/FLOWOS/KERNEL.ELF"
data = bytearray(open(p, "rb").read())
data[4200] ^= 0x01
open(p, "wb").write(data)
PYEOF
cp "$OVMF_VARS_SRC" build/verify/OVMF_VARS_TAMPER.fd
timeout 15 qemu-system-x86_64     -machine q35 -cpu max -m 512M -display none -no-reboot -vga std     -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE"     -drive if=pflash,format=raw,file=build/verify/OVMF_VARS_TAMPER.fd     -drive format=raw,file="fat:rw:build/verify/esp-tamper"     -serial "file:$TAMPER_LOG" >/dev/null 2>&1 || true

grep -Fq '[FLOW-BIOS] PQC_SIG_FAILED' "$TAMPER_LOG" || { echo "FAIL: Tamper test did not log PQC_SIG_FAILED"; cat "$TAMPER_LOG"; exit 1; }
if grep -Fq 'PURE_FLOW_KERNEL_START' "$TAMPER_LOG"; then
    echo "FAIL: Tampered kernel booted!"
    exit 1
fi
echo "PASS: Tampered KERNEL.ELF rejected with [FLOW-BIOS] PQC_SIG_FAILED!"

echo "=== BOOT #1 SERIAL LOG ==="
cat "$SERIAL1"
echo "=== BOOT #2 (PERSISTENCE + LOCK SCREEN) SERIAL LOG ==="
cat "$SERIAL2"

echo "=== [Test 4/4] Pixel Bare-Metal Hardware Suite (-smp 4 + UEFI PMM + AHCI SATA R/W + NVMe + xHCI + Intel igb + Ring-3 ELF + X.509/PQC + HLT) ==="
SERIAL4="build/verify/serial-m5.log"
NVME_DISK="build/verify/nvme-test.img"
SATA_DISK="build/verify/sata-test.img"
rm -f "$SERIAL4" "$NVME_DISK" "$SATA_DISK"
dd if=/dev/zero of="$NVME_DISK" bs=1M count=4 status=none
dd if=/dev/zero of="$SATA_DISK" bs=1M count=4 status=none
cp "$OVMF_VARS_SRC" build/verify/OVMF_VARS_M5.fd
timeout 150 qemu-system-x86_64 \
    -machine q35 -cpu max -smp 4 -m 512M -display none -no-reboot -vga std \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" \
    -drive if=pflash,format=raw,file=build/verify/OVMF_VARS_M5.fd \
    -drive format=raw,file=build/flowos.img \
    -device qemu-xhci,id=xhci \
    -device usb-kbd,bus=xhci.0 \
    -device usb-mouse,bus=xhci.0 \
    -drive file="$NVME_DISK",if=none,id=nvme0,format=raw \
    -device nvme,drive=nvme0,serial=FLOWOSNVME01 \
    -device ich9-ahci,id=ahci0 \
    -drive file="$SATA_DISK",if=none,id=satadisk,format=raw \
    -device ide-hd,drive=satadisk,bus=ahci0.0 \
    -netdev user,id=net0 \
    -device e1000,netdev=net0 \
    -netdev user,id=net1 \
    -device igb,netdev=net1 \
    -serial "file:$SERIAL4" >/dev/null 2>&1 || true

for m in \
    '[FLOW-PMM] UEFI_RAM_READY' \
    '[FLOW-USB] XHCI_CONTROLLER_READY' \
    '[FLOW-USB] USB_HID_READY' \
    '[FLOW-USB-NET] IPHETH_XHCI_ENGINE_READY' \
    '[FLOW-USB-NET] IPHETH_DRIVER_READY VID=05AC' \
    '[FLOW-USB-NET] DHCPV4_LEASE_OK IP=172.20.10.2 GW=172.20.10.1' \
    '[FLOW-USB-NET] SIMULATED_LOOPBACK_TEST_OK' \
    '[FLOW-NVME] NVME_IDENTIFY_OK' \
    '[FLOW-NVME] NVME_RW_VERIFIED' \
    '[FLOW-AHCI] AHCI_PROBE_OK' \
    '[FLOW-AHCI] SATA_IDENTIFY_OK' \
    '[FLOW-AHCI] SATA_RW_VERIFIED LBA=128 BYTES=512' \
    '[FLOW-RING3] PREEMPTIVE_TICK_OK' \
    '[FLOW-RING3] USER_ELF_EXEC_OK' \
    '[FLOW-SMP] ACPI_MADT_OK CPUS_DETECTED=4 LAPIC=FEE00000' \
    '[FLOW-SMP] CORES_ONLINE=4/4 SMP_ACTIVE_OK' \
    '[FLOW-POWER] HLT_IDLE_OK HWP_PROBED=1' \
    '[FLOW-NET] IGB_LIVE_INIT_OK' \
    '[FLOW-NET] PIXEL_NIC_DRIVERS_READY' \
    '[FLOW-X509] CERT_CHAIN_VERIFIED' \
    '[FLOW-X509] TAMPER_CERT_REJECTED' \
    '[VAULTFS] DISK_SAVED_OK' \
    '[FLOW-KERNEL] READY_INTERACTIVE'
do
    grep -Fq "$m" "$SERIAL4" || { echo "FAIL: Suite 4 missing $m"; cat "$SERIAL4"; exit 1; }
done
echo "PASS: Suite 4 verified ALL Milestone 5 bare-metal drivers (USB xHCI/HID, NVMe R/W, AHCI, Ring-3 ELF, X.509+PQC)!"
echo "=== SUITE 4 (MILESTONE 5) SERIAL LOG ==="
cat "$SERIAL4"

echo "=== [Test 5/5] Bare-Metal Disk Installer + GPT/FAT32 Host Check + USB-Detached Cold-Boot from Installed AHCI SSD ==="
SERIAL5A="build/verify/serial-install.log"
SERIAL5B="build/verify/serial-ssd-boot.log"
INSTALLED_SSD="build/verify/installed-ssd.img"
MON_SOCK5="build/verify/mon5.sock"
rm -f "$SERIAL5A" "$SERIAL5B" "$INSTALLED_SSD" "$MON_SOCK5" build/verify/flow-installer.ppm build/verify/flow-settings-v13.ppm
dd if=/dev/zero of="$INSTALLED_SSD" bs=1M count=128 status=none
cp "$OVMF_VARS_SRC" build/verify/OVMF_VARS_S5A.fd

qemu-system-x86_64 \
    -machine q35 -cpu max -smp 4 -m 512M -display none -no-reboot -vga std \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" \
    -drive if=pflash,format=raw,file=build/verify/OVMF_VARS_S5A.fd \
    -drive format=raw,file=build/flowos.img \
    -device ich9-ahci,id=ahci0 \
    -drive file="$INSTALLED_SSD",if=none,id=instssd,format=raw \
    -device ide-hd,drive=instssd,bus=ahci0.0 \
    -serial "file:$SERIAL5A" \
    -monitor "unix:$MON_SOCK5,server,nowait" &
QEMU_PID=$!

python3 - "$MON_SOCK5" "$SERIAL5A" <<'PYEOF'
import os, socket, sys, time
from PIL import Image

mon_sock, serial_log = sys.argv[1], sys.argv[2]
for _ in range(100):
    if os.path.exists(mon_sock):
        break
    time.sleep(0.1)

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(mon_sock)
s.settimeout(2.0)
try:
    s.recv(4096)
except Exception:
    pass

def send_mon(cmd):
    s.sendall((cmd + "\n").encode())
    time.sleep(0.08)
    try:
        s.recv(4096)
    except Exception:
        pass

keymap = {" ": "spc", "-": "minus", ".": "dot", "/": "slash"}
def type_cmd(txt):
    for ch in txt:
        send_mon(f"sendkey {keymap.get(ch, ch)}")
    send_mon("sendkey ret")

def wait_marker(marker, timeout_s=90.0):
    t = time.time()
    while time.time() - t < timeout_s:
        if os.path.exists(serial_log):
            data = open(serial_log, errors="replace").read()
            if marker in data:
                return data
        time.sleep(0.15)
    cur = open(serial_log, errors="replace").read() if os.path.exists(serial_log) else "(no log)"
    raise RuntimeError(f"Timed out waiting for {marker}. Log:\n" + cur)

wait_marker("[FLOW-KERNEL] READY_INTERACTIVE", 90.0)
time.sleep(0.5)
# Step through OOBE (4 steps -> Home Screen)
for _ in range(4):
    send_mon("sendkey ret")
    time.sleep(0.25)
wait_marker("[FLOW-UI] HOME_SCREEN_RENDERED", 20.0)
time.sleep(0.3)

# Capture refreshed Settings -> System & About with v1.3.0 crisp compact typography
type_cmd("open about")
wait_marker("[FLOW-UI] SETTINGS_SYSTEM_ABOUT_OK", 15.0)
time.sleep(0.4)
send_mon("screendump build/verify/flow-settings-v13.ppm")
time.sleep(0.25)
if os.path.exists("build/verify/flow-settings-v13.ppm"):
    Image.open("build/verify/flow-settings-v13.ppm").save("docs/verification/flow-settings-system-about.png")
    print("Saved docs/verification/flow-settings-system-about.png")

# Run real FlowOS Bare-Metal Disk Installer onto blank 128 MiB AHCI SATA SSD
type_cmd("install-disk auto confirm")
wait_marker("[FLOW-INSTALL] DISK_INSTALL_OK", 120.0)
time.sleep(0.5)
send_mon("screendump build/verify/flow-installer.ppm")
time.sleep(0.25)
if os.path.exists("build/verify/flow-installer.ppm"):
    Image.open("build/verify/flow-installer.ppm").save("docs/verification/flow-installer.png")
    print("Saved docs/verification/flow-installer.png")

send_mon("quit")
s.close()
PYEOF

wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=""

for m in \
    '[FLOW-INSTALL] DISKS_ENUMERATED COUNT=' \
    '[FLOW-INSTALL] GPT_WRITTEN CRC32_OK' \
    '[FLOW-INSTALL] FAT32_ESP_FORMATTED FILES=6' \
    '[FLOW-INSTALL] VAULTFS_PART_READY' \
    '[FLOW-INSTALL] DISK_INSTALL_OK'
do
    grep -Fq "$m" "$SERIAL5A" || { echo "FAIL: Suite 5A missing $m"; cat "$SERIAL5A"; exit 1; }
done

echo "--- Verifying installed SSD GPT with sgdisk -v & FAT32 ESP with mdir ---"
SGDISK_BIN="$(PATH="$PATH:/sbin:/usr/sbin" command -v sgdisk)"
"$SGDISK_BIN" -v "$INSTALLED_SSD" | tee build/verify/sgdisk-v.log
grep -Fq 'No problems found' build/verify/sgdisk-v.log || { echo "FAIL: sgdisk -v reported errors on installed SSD"; exit 1; }
"$SGDISK_BIN" -p "$INSTALLED_SSD"
mdir -i "${INSTALLED_SSD}@@1048576" ::/ ::/EFI/BOOT ::/EFI/FLOWOS | tee build/verify/mdir-esp.log
grep -Fq 'BOOTX64  EFI' build/verify/mdir-esp.log || { echo "FAIL: BOOTX64.EFI missing on installed FAT32 ESP"; exit 1; }
grep -Fq 'KERNEL   ELF' build/verify/mdir-esp.log || { echo "FAIL: KERNEL.ELF missing on installed FAT32 ESP"; exit 1; }
grep -Fq 'KERNEL   SIG' build/verify/mdir-esp.log || { echo "FAIL: KERNEL.SIG missing on installed FAT32 ESP"; exit 1; }

echo "--- Cold-booting QEMU with USB DETACHED (ONLY installed-ssd.img on AHCI SATA!) ---"
cp "$OVMF_VARS_SRC" build/verify/OVMF_VARS_S5B.fd
timeout 90 qemu-system-x86_64 \
    -machine q35 -cpu max -smp 4 -m 512M -display none -no-reboot -vga std \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" \
    -drive if=pflash,format=raw,file=build/verify/OVMF_VARS_S5B.fd \
    -device ich9-ahci,id=ahci0 \
    -drive file="$INSTALLED_SSD",if=none,id=instssd,format=raw \
    -device ide-hd,drive=instssd,bus=ahci0.0 \
    -serial "file:$SERIAL5B" >/dev/null 2>&1 || true

for m in \
    '[FLOW-BIOS] PQC_SIG_VERIFIED' \
    '[FLOW-AHCI] VAULTFS_GPT_PART_FOUND' \
    '[FLOW-KERNEL] VAULTFS_MOUNTED' \
    '[FLOW-KERNEL] READY_INTERACTIVE'
do
    grep -Fq "$m" "$SERIAL5B" || { echo "FAIL: Suite 5B (USB-detached SSD boot) missing $m"; cat "$SERIAL5B"; exit 1; }
done
echo "PASS: Suite 5 verified FlowOS GPT + FAT32 ESP install, sgdisk -v zero errors, and USB-DETACHED standalone AHCI SSD cold boot!"
echo "=== SUITE 5B (USB-DETACHED INSTALLED SSD BOOT) SERIAL LOG ==="
cat "$SERIAL5B"

# ==============================================================================
# SUITE 6: FlowOS v1.4.0 FlowWin Core (Real Windows x86-64 PE32+ .exe Execution)
# ==============================================================================
echo "=== [SUITE 6/9] Verifying FlowWin Core v1.4.0 (Real Windows x86-64 PE32+ .exe on FlowOS) ==="
test -f build/verify/hello_win64.exe || python3 scripts/gen-hello-win64.py build/verify/hello_win64.exe
FILE_OUT="$(file build/verify/hello_win64.exe)"
echo "Host file(1): $FILE_OUT"
echo "$FILE_OUT" | grep -Fq "PE32+ executable" || { echo "FAIL: hello_win64.exe is not PE32+"; exit 1; }
echo "$FILE_OUT" | grep -Fq "x86-64" || { echo "FAIL: hello_win64.exe is not x86-64"; exit 1; }
echo "$FILE_OUT" | grep -Fq "MS Windows" || { echo "FAIL: hello_win64.exe is not MS Windows"; exit 1; }

SERIAL6="build/verify/serial-flowwin.log"
MON_SOCK6="/tmp/flowos-mon6-$.sock"
rm -f "$SERIAL6" "$MON_SOCK6"
cp "$OVMF_VARS_SRC" build/verify/OVMF_VARS_S6.fd

qemu-system-x86_64     -machine q35 -cpu max -smp 4 -m 512M -display none -no-reboot -vga std     -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE"     -drive if=pflash,format=raw,file=build/verify/OVMF_VARS_S6.fd     -drive format=raw,file=build/flowos.img     -serial "file:$SERIAL6"     -monitor "unix:$MON_SOCK6,server,nowait" &
QEMU_PID=$!

python3 - "$MON_SOCK6" "$SERIAL6" <<'PYEOF'
import os, socket, sys, time
from PIL import Image

mon_sock, serial_log = sys.argv[1], sys.argv[2]
for _ in range(100):
    if os.path.exists(mon_sock):
        break
    time.sleep(0.1)

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(mon_sock)
s.settimeout(2.0)
try:
    s.recv(4096)
except Exception:
    pass

def send_mon(cmd):
    s.sendall((cmd + "\n").encode())
    time.sleep(0.08)
    try:
        s.recv(4096)
    except Exception:
        pass

keymap = {" ": "spc", "-": "minus", ".": "dot", "/": "slash"}
def type_cmd(txt):
    for ch in txt:
        send_mon(f"sendkey {keymap.get(ch, ch)}")
    send_mon("sendkey ret")

def wait_marker(marker, timeout_s=90.0):
    t = time.time()
    while time.time() - t < timeout_s:
        if os.path.exists(serial_log):
            data = open(serial_log, errors="replace").read()
            if marker in data:
                return data
        time.sleep(0.15)
    cur = open(serial_log, errors="replace").read() if os.path.exists(serial_log) else "(no log)"
    raise RuntimeError(f"Timed out waiting for {marker}. Log:\n" + cur)

wait_marker("[FLOW-KERNEL] READY_INTERACTIVE", 90.0)
time.sleep(0.4)
# Step through OOBE (4 steps -> Home Screen)
for _ in range(4):
    send_mon("sendkey ret")
    time.sleep(0.25)
wait_marker("[FLOW-UI] HOME_SCREEN_RENDERED", 20.0)
time.sleep(0.3)

# Display FlowWin Core subsystem info and run real Windows x86-64 PE32+ hello_win64.exe!
type_cmd("win-info")
wait_marker("[FLOW-WIN] INFO_DISPLAYED", 15.0)
time.sleep(0.3)

type_cmd("run-exe")
wait_marker("[FLOW-WIN] EXE_EXIT_OK CODE=0", 30.0)
time.sleep(0.5)
send_mon("screendump build/verify/flow-win-core.ppm")
time.sleep(0.25)
if os.path.exists("build/verify/flow-win-core.ppm"):
    Image.open("build/verify/flow-win-core.ppm").save("docs/verification/flow-win-core.png")
    print("Saved docs/verification/flow-win-core.png")

send_mon("quit")
s.close()
PYEOF

wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=""

for m in     '[FLOW-WIN] SUBSYSTEM_READY APIS=240 DLLS=19'     '[FLOW-WIN] PE32_PARSED MACHINE=8664 SECTIONS='     '[FLOW-WIN] RELOCS_APPLIED COUNT='     '[FLOW-WIN] IAT_RESOLVED DLL=KERNEL32.dll FUNCS='     '[FLOW-WIN] TEB_PEB_READY GS_BASE='     '[FLOW-WIN-OUT] Hello from real Win64 PE32+ .exe on FlowOS!'     '[FLOW-WIN-OUT] [Win64] TEB/PEB + VirtualAlloc + Tick64 OK!'     '[FLOW-WIN] EXE_EXIT_OK CODE=0'
do
    grep -Fq "$m" "$SERIAL6" || { echo "FAIL: Suite 6 missing $m"; cat "$SERIAL6"; exit 1; }
done

echo "PASS: Suite 6 verified FlowWin Core v1.4.0 real Windows x86-64 PE32+ .exe execution!"
echo "=== SUITE 6 (FLOWWIN CORE PE32+) SERIAL LOG ==="
grep -E '\[FLOW-WIN' "$SERIAL6"

# ==============================================================================
# SUITE 7: FlowOS v1.5.0 FlowWin GUI (Real Windows x86-64 GUI PE32+ .exe +
#          user32.dll + gdi32.dll + Persistent Encrypted advapi32.dll Registry)
# ==============================================================================
echo "=== [SUITE 7/9] Verifying FlowWin GUI v1.5.0 (Real Win64 GUI .exe + GDI32 + Persistent Registry) ==="
test -f build/verify/gui_win64.exe || python3 scripts/gen-gui-win64.py build/verify/gui_win64.exe
FILE_GUI_OUT="$(file build/verify/gui_win64.exe)"
echo "Host file(1): $FILE_GUI_OUT"
echo "$FILE_GUI_OUT" | grep -Fq "PE32+ executable" || { echo "FAIL: gui_win64.exe is not PE32+"; exit 1; }
echo "$FILE_GUI_OUT" | grep -Fq "(GUI)" || { echo "FAIL: gui_win64.exe is not Windows GUI subsystem"; exit 1; }
echo "$FILE_GUI_OUT" | grep -Fq "x86-64" || { echo "FAIL: gui_win64.exe is not x86-64"; exit 1; }
echo "$FILE_GUI_OUT" | grep -Fq "MS Windows" || { echo "FAIL: gui_win64.exe is not MS Windows"; exit 1; }

SERIAL7="build/verify/serial-flowwin-gui.log"
MON_SOCK7="/tmp/flowos-mon7-$.sock"
VAULT_GUI_DISK="build/verify/vault-gui-test.img"
rm -f "$SERIAL7" "$MON_SOCK7" "$VAULT_GUI_DISK" build/verify/flow-win-gui.ppm
dd if=/dev/zero of="$VAULT_GUI_DISK" bs=1M count=4 status=none
cp "$OVMF_VARS_SRC" build/verify/OVMF_VARS_S7.fd

qemu-system-x86_64     -machine q35 -cpu max -smp 4 -m 512M -display none -no-reboot -vga std     -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE"     -drive if=pflash,format=raw,file=build/verify/OVMF_VARS_S7.fd     -drive format=raw,file=build/flowos.img     -device piix3-ide,id=ide0     -drive file="$VAULT_GUI_DISK",format=raw,if=none,id=vaultdisk     -device ide-hd,drive=vaultdisk,bus=ide0.0     -serial "file:$SERIAL7"     -monitor "unix:$MON_SOCK7,server,nowait" &
QEMU_PID=$!

python3 - "$MON_SOCK7" "$SERIAL7" <<'PYEOF'
import os, socket, sys, time
from PIL import Image

mon_sock, serial_log = sys.argv[1], sys.argv[2]
for _ in range(100):
    if os.path.exists(mon_sock):
        break
    time.sleep(0.1)

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(mon_sock)
s.settimeout(2.0)
try:
    s.recv(4096)
except Exception:
    pass

def send_mon(cmd):
    s.sendall((cmd + "\n").encode())
    time.sleep(0.08)
    try:
        s.recv(4096)
    except Exception:
        pass

keymap = {" ": "spc", "-": "minus", ".": "dot", "/": "slash"}
def type_cmd(txt):
    for ch in txt:
        send_mon(f"sendkey {keymap.get(ch, ch)}")
    send_mon("sendkey ret")

def wait_marker(marker, timeout_s=90.0):
    t = time.time()
    while time.time() - t < timeout_s:
        if os.path.exists(serial_log):
            data = open(serial_log, errors="replace").read()
            if marker in data:
                return data
        time.sleep(0.15)
    cur = open(serial_log, errors="replace").read() if os.path.exists(serial_log) else "(no log)"
    raise RuntimeError(f"Timed out waiting for {marker}. Log:\n" + cur)

wait_marker("[FLOW-KERNEL] READY_INTERACTIVE", 90.0)
time.sleep(0.4)
for _ in range(4):
    send_mon("sendkey ret")
    time.sleep(0.25)
wait_marker("[FLOW-UI] HOME_SCREEN_RENDERED", 20.0)
time.sleep(0.3)

type_cmd("run-gui-exe")
wait_marker("[FLOW-WIN-GUI] COMPOSITED_TO_DESKTOP_OK", 35.0)
time.sleep(0.5)
send_mon("screendump build/verify/flow-win-gui.ppm")
time.sleep(0.25)
if os.path.exists("build/verify/flow-win-gui.ppm"):
    Image.open("build/verify/flow-win-gui.ppm").save("docs/verification/flow-win-gui.png")
    print("Saved docs/verification/flow-win-gui.png")

send_mon("quit")
s.close()
PYEOF

wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=""

for m in     '[FLOW-WIN] SUBSYSTEM_READY APIS=240 DLLS=19'     '[FLOW-WIN] PE32_PARSED MACHINE=8664 SECTIONS='     '[FLOW-WIN] IAT_RESOLVED DLL=USER32.dll FUNCS='     '[FLOW-WIN] IAT_RESOLVED DLL=GDI32.dll FUNCS='     '[FLOW-WIN] IAT_RESOLVED DLL=ADVAPI32.dll FUNCS='     '[FLOW-WIN-REG] REG_WRITE_OK'     '[FLOW-WIN-REG] REG_READ_OK'     '[FLOW-WIN-REG] HIVE_PERSISTED_OK'     '[FLOW-WIN-GUI] CLASS_REGISTERED'     '[FLOW-WIN-GUI] WINDOW_CREATED HWND='     '[FLOW-WIN-GUI] WNDPROC_WM_CREATE_OK'     '[FLOW-WIN-GUI] WNDPROC_WM_PAINT_OK GDI_OPS='     '[FLOW-WIN-GUI] COMPOSITED_TO_DESKTOP_OK'     '[FLOW-WIN] EXE_EXIT_OK CODE=0'
do
    grep -Fq "$m" "$SERIAL7" || { echo "FAIL: Suite 7 missing $m"; cat "$SERIAL7"; exit 1; }
done

echo "PASS: Suite 7 verified FlowWin GUI v1.5.0 real Windows x86-64 GUI PE32+ .exe + GDI32 + Persistent Registry!"
echo "=== SUITE 7 (FLOWWIN GUI PE32+) SERIAL LOG ==="
grep -E '\[FLOW-WIN' "$SERIAL7"



# ==============================================================================
# SUITE 8: FlowOS v1.5.1 Terminal CLI v2 (flow CLI, pipes, > >> redirection,
#          ; chaining, set/$VAR variables, sh .fsh scripts)
# ==============================================================================
echo "=== [SUITE 8/9] Verifying Terminal CLI v2 v1.5.1 (flow check/run, pipes, redirection, .fsh scripts) ==="
SERIAL8="build/verify/serial-terminal-cli.log"
MON_SOCK8="/tmp/flowos-mon8-$.sock"
rm -f "$SERIAL8" "$MON_SOCK8" build/verify/flow-terminal-cli.ppm
cp "$OVMF_VARS_SRC" build/verify/OVMF_VARS_S8.fd

qemu-system-x86_64     -machine q35 -cpu max -smp 4 -m 512M -display none -no-reboot -vga std     -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE"     -drive if=pflash,format=raw,file=build/verify/OVMF_VARS_S8.fd     -drive format=raw,file=build/flowos.img     -serial "file:$SERIAL8"     -monitor "unix:$MON_SOCK8,server,nowait" &
QEMU_PID=$!

python3 - "$MON_SOCK8" "$SERIAL8" <<'PYEOF'
import os, socket, sys, time
from PIL import Image

mon_sock, serial_log = sys.argv[1], sys.argv[2]
for _ in range(100):
    if os.path.exists(mon_sock):
        break
    time.sleep(0.1)

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(mon_sock)
s.settimeout(2.0)
try:
    s.recv(4096)
except Exception:
    pass

def send_mon(cmd):
    s.sendall((cmd + "\n").encode())
    time.sleep(0.08)
    try:
        s.recv(4096)
    except Exception:
        pass

# QEMU monitor sendkey names. Shifted symbols need the shift- prefix.
keymap = {
    " ": "spc", "-": "minus", ".": "dot", "/": "slash", "=": "equal", ";": "semicolon",
    "|": "shift-backslash", ">": "shift-dot", "$": "shift-4", '"': "shift-apostrophe",
    "\\": "backslash", "'": "apostrophe", "_": "shift-minus",
}
def type_cmd(txt):
    for ch in txt:
        k = keymap.get(ch, ch)
        if ch.isupper():
            k = "shift-" + ch.lower()
        send_mon(f"sendkey {k}")
    send_mon("sendkey ret")

def count_marker(marker):
    if not os.path.exists(serial_log):
        return 0
    return open(serial_log, errors="replace").read().count(marker)

def wait_marker(marker, timeout_s=90.0, count=1):
    t = time.time()
    while time.time() - t < timeout_s:
        if count_marker(marker) >= count:
            return
        time.sleep(0.15)
    cur = open(serial_log, errors="replace").read() if os.path.exists(serial_log) else "(no log)"
    raise RuntimeError(f"Timed out waiting for {marker} x{count}. Log:\n" + cur)

wait_marker("[FLOW-KERNEL] READY_INTERACTIVE", 90.0)
wait_marker("[FLOW-CLI] SHELL_V2_READY PMM_PAGES=24 BYTES=98304", 10.0)
time.sleep(0.4)
for _ in range(4):
    send_mon("sendkey ret")
    time.sleep(0.25)
wait_marker("[FLOW-UI] HOME_SCREEN_RENDERED", 20.0)
time.sleep(0.3)

# Open the Terminal window (win-info switches to the Terminal view)
type_cmd("win-info")
wait_marker("[FLOW-WIN] INFO_DISPLAYED", 15.0)
time.sleep(0.3)

# 1. flow version
type_cmd("flow version")
wait_marker("[FLOW-CLI] FLOW_VERSION_OK", 15.0)

# 2. Write a .flow program with > redirection, check it, run it
type_cmd('echo "Say \\"Hello from Flow CLI\\"" > /home/cli_demo.flow')
wait_marker("[FLOW-CLI] REDIRECT_OK /home/cli_demo.flow", 15.0)
type_cmd("flow check /home/cli_demo.flow")
wait_marker("[FLOW-CLI] FLOW_CHECK_PASS /home/cli_demo.flow", 60.0)
type_cmd("flow run /home/cli_demo.flow")
wait_marker("[FLOW-CLI] FLOW_RUN_OK /home/cli_demo.flow", 90.0)

# 3. Pipes
type_cmd("flow run /home/cli_demo.flow | grep Hello")
wait_marker("[FLOW-CLI] PIPE_OK STAGES=2", 90.0, 1)
wait_marker("[FLOW-CLI] FLOW_RUN_OK /home/cli_demo.flow", 90.0, 2)
type_cmd("ls | grep cli_demo")
wait_marker("[FLOW-CLI] PIPE_OK STAGES=2", 30.0, 2)
type_cmd("cat /home/cli_demo.flow | wc")
wait_marker("[FLOW-CLI] PIPE_OK STAGES=2", 30.0, 3)

# 4. .fsh script with set, $VAR expansion and a pipe.
#    Single quotes keep $GREETING literal while the script file is written.
type_cmd('echo "set GREETING=Hello" > /home/demo.fsh')
wait_marker("[FLOW-CLI] REDIRECT_OK /home/demo.fsh", 15.0, 1)
type_cmd("echo 'echo $GREETING from script | grep Hello' >> /home/demo.fsh")
wait_marker("[FLOW-CLI] REDIRECT_OK /home/demo.fsh", 15.0, 2)
type_cmd("sh /home/demo.fsh")
wait_marker("[FLOW-CLI] SCRIPT_START /home/demo.fsh", 15.0)
wait_marker("[FLOW-CLI] SCRIPT_DONE /home/demo.fsh", 30.0)
time.sleep(0.8)

send_mon("screendump build/verify/flow-terminal-cli.ppm")
time.sleep(0.4)
if os.path.exists("build/verify/flow-terminal-cli.ppm"):
    Image.open("build/verify/flow-terminal-cli.ppm").save("docs/verification/flow-terminal-cli.png")
    print("Saved docs/verification/flow-terminal-cli.png")

send_mon("quit")
s.close()
PYEOF

wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=""

for m in \
    '[FLOW-CLI] SHELL_V2_READY PMM_PAGES=24 BYTES=98304' \
    '[FLOW-WIN] INFO_DISPLAYED' \
    '[FLOW-CLI] FLOW_VERSION_OK' \
    '[FLOW-CLI] REDIRECT_OK /home/cli_demo.flow' \
    '[FLOW-CLI] FLOW_CHECK_PASS /home/cli_demo.flow' \
    '[FLOW-CLI] FLOW_RUN_OK /home/cli_demo.flow' \
    '[FLOW-CLI-OUT] Hello from Flow CLI' \
    '[FLOW-CLI] PIPE_OK STAGES=2' \
    '[FLOW-CLI-OUT] /home/cli_demo.flow' \
    '[FLOW-CLI-OUT] lines 1 words' \
    '[FLOW-CLI] REDIRECT_OK /home/demo.fsh' \
    '[FLOW-CLI] SCRIPT_START /home/demo.fsh' \
    '[FLOW-CLI] VAR_SET GREETING=Hello' \
    '[FLOW-CLI-OUT] Hello from script' \
    '[FLOW-CLI] SCRIPT_DONE /home/demo.fsh'
do
    grep -Fq "$m" "$SERIAL8" || { echo "FAIL: Suite 8 missing $m"; cat "$SERIAL8"; exit 1; }
done
PIPES8="$(grep -Fc '[FLOW-CLI] PIPE_OK STAGES=2' "$SERIAL8")"
[ "$PIPES8" -ge 4 ] || { echo "FAIL: Suite 8 expected >= 4 completed pipes, got $PIPES8"; cat "$SERIAL8"; exit 1; }
grep -Fq '[FLOW-CLI] FLOW_CHECK_FAIL' "$SERIAL8" && { echo "FAIL: Suite 8 flow check failed"; exit 1; }
grep -Fq 'flow: file not found' "$SERIAL8" && { echo "FAIL: Suite 8 file not found"; exit 1; }
test -s docs/verification/flow-terminal-cli.png || { echo "FAIL: Suite 8 screenshot missing"; exit 1; }

echo "PASS: Suite 8 verified Terminal CLI v2 v1.5.1 (flow version/check/run, > >> redirection, pipes, set/\$VAR, sh .fsh)!"
echo "=== SUITE 8 (TERMINAL CLI v2) SERIAL LOG ==="
grep -E '\[FLOW-CLI' "$SERIAL8"

# ==============================================================================
# SUITE 9: FlowOS v1.6.0 FlowDX (Real Windows x86-64 Direct3D 11 / DXGI GUI .exe
#          + ws2_32.dll + winhttp.dll + bcrypt.dll SHA-256 & CSPRNG)
# ==============================================================================
echo "=== [SUITE 9/9] Verifying FlowDX v1.6.0 (Direct3D 11 + DXGI + WS2_32 + WinHTTP + BCrypt) ==="
test -f build/verify/dx11_win64.exe || python3 scripts/gen-dx11-win64.py build/verify/dx11_win64.exe
FILE_DX_OUT="$(file build/verify/dx11_win64.exe)"
echo "Host file(1): $FILE_DX_OUT"
echo "$FILE_DX_OUT" | grep -Fq "PE32+ executable" || { echo "FAIL: dx11_win64.exe is not PE32+"; exit 1; }
echo "$FILE_DX_OUT" | grep -Fq "(GUI)" || { echo "FAIL: dx11_win64.exe is not Windows GUI subsystem"; exit 1; }
echo "$FILE_DX_OUT" | grep -Fq "x86-64" || { echo "FAIL: dx11_win64.exe is not x86-64"; exit 1; }
echo "$FILE_DX_OUT" | grep -Fq "MS Windows" || { echo "FAIL: dx11_win64.exe is not MS Windows"; exit 1; }

SERIAL9="build/verify/serial-flowdx.log"
MON_SOCK9="/tmp/flowos-mon9-$.sock"
rm -f "$SERIAL9" "$MON_SOCK9" build/verify/flow-dx11.ppm build/verify/flow-settings-v16.ppm
cp "$OVMF_VARS_SRC" build/verify/OVMF_VARS_S9.fd

qemu-system-x86_64 \
    -machine q35 -cpu max -smp 4 -m 512M -display none -no-reboot -vga std \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" \
    -drive if=pflash,format=raw,file=build/verify/OVMF_VARS_S9.fd \
    -drive format=raw,file=build/flowos.img \
    -serial "file:$SERIAL9" \
    -monitor "unix:$MON_SOCK9,server,nowait" &
QEMU_PID=$!

python3 - "$MON_SOCK9" "$SERIAL9" <<'PYEOF'
import os, socket, sys, time
from PIL import Image

mon_sock, serial_log = sys.argv[1], sys.argv[2]
for _ in range(100):
    if os.path.exists(mon_sock):
        break
    time.sleep(0.1)

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(mon_sock)
s.settimeout(2.0)
try:
    s.recv(4096)
except Exception:
    pass

def send_mon(cmd):
    s.sendall((cmd + "\n").encode())
    time.sleep(0.08)
    try:
        s.recv(4096)
    except Exception:
        pass

keymap = {" ": "spc", "-": "minus", ".": "dot", "/": "slash"}
def type_cmd(txt):
    for ch in txt:
        send_mon(f"sendkey {keymap.get(ch, ch)}")
    send_mon("sendkey ret")

def wait_marker(marker, timeout_s=90.0):
    t = time.time()
    while time.time() - t < timeout_s:
        if os.path.exists(serial_log):
            data = open(serial_log, errors="replace").read()
            if marker in data:
                return data
        time.sleep(0.15)
    cur = open(serial_log, errors="replace").read() if os.path.exists(serial_log) else "(no log)"
    raise RuntimeError(f"Timed out waiting for {marker}. Log:\n" + cur)

wait_marker("[FLOW-KERNEL] READY_INTERACTIVE", 90.0)
time.sleep(0.4)
for _ in range(4):
    send_mon("sendkey ret")
    time.sleep(0.25)
wait_marker("[FLOW-UI] HOME_SCREEN_RENDERED", 20.0)
time.sleep(0.3)

type_cmd("run-dx-exe")
wait_marker("[FLOW-DX] PRESENT_OK HWND=", 45.0)
wait_marker("[FLOW-WIN] EXE_EXIT_OK CODE=0", 30.0)
time.sleep(0.6)
send_mon("screendump build/verify/flow-dx11.ppm")
time.sleep(0.3)
if os.path.exists("build/verify/flow-dx11.ppm"):
    Image.open("build/verify/flow-dx11.ppm").save("docs/verification/flow-dx11.png")
    print("Saved docs/verification/flow-dx11.png")

type_cmd("open about")
wait_marker("[FLOW-UI] SETTINGS_SYSTEM_ABOUT_OK", 15.0)
time.sleep(0.5)
send_mon("screendump build/verify/flow-settings-v16.ppm")
time.sleep(0.3)
if os.path.exists("build/verify/flow-settings-v16.ppm"):
    Image.open("build/verify/flow-settings-v16.ppm").save("docs/verification/flow-settings-system-about.png")
    print("Saved docs/verification/flow-settings-system-about.png")

send_mon("quit")
s.close()
PYEOF

wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=""

for m in \
    '[FLOW-WIN] SUBSYSTEM_READY APIS=240 DLLS=19' \
    '[FLOW-DX] SUBSYSTEM_READY D3D11=11_0 PMM_PAGES=16' \
    '[FLOW-WIN-NET] SUBSYSTEM_READY WS2_32=15 WINHTTP=8 BCRYPT=7' \
    '[FLOW-WIN] PE32_PARSED MACHINE=8664 SECTIONS=' \
    '[FLOW-WIN] IAT_RESOLVED DLL=KERNEL32.dll FUNCS=' \
    '[FLOW-WIN] IAT_RESOLVED DLL=USER32.dll FUNCS=' \
    '[FLOW-WIN] IAT_RESOLVED DLL=D3D11.dll FUNCS=' \
    '[FLOW-WIN] IAT_RESOLVED DLL=WS2_32.dll FUNCS=' \
    '[FLOW-WIN] IAT_RESOLVED DLL=WINHTTP.dll FUNCS=' \
    '[FLOW-WIN] IAT_RESOLVED DLL=BCRYPT.dll FUNCS=' \
    '[FLOW-WIN-CRYPTO] BCRYPT_GENRANDOM_OK BYTES=' \
    '[FLOW-WIN-CRYPTO] BCRYPT_SHA256_OK DIGEST=77a55a3b4b3df63ddae5f0b8c6652d1eb87662091824b31a3ea7ee36ae4a2860' \
    '[FLOW-WIN-NET] WSA_STARTUP_OK VER=2.2' \
    '[FLOW-WIN-NET] SOCKET_OK HANDLE=' \
    '[FLOW-WIN-NET] WINHTTP_SESSION_OK HANDLE=' \
    '[FLOW-DX] D3D11_DEVICE_SWAPCHAIN_OK W=' \
    '[FLOW-DX] RTV_CREATED' \
    '[FLOW-DX] CLEAR_RTV_OK' \
    '[FLOW-DX] DRAW_TRIANGLES_OK TRIS=' \
    '[FLOW-DX] PRESENT_OK HWND=' \
    '[FLOW-WIN] EXE_EXIT_OK CODE=0'
do
    grep -Fq "$m" "$SERIAL9" || { echo "FAIL: Suite 9 missing $m"; cat "$SERIAL9"; exit 1; }
done
test -s docs/verification/flow-dx11.png || { echo "FAIL: Suite 9 flow-dx11.png missing"; exit 1; }
test -s docs/verification/flow-settings-system-about.png || { echo "FAIL: Suite 9 flow-settings-system-about.png missing"; exit 1; }

echo "PASS: Suite 9 verified FlowDX v1.6.0 (Direct3D 11 + DXGI + WS2_32 + WinHTTP + BCrypt)!"
echo "=== SUITE 9 (FLOWDX + NET + CRYPTO) SERIAL LOG ==="
grep -E '\[FLOW-(DX|WIN)' "$SERIAL9"

# ==============================================================================
# SUITE 10: FlowOS v1.7.0 FlowWin Multi-Process, IPC Pipes, Threads/Sync,
#           VEH/SEH, shell32.dll, ole32.dll & expanded ucrtbase.dll
# ==============================================================================
echo "=== [SUITE 10/10] Verifying FlowWin v1.7.0 (Multi-Process + IPC Pipes + Threads + VEH + Shell32 + OLE32) ==="
test -f build/verify/mparent_win64.exe -a -f build/verify/mchild_win64.exe || python3 scripts/gen-mp-win64.py build/verify/mparent_win64.exe build/verify/mchild_win64.exe
for exe in build/verify/mparent_win64.exe build/verify/mchild_win64.exe; do
    FILE_MP_OUT="$(file "$exe")"
    echo "Host file(1): $FILE_MP_OUT"
    echo "$FILE_MP_OUT" | grep -Fq "PE32+ executable" || { echo "FAIL: $exe is not PE32+"; exit 1; }
    echo "$FILE_MP_OUT" | grep -Fq "(console)" || { echo "FAIL: $exe is not Windows console subsystem"; exit 1; }
    echo "$FILE_MP_OUT" | grep -Fq "x86-64" || { echo "FAIL: $exe is not x86-64"; exit 1; }
    echo "$FILE_MP_OUT" | grep -Fq "MS Windows" || { echo "FAIL: $exe is not MS Windows"; exit 1; }
done

SERIAL10="build/verify/serial-flowmp.log"
MON_SOCK10="/tmp/flowos-mon10-$.sock"
rm -f "$SERIAL10" "$MON_SOCK10" build/verify/flow-win-mp.ppm build/verify/flow-settings-v17.ppm
cp "$OVMF_VARS_SRC" build/verify/OVMF_VARS_S10.fd

qemu-system-x86_64 \
    -machine q35 -cpu max -smp 4 -m 512M -display none -no-reboot -vga std \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" \
    -drive if=pflash,format=raw,file=build/verify/OVMF_VARS_S10.fd \
    -drive format=raw,file=build/flowos.img \
    -serial "file:$SERIAL10" \
    -monitor "unix:$MON_SOCK10,server,nowait" &
QEMU_PID=$!

python3 - "$MON_SOCK10" "$SERIAL10" <<'PYEOF'
import os, socket, sys, time
from PIL import Image

mon_sock, serial_log = sys.argv[1], sys.argv[2]
for _ in range(100):
    if os.path.exists(mon_sock):
        break
    time.sleep(0.1)

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(mon_sock)
s.settimeout(2.0)
try:
    s.recv(4096)
except Exception:
    pass

def send_mon(cmd):
    s.sendall((cmd + "\n").encode())
    time.sleep(0.08)
    try:
        s.recv(4096)
    except Exception:
        pass

keymap = {" ": "spc", "-": "minus", ".": "dot", "/": "slash"}
def type_cmd(txt):
    for ch in txt:
        send_mon(f"sendkey {keymap.get(ch, ch)}")
    send_mon("sendkey ret")

def wait_marker(marker, timeout_s=90.0):
    t = time.time()
    while time.time() - t < timeout_s:
        if os.path.exists(serial_log):
            data = open(serial_log, errors="replace").read()
            if marker in data:
                return data
        time.sleep(0.15)
    cur = open(serial_log, errors="replace").read() if os.path.exists(serial_log) else "(no log)"
    raise RuntimeError(f"Timed out waiting for {marker}. Log:\n" + cur)

wait_marker("[FLOW-KERNEL] READY_INTERACTIVE", 90.0)
time.sleep(0.4)
for _ in range(4):
    send_mon("sendkey ret")
    time.sleep(0.25)
wait_marker("[FLOW-UI] HOME_SCREEN_RENDERED", 20.0)
time.sleep(0.3)

type_cmd("run-mp-exe")
wait_marker("[FLOW-WIN] EXE_EXIT_OK CODE=0", 45.0)
time.sleep(0.6)
send_mon("screendump build/verify/flow-win-mp.ppm")
time.sleep(0.3)
if os.path.exists("build/verify/flow-win-mp.ppm"):
    Image.open("build/verify/flow-win-mp.ppm").save("docs/verification/flow-win-mp.png")
    print("Saved docs/verification/flow-win-mp.png")

type_cmd("open about")
wait_marker("[FLOW-UI] SETTINGS_SYSTEM_ABOUT_OK", 15.0)
time.sleep(0.5)
send_mon("screendump build/verify/flow-settings-v17.ppm")
time.sleep(0.3)
if os.path.exists("build/verify/flow-settings-v17.ppm"):
    Image.open("build/verify/flow-settings-v17.ppm").save("docs/verification/flow-settings-system-about.png")
    print("Saved docs/verification/flow-settings-system-about.png")

send_mon("quit")
s.close()
PYEOF

wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=""

for m in \
    '[FLOW-WIN] SUBSYSTEM_READY APIS=240 DLLS=19' \
    '[FLOW-WIN-MP] SUBSYSTEM_READY PROC=7 IPC=4 THR_SYNC=12 SEH=6' \
    '[FLOW-WIN-OLE] SUBSYSTEM_READY SHELL32=4 OLE32=6 UCRT_EXT=6' \
    '[FLOW-WIN] PE32_PARSED MACHINE=8664 SECTIONS=' \
    '[FLOW-WIN] IAT_RESOLVED DLL=KERNEL32.dll FUNCS=' \
    '[FLOW-WIN] IAT_RESOLVED DLL=OLE32.dll FUNCS=' \
    '[FLOW-WIN] IAT_RESOLVED DLL=SHELL32.dll FUNCS=' \
    '[FLOW-WIN] IAT_RESOLVED DLL=UCRTBASE.dll FUNCS=' \
    '[FLOW-WIN-OLE] CO_INITIALIZE_EX_OK' \
    '[FLOW-WIN-OLE] CO_CREATE_GUID_OK V4=' \
    '[FLOW-WIN-SHELL] SH_GET_FOLDER_OK CSIDL=26 PATH=C:\Users\Lucas\AppData\Roaming' \
    '[FLOW-WIN-SEH] VEH_HANDLED CODE=0xE0000001' \
    '[FLOW-WIN-THR] CREATE_THREAD_OK TID=' \
    'EXIT=77' \
    '[FLOW-WIN-IPC] PIPE_CREATED READ=' \
    '[FLOW-WIN-MP] CREATE_PROCESS_OK CHILD=MCHILD64.EXE PID=' \
    '[FLOW-WIN-IPC] PIPE_WRITE HANDLE=' \
    '[FLOW-WIN-MP] CHILD_EXIT_OK PID=' \
    'CODE=42' \
    '[FLOW-WIN-IPC] PIPE_READ HANDLE=' \
    '[FLOW-WIN-OUT] [MP] OLE32 GUID v4 + Shell32 Folder OK' \
    '[FLOW-WIN-OUT] [MP] VEH 0xE0000001 + Mutex + Event + Thread(77) OK' \
    'Pipe=HELLO_FROM_CHILD_PID_OVER_PIPE' \
    '[FLOW-WIN] EXE_EXIT_OK CODE=0'
do
    grep -Fq "$m" "$SERIAL10" || { echo "FAIL: Suite 10 missing $m"; cat "$SERIAL10"; exit 1; }
done
test -s docs/verification/flow-win-mp.png || { echo "FAIL: Suite 10 flow-win-mp.png missing"; exit 1; }
test -s docs/verification/flow-settings-system-about.png || { echo "FAIL: Suite 10 flow-settings-system-about.png missing"; exit 1; }

echo "PASS: Suite 10 verified FlowWin v1.7.0 (Multi-Process + IPC Pipes + Threads + VEH + Shell32 + OLE32)!"
echo "=== SUITE 10 (FLOWWIN MULTI-PROCESS & IPC) SERIAL LOG ==="
grep -E '\[FLOW-WIN' "$SERIAL10"

# ==============================================================================
# SUITE 11: FlowOS v2.0.0 Chromium/Chrome-Class Win32 Surface Area (Milestone 5)
#           Real Multi-Process Browser Host (GUI) + Sandboxed Renderer (CUI)
#           LoadLibrary/GetProcAddress, TLS, SRWLock, InitOnce, DPAPI XChaCha20,
#           Shared Memory 680x420 Surface, IOCP, Sandbox Job + Restricted Token,
#           DWM, DWrite, D2D1, WinMM, and Desktop Compositing!
# ==============================================================================
echo "=== [SUITE 11/11] Verifying FlowWin v2.0.0 Chromium-Class Win32 Surface (Host + Sandboxed Renderer) ==="
test -f build/verify/chost_win64.exe -a -f build/verify/crend_win64.exe || python3 scripts/gen-chrome-win64.py build/verify/chost_win64.exe build/verify/crend_win64.exe
FILE_CH_OUT="$(file build/verify/chost_win64.exe)"
echo "Host file(1): $FILE_CH_OUT"
echo "$FILE_CH_OUT" | grep -Fq "PE32+ executable" || { echo "FAIL: chost_win64.exe is not PE32+"; exit 1; }
echo "$FILE_CH_OUT" | grep -Fq "(GUI)" || { echo "FAIL: chost_win64.exe is not Windows GUI subsystem"; exit 1; }
echo "$FILE_CH_OUT" | grep -Fq "x86-64" || { echo "FAIL: chost_win64.exe is not x86-64"; exit 1; }
echo "$FILE_CH_OUT" | grep -Fq "MS Windows" || { echo "FAIL: chost_win64.exe is not MS Windows"; exit 1; }

FILE_CR_OUT="$(file build/verify/crend_win64.exe)"
echo "Host file(1): $FILE_CR_OUT"
echo "$FILE_CR_OUT" | grep -Fq "PE32+ executable" || { echo "FAIL: crend_win64.exe is not PE32+"; exit 1; }
echo "$FILE_CR_OUT" | grep -Fq "(console)" || { echo "FAIL: crend_win64.exe is not Windows console subsystem"; exit 1; }
echo "$FILE_CR_OUT" | grep -Fq "x86-64" || { echo "FAIL: crend_win64.exe is not x86-64"; exit 1; }
echo "$FILE_CR_OUT" | grep -Fq "MS Windows" || { echo "FAIL: crend_win64.exe is not MS Windows"; exit 1; }

SERIAL11="build/verify/serial-flowchrome.log"
MON_SOCK11="/tmp/flowos-mon11-$.sock"
rm -f "$SERIAL11" "$MON_SOCK11" build/verify/flow-win-chromium.ppm build/verify/flow-settings-v20.ppm
cp "$OVMF_VARS_SRC" build/verify/OVMF_VARS_S11.fd

qemu-system-x86_64 \
    -machine q35 -cpu max -smp 4 -m 512M -display none -no-reboot -vga std \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" \
    -drive if=pflash,format=raw,file=build/verify/OVMF_VARS_S11.fd \
    -drive format=raw,file=build/flowos.img \
    -serial "file:$SERIAL11" \
    -monitor "unix:$MON_SOCK11,server,nowait" &
QEMU_PID=$!

python3 - "$MON_SOCK11" "$SERIAL11" <<'PYEOF'
import os, socket, sys, time
from PIL import Image

mon_sock, serial_log = sys.argv[1], sys.argv[2]
for _ in range(100):
    if os.path.exists(mon_sock):
        break
    time.sleep(0.1)

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(mon_sock)
s.settimeout(2.0)
try:
    s.recv(4096)
except Exception:
    pass

def send_mon(cmd):
    s.sendall((cmd + "\n").encode())
    time.sleep(0.08)
    try:
        s.recv(4096)
    except Exception:
        pass

keymap = {" ": "spc", "-": "minus", ".": "dot", "/": "slash"}
def type_cmd(txt):
    for ch in txt:
        send_mon(f"sendkey {keymap.get(ch, ch)}")
    send_mon("sendkey ret")

def wait_marker(marker, timeout_s=90.0):
    t = time.time()
    while time.time() - t < timeout_s:
        if os.path.exists(serial_log):
            data = open(serial_log, errors="replace").read()
            if marker in data:
                return data
        time.sleep(0.15)
    cur = open(serial_log, errors="replace").read() if os.path.exists(serial_log) else "(no log)"
    raise RuntimeError(f"Timed out waiting for {marker}. Log:\n" + cur)

wait_marker("[FLOW-KERNEL] READY_INTERACTIVE", 90.0)
time.sleep(0.4)
for _ in range(4):
    send_mon("sendkey ret")
    time.sleep(0.25)
wait_marker("[FLOW-UI] HOME_SCREEN_RENDERED", 20.0)
time.sleep(0.3)

type_cmd("run-chrome-exe")
wait_marker("[FLOW-WIN-GUI] COMPOSITED_TO_DESKTOP_OK", 45.0)
time.sleep(0.6)
send_mon("screendump build/verify/flow-win-chromium.ppm")
time.sleep(0.3)
if os.path.exists("build/verify/flow-win-chromium.ppm"):
    Image.open("build/verify/flow-win-chromium.ppm").save("docs/verification/flow-win-chromium.png")
    print("Saved docs/verification/flow-win-chromium.png")

type_cmd("open about")
wait_marker("[FLOW-UI] SETTINGS_SYSTEM_ABOUT_OK", 15.0)
time.sleep(0.5)
send_mon("screendump build/verify/flow-settings-v20.ppm")
time.sleep(0.3)
if os.path.exists("build/verify/flow-settings-v20.ppm"):
    Image.open("build/verify/flow-settings-v20.ppm").save("docs/verification/flow-settings-system-about.png")
    print("Saved docs/verification/flow-settings-system-about.png")

send_mon("quit")
s.close()
PYEOF

wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=""

for m in \
    '[FLOW-WIN] SUBSYSTEM_READY APIS=240 DLLS=19' \
    '[FLOW-WIN] PE32_PARSED MACHINE=8664 SECTIONS=' \
    '[FLOW-WIN] IAT_RESOLVED DLL=CRYPT32.dll FUNCS=' \
    '[FLOW-WIN] IAT_RESOLVED DLL=DWRITE.dll FUNCS=' \
    '[FLOW-WIN] IAT_RESOLVED DLL=D2D1.dll FUNCS=' \
    '[FLOW-WIN] IAT_RESOLVED DLL=WINMM.dll FUNCS=' \
    '[FLOW-WIN-CHR] LOAD_LIBRARY_OK HMOD=15' \
    '[FLOW-WIN-CHR] GET_PROC_ADDR_OK HMOD=15 ID=248' \
    '[FLOW-WIN-CHR] DWM_COMPOSITION_ENABLED=1' \
    '[FLOW-WIN-CHR] DWRITE_FACTORY_CREATED_OK' \
    '[FLOW-WIN-CHR] D2D1_FACTORY_CREATED_OK' \
    '[FLOW-WIN-CHR] TLS_ALLOC_OK SLOT=' \
    '[FLOW-WIN-CHR] INIT_ONCE_CALLBACK_OK' \
    '[FLOW-WIN-CHR] DPAPI_PROTECT_OK IN=31 OUT=79' \
    '[FLOW-WIN-CHR] DPAPI_UNPROTECT_OK LEN=31' \
    '[FLOW-WIN-CHR] JOB_SANDBOX_CREATED HANDLE=' \
    '[FLOW-WIN-CHR] JOB_LIMITS_SET CLASS=9' \
    '[FLOW-WIN-CHR] RESTRICTED_TOKEN_OK HTOK=' \
    '[FLOW-WIN-CHR] IOCP_CREATED HANDLE=' \
    '[FLOW-WIN-CHR] IOCP_DEQUEUED_OK KEY=8230 BYTES=680' \
    '[FLOW-WIN-CHR] SHM_CREATED HANDLE=57344 BYTES=1142400 PHYS=' \
    '[FLOW-WIN-MP] CREATE_PROCESS_OK CHILD=CREND64.EXE PID=' \
    '[FLOW-WIN-CHR] SHM_OPENED HANDLE=57344 PID=' \
    '[FLOW-WIN-CHR] SHM_MAPPED PID=' \
    '[FLOW-WIN-MP] CHILD_EXIT_OK PID=' \
    '[FLOW-WIN-CHR] JOB_ASSIGNED_OK HJOB=' \
    '[FLOW-WIN-CHR] SHARED_SURFACE_BLIT_OK W=680 H=420' \
    '[FLOW-WIN-OUT] [CHROME] Host + Sandboxed Renderer + ShMem(680x420) + DPAPI + IOCP + Job OK' \
    '[FLOW-WIN-GUI] COMPOSITED_TO_DESKTOP_OK' \
    '[FLOW-WIN] EXE_EXIT_OK CODE=0'
do
    grep -Fq "$m" "$SERIAL11" || { echo "FAIL: Suite 11 missing $m"; cat "$SERIAL11"; exit 1; }
done
test -s docs/verification/flow-win-chromium.png || { echo "FAIL: Suite 11 flow-win-chromium.png missing"; exit 1; }
test -s docs/verification/flow-settings-system-about.png || { echo "FAIL: Suite 11 flow-settings-system-about.png missing"; exit 1; }

echo "PASS: Suite 11 verified FlowWin v2.0.0 Chromium-Class Win32 Surface (Host + Sandboxed Renderer)!"
echo "=== SUITE 11 (FLOWWIN CHROMIUM-CLASS) SERIAL LOG ==="
grep -E '\[FLOW-WIN' "$SERIAL11"

# ==============================================================================
# SUITE 12: FlowOS v2.1.0 FlowBrowser v2 (FlowOS)
#           HTML5/CSS3 box-model + flex layout, DOM + FlowJS v2 mutation,
#           multi-tab / back-forward history / bookmarks, HTTP 302 redirect +
#           cookie jar, chunked transfer + RFC 1952/1951 gzip + CRC32,
#           Content-Disposition file download. Screenshots: flow-browser-v2.png
#           and Settings -> System -> About (v2.1.0).
# ==============================================================================
echo "=== [SUITE 12/12] Verifying FlowBrowser v2 v2.1.0 (HTML5/CSS3 + DOM/FlowJS v2 + Tabs + Cookies + Gzip + Downloads) ==="
SERIAL12="build/verify/serial-browser-v2.log"
MON_SOCK12="/tmp/flowos-mon12-$.sock"
rm -f "$SERIAL12" "$MON_SOCK12" build/verify/flow-browser-v2.ppm build/verify/flow-settings-v21.ppm
cp "$OVMF_VARS_SRC" build/verify/OVMF_VARS_S12.fd

qemu-system-x86_64 \
    -machine q35 -cpu max -smp 4 -m 512M -display none -no-reboot -vga std \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" \
    -drive if=pflash,format=raw,file=build/verify/OVMF_VARS_S12.fd \
    -drive format=raw,file=build/flowos.img \
    -serial "file:$SERIAL12" \
    -monitor "unix:$MON_SOCK12,server,nowait" &
QEMU_PID=$!

python3 - "$MON_SOCK12" "$SERIAL12" <<'PYEOF'
import os, socket, sys, time
from PIL import Image

mon_sock, serial_log = sys.argv[1], sys.argv[2]
for _ in range(100):
    if os.path.exists(mon_sock):
        break
    time.sleep(0.1)

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(mon_sock)
s.settimeout(2.0)
try:
    s.recv(4096)
except Exception:
    pass

def send_mon(cmd):
    s.sendall((cmd + "\n").encode())
    time.sleep(0.08)
    try:
        s.recv(4096)
    except Exception:
        pass

keymap = {" ": "spc", "-": "minus", ".": "dot", "/": "slash"}
def type_cmd(txt):
    for ch in txt:
        send_mon(f"sendkey {keymap.get(ch, ch)}")
    send_mon("sendkey ret")

def wait_marker(marker, timeout_s=90.0):
    t = time.time()
    while time.time() - t < timeout_s:
        if os.path.exists(serial_log):
            data = open(serial_log, errors="replace").read()
            if marker in data:
                return data
        time.sleep(0.15)
    cur = open(serial_log, errors="replace").read() if os.path.exists(serial_log) else "(no log)"
    raise RuntimeError(f"Timed out waiting for {marker}. Log:\n" + cur)

wait_marker("[FLOW-KERNEL] READY_INTERACTIVE", 90.0)
time.sleep(0.4)
for _ in range(4):
    send_mon("sendkey ret")
    time.sleep(0.25)
wait_marker("[FLOW-UI] HOME_SCREEN_RENDERED", 20.0)
time.sleep(0.3)

type_cmd("test-browser-v2")
wait_marker("[FLOW-BROWSER2] SUITE12_ALL_PASSED", 45.0)
time.sleep(0.8)
send_mon("screendump build/verify/flow-browser-v2.ppm")
time.sleep(0.3)
if os.path.exists("build/verify/flow-browser-v2.ppm"):
    Image.open("build/verify/flow-browser-v2.ppm").save("docs/verification/flow-browser-v2.png")
    print("Saved docs/verification/flow-browser-v2.png")

type_cmd("open about")
wait_marker("[FLOW-UI] SETTINGS_SYSTEM_ABOUT_OK", 15.0)
time.sleep(0.5)
send_mon("screendump build/verify/flow-settings-v21.ppm")
time.sleep(0.3)
if os.path.exists("build/verify/flow-settings-v21.ppm"):
    Image.open("build/verify/flow-settings-v21.ppm").save("docs/verification/flow-settings-system-about.png")
    print("Saved docs/verification/flow-settings-system-about.png")

send_mon("quit")
s.close()
PYEOF

wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=""

for m in \
    '[FLOW-BROWSER2] PMM_STATE_INIT_OK PAGES=96' \
    '[FLOW-BROWSER2] SUITE12_START' \
    '[FLOW-BROWSER2] LAYOUT_HTML5_CSS3_OK NODES=' \
    'FLEX=ROW HIT_LINK=OK' \
    '[FLOW-BROWSER2] DOM_FLOWJS2_MUTATION_OK JSON=OK CLICK_EVENT=OK' \
    '[FLOW-BROWSER2] TABS_HISTORY_BOOKMARKS_OK TABS=' \
    'BACK_FWD=OK' \
    '[FLOW-BROWSER2] REDIRECT_302_COOKIE_JAR_OK STATUS=302 COOKIES=2' \
    '[FLOW-BROWSER2] CHUNKED_GZIP_RFC1952_OK IN=93 OUT=101 CRC32=OK' \
    '[FLOW-BROWSER2] FILE_DOWNLOAD_SAVED_OK FILE=release-v210.txt BYTES=47' \
    '[FLOW-BROWSER2] SUITE12_ALL_PASSED' \
    '[FLOW-UI] SETTINGS_SYSTEM_ABOUT_OK'
do
    grep -Fq "$m" "$SERIAL12" || { echo "FAIL: Suite 12 missing $m"; cat "$SERIAL12"; exit 1; }
done
test -s docs/verification/flow-browser-v2.png || { echo "FAIL: Suite 12 flow-browser-v2.png missing"; exit 1; }
test -s docs/verification/flow-settings-system-about.png || { echo "FAIL: Suite 12 flow-settings-system-about.png missing"; exit 1; }

echo "PASS: Suite 12 verified FlowBrowser v2 v2.1.0 (HTML5/CSS3 + DOM/FlowJS v2 + Tabs/History/Bookmarks + 302/Cookies + Chunked/Gzip + Downloads)!"
echo "=== SUITE 12 (FLOWBROWSER v2) SERIAL LOG ==="
grep -E '\[FLOW-BROWSER2\]|SETTINGS_SYSTEM_ABOUT' "$SERIAL12"

# ==============================================================================
# SUITE 13: FlowOS v2.3.0 FlowBench (FlowOS Native OS Benchmark Suite)
#           Calibrated PIT Ch2 TSC, Cold Boot Time, CPU Integer (Sieve 1M + 50M ALU),
#           SHA-256, SHA3-256, XChaCha20-Poly1305, Memory BW & Pointer-Chase Latency,
#           Strictly Read-Only Storage (AHCI), 2D Fill + 3D FlowDX Gouraud,
#           Composite Score & flowbench-flowos.json. Screenshots: flow-bench.png
#           and Settings -> System -> About (v2.2.1).
# ==============================================================================
echo "=== [SUITE 13/14] Verifying FlowBench v2.3.0 (Calibrated TSC + 7 Benchmark Workloads + JSON + Liquid Glass UI) ==="
SERIAL13="build/verify/serial-bench.log"
MON_SOCK13="/tmp/flowos-mon13-$$.sock"
rm -f "$SERIAL13" "$MON_SOCK13" build/verify/flow-bench.ppm build/verify/flow-settings-v22.ppm build/verify/bench-sata.img
cp "$OVMF_VARS_SRC" build/verify/OVMF_VARS_S13.fd
cp build/vault.img build/verify/bench-sata.img

qemu-system-x86_64 \
    -machine q35 -cpu max -smp 4 -m 512M -display none -no-reboot -vga std \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" \
    -drive if=pflash,format=raw,file=build/verify/OVMF_VARS_S13.fd \
    -drive format=raw,file=build/flowos.img \
    -device ich9-ahci,id=ahci0 \
    -drive file=build/verify/bench-sata.img,format=raw,if=none,id=satadisk \
    -device ide-hd,drive=satadisk,bus=ahci0.0 \
    -serial "file:$SERIAL13" \
    -monitor "unix:$MON_SOCK13,server,nowait" &
QEMU_PID=$!

python3 - "$MON_SOCK13" "$SERIAL13" <<'PYEOF'
import os, socket, sys, time
from PIL import Image

mon_sock, serial_log = sys.argv[1], sys.argv[2]
for _ in range(100):
    if os.path.exists(mon_sock):
        break
    time.sleep(0.1)

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(mon_sock)
s.settimeout(2.0)
try:
    s.recv(4096)
except Exception:
    pass

def send_mon(cmd):
    s.sendall((cmd + "\n").encode())
    time.sleep(0.08)
    try:
        s.recv(4096)
    except Exception:
        pass

keymap = {" ": "spc", "-": "minus", ".": "dot", "/": "slash"}
def type_cmd(txt):
    for ch in txt:
        send_mon(f"sendkey {keymap.get(ch, ch)}")
    send_mon("sendkey ret")

def wait_marker(marker, timeout_s=120.0):
    t = time.time()
    while time.time() - t < timeout_s:
        if os.path.exists(serial_log):
            data = open(serial_log, errors="replace").read()
            if marker in data:
                return data
        time.sleep(0.15)
    cur = open(serial_log, errors="replace").read() if os.path.exists(serial_log) else "(no log)"
    raise RuntimeError(f"Timed out waiting for {marker}. Log:\n" + cur)

wait_marker("[FLOW-KERNEL] READY_INTERACTIVE", 90.0)
time.sleep(0.4)
for _ in range(4):
    send_mon("sendkey ret")
    time.sleep(0.25)
wait_marker("[FLOW-UI] HOME_SCREEN_RENDERED", 20.0)
time.sleep(0.3)

type_cmd("test-bench")
wait_marker("[FLOW-BENCH] SUITE13_ALL_PASSED", 120.0)
time.sleep(0.8)
send_mon("screendump build/verify/flow-bench.ppm")
time.sleep(0.3)
if os.path.exists("build/verify/flow-bench.ppm"):
    Image.open("build/verify/flow-bench.ppm").save("docs/verification/flow-bench.png")
    print("Saved docs/verification/flow-bench.png")

type_cmd("open about")
wait_marker("[FLOW-UI] SETTINGS_SYSTEM_ABOUT_OK", 15.0)
time.sleep(0.5)
send_mon("screendump build/verify/flow-settings-v22.ppm")
time.sleep(0.3)
if os.path.exists("build/verify/flow-settings-v22.ppm"):
    Image.open("build/verify/flow-settings-v22.ppm").save("docs/verification/flow-settings-system-about.png")
    print("Saved docs/verification/flow-settings-system-about.png")

send_mon("quit")
s.close()
PYEOF

wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=""

for m in \
    '[FLOW-BENCH] PMM_INIT_OK PAGES=1408 TSC_KHZ=' \
    '[FLOW-BENCH] SUITE13_START' \
    '[FLOW-BENCH] BOOT_MS=' \
    '[FLOW-BENCH] CPU_INT MS=' \
    'PRIMES=78498' \
    '[FLOW-BENCH] SHA256 MS=' \
    '[FLOW-BENCH] SHA3 MS=' \
    '[FLOW-BENCH] XCHACHA MS=' \
    '[FLOW-BENCH] MEM_BW MS=' \
    '[FLOW-BENCH] STORAGE MS=' \
    'MODE=2' \
    '[FLOW-BENCH] GFX_2D MS=' \
    '[FLOW-BENCH] GFX_3D MS=' \
    '[FLOW-BENCH] COMPOSITE_SCORE=' \
    '[FLOW-BENCH] JSON_SAVED FILE=flowbench-flowos.json BYTES=' \
    '[FLOW-BENCH] SUITE13_ALL_PASSED' \
    '[FLOW-UI] SETTINGS_SYSTEM_ABOUT_OK'
do
    grep -Fq "$m" "$SERIAL13" || { echo "FAIL: Suite 13 missing $m"; cat "$SERIAL13"; exit 1; }
done
test -s docs/verification/flow-bench.png || { echo "FAIL: Suite 13 flow-bench.png missing"; exit 1; }
test -s docs/verification/flow-settings-system-about.png || { echo "FAIL: Suite 13 flow-settings-system-about.png missing"; exit 1; }

echo "PASS: Suite 13 verified FlowBench v2.3.0 (Calibrated TSC + 7 Real Workloads + JSON + Liquid Glass UI)!"
echo "=== SUITE 13 (FLOWBENCH) SERIAL LOG ==="
grep -E '\[FLOW-BENCH\]|SETTINGS_SYSTEM_ABOUT' "$SERIAL13"

# ==============================================================================
# SUITE 14: FlowOS v2.3.0 Non-Destructive Dual-Boot Partition Manager
# ==============================================================================
echo "=== [SUITE 14/14] Verifying FlowOS v2.3.0 Non-Destructive Dual-Boot Partition Manager ==="
SERIAL14="build/verify/serial-dualboot.log"
WIN_DISK="build/verify/win2025-dualboot.img"
MON_SOCK14="build/verify/mon14.sock"
rm -f "$SERIAL14" "$WIN_DISK" "$MON_SOCK14" build/verify/flow-installer-v23.ppm build/verify/flow-settings-v23.ppm

SGDISK_BIN="$(PATH="$PATH:/sbin:/usr/sbin" command -v sgdisk)"
dd if=/dev/zero of="$WIN_DISK" bs=1M count=256 status=none
"$SGDISK_BIN" --zap-all "$WIN_DISK" >/dev/null
"$SGDISK_BIN" -n 1:2048:67583    -t 1:ef00 -c 1:"EFI system partition"         "$WIN_DISK" >/dev/null
"$SGDISK_BIN" -n 2:67584:100351  -t 2:0c01 -c 2:"Microsoft reserved partition" "$WIN_DISK" >/dev/null
"$SGDISK_BIN" -n 3:100352:231423 -t 3:0700 -c 3:"Windows Server 2025"          "$WIN_DISK" >/dev/null

python3 - "$WIN_DISK" > build/verify/win2025-pre-hashes.txt <<'PYEOF'
import hashlib, sys

path = sys.argv[1]
parts = [
    ("EFI",  2048,   67583),
    ("MSR",  67584,  100351),
    ("NTFS", 100352, 231423),
]
with open(path, "r+b") as f:
    for name, slba, elba in parts:
        nsec = elba - slba + 1
        for tag, off_sec in [("START", 0), ("MID", nsec // 2), ("END", nsec - 1)]:
            buf = bytearray(512)
            pat = f"WIN2025-{name}-{tag}-SENTINEL-DO-NOT-TOUCH!".encode()
            for i in range(512):
                buf[i] = pat[i % len(pat)]
            if name == "NTFS" and off_sec == 0:
                buf[0:3] = b"\xeb\x52\x90"
                buf[3:11] = b"NTFS    "
                buf[510:512] = b"\x55\xaa"
            f.seek((slba + off_sec) * 512)
            f.write(buf)
    f.flush()
    for name, slba, elba in parts:
        f.seek(slba * 512)
        data = f.read((elba - slba + 1) * 512)
        print(f"{name}:{hashlib.sha256(data).hexdigest()}")
PYEOF
cat build/verify/win2025-pre-hashes.txt

cp "$OVMF_VARS_SRC" build/verify/OVMF_VARS_S14.fd
qemu-system-x86_64 \
    -machine q35 -cpu max -smp 4 -m 512M -display none -no-reboot -vga std \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" \
    -drive if=pflash,format=raw,file=build/verify/OVMF_VARS_S14.fd \
    -drive format=raw,file=build/flowos.img \
    -device ich9-ahci,id=ahci0 \
    -drive file="$WIN_DISK",if=none,id=windisk,format=raw \
    -device ide-hd,drive=windisk,bus=ahci0.0 \
    -serial "file:$SERIAL14" \
    -monitor "unix:$MON_SOCK14,server,nowait" &
QEMU_PID=$!

python3 - "$MON_SOCK14" "$SERIAL14" <<'PYEOF'
import os, socket, sys, time
from PIL import Image

mon_sock, serial_log = sys.argv[1], sys.argv[2]
for _ in range(100):
    if os.path.exists(mon_sock):
        break
    time.sleep(0.1)

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(mon_sock)
s.settimeout(2.0)
try:
    s.recv(4096)
except Exception:
    pass

def send_mon(cmd):
    s.sendall((cmd + "\n").encode())
    time.sleep(0.08)
    try:
        s.recv(4096)
    except Exception:
        pass

keymap = {" ": "spc", "-": "minus", ".": "dot", "/": "slash"}
def type_cmd(txt):
    for ch in txt:
        send_mon(f"sendkey {keymap.get(ch, ch)}")
    send_mon("sendkey ret")

def wait_marker(marker, timeout_s=90.0):
    t = time.time()
    while time.time() - t < timeout_s:
        if os.path.exists(serial_log):
            data = open(serial_log, errors="replace").read()
            if marker in data:
                return data
        time.sleep(0.15)
    cur = open(serial_log, errors="replace").read() if os.path.exists(serial_log) else "(no log)"
    raise RuntimeError(f"Timed out waiting for {marker}. Log:\n" + cur)

wait_marker("[FLOW-KERNEL] READY_INTERACTIVE", 90.0)
time.sleep(0.5)
for _ in range(4):
    send_mon("sendkey ret")
    time.sleep(0.25)
wait_marker("[FLOW-UI] HOME_SCREEN_RENDERED", 20.0)
time.sleep(0.3)

# 1. Open Dual-Boot Partition Manager and capture flow-installer.png
type_cmd("open installer")
wait_marker("[FLOW-INSTALL] UI_RENDERED_OK", 20.0)
time.sleep(0.6)
send_mon("screendump build/verify/flow-installer-v23.ppm")
time.sleep(0.3)
if os.path.exists("build/verify/flow-installer-v23.ppm"):
    Image.open("build/verify/flow-installer-v23.ppm").save("docs/verification/flow-installer.png")
    print("Saved docs/verification/flow-installer.png")

# 2. Run Non-Destructive Dual-Boot Install into Unallocated Free Space
type_cmd("test-dualboot-install")
wait_marker("[FLOW-INSTALL] DUALBOOT_GPT_PRESERVED_OK", 120.0)
time.sleep(0.5)

# 3. Capture Settings -> System & About (v2.3.0)
type_cmd("open about")
wait_marker("[FLOW-UI] SETTINGS_SYSTEM_ABOUT_OK", 15.0)
time.sleep(0.5)
send_mon("screendump build/verify/flow-settings-v23.ppm")
time.sleep(0.3)
if os.path.exists("build/verify/flow-settings-v23.ppm"):
    Image.open("build/verify/flow-settings-v23.ppm").save("docs/verification/flow-settings-system-about.png")
    print("Saved docs/verification/flow-settings-system-about.png")

send_mon("quit")
s.close()
PYEOF

wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=""

for m in \
    '[FLOW-INSTALL] UI_RENDERED_OK' \
    '[FLOW-INSTALL] DUALBOOT_SCAN PROTECTED=3 FREE_GAPS=1' \
    '[FLOW-INSTALL] GPT_WRITTEN CRC32_OK' \
    '[FLOW-INSTALL] FAT32_ESP_FORMATTED FILES=6' \
    '[FLOW-INSTALL] VAULTFS_PART_READY' \
    '[FLOW-INSTALL] DUALBOOT_TARGET MODE=A ESP_LBA=231424' \
    '[FLOW-INSTALL] DUALBOOT_GPT_PRESERVED_OK' \
    '[FLOW-UI] SETTINGS_SYSTEM_ABOUT_OK'
do
    grep -Fq "$m" "$SERIAL14" || { echo "FAIL: Suite 14 missing $m"; cat "$SERIAL14"; exit 1; }
done

echo "--- Verifying Dual-Boot Disk GPT with sgdisk -v & sgdisk -p ---"
"$SGDISK_BIN" -v "$WIN_DISK" | tee build/verify/sgdisk-dualboot-v.log
grep -Fq 'No problems found' build/verify/sgdisk-dualboot-v.log || { echo "FAIL: sgdisk -v reported errors on dual-boot disk"; exit 1; }
"$SGDISK_BIN" -p "$WIN_DISK" | tee build/verify/sgdisk-dualboot-p.log
grep -Fq 'EFI system partition' build/verify/sgdisk-dualboot-p.log || { echo "FAIL: Windows EFI missing"; exit 1; }
grep -Fq '0C01  Microsoft reserved' build/verify/sgdisk-dualboot-p.log || { echo "FAIL: Windows MSR missing"; exit 1; }
grep -Fq 'Windows Server 2025' build/verify/sgdisk-dualboot-p.log || { echo "FAIL: Windows NTFS missing"; exit 1; }
grep -Fq 'FlowOS Boot' build/verify/sgdisk-dualboot-p.log || { echo "FAIL: FlowOS Boot partition missing"; exit 1; }
grep -Fq 'FlowOS VaultFS' build/verify/sgdisk-dualboot-p.log || { echo "FAIL: FlowOS VaultFS partition missing"; exit 1; }

echo "--- Verifying Windows EFI, MSR, and NTFS C: are 100% IDENTICAL byte-for-byte (SHA-256) ---"
python3 - "$WIN_DISK" build/verify/win2025-pre-hashes.txt <<'PYEOF'
import hashlib, sys

path, pre_file = sys.argv[1], sys.argv[2]
expected = dict(line.strip().split(":") for line in open(pre_file) if ":" in line)
parts = [
    ("EFI",  2048,   67583),
    ("MSR",  67584,  100351),
    ("NTFS", 100352, 231423),
]
with open(path, "rb") as f:
    for name, slba, elba in parts:
        f.seek(slba * 512)
        actual = hashlib.sha256(f.read((elba - slba + 1) * 512)).hexdigest()
        assert actual == expected[name], f"CORRUPTION in {name}: expected {expected[name]}, got {actual}"
        print(f"BYTE-FOR-BYTE PRESERVED OK: {name} SHA-256={actual}")
PYEOF

echo "--- Verifying FlowOS Boot FAT32 ESP contents at LBA 231424 (offset 118489088) ---"
mdir -i "${WIN_DISK}@@118489088" ::/ ::/EFI/BOOT ::/EFI/FLOWOS | tee build/verify/mdir-dualboot-esp.log
grep -Fq 'BOOTX64  EFI' build/verify/mdir-dualboot-esp.log || { echo "FAIL: BOOTX64.EFI missing on FlowOS Boot ESP"; exit 1; }
grep -Fq 'KERNEL   ELF' build/verify/mdir-dualboot-esp.log || { echo "FAIL: KERNEL.ELF missing on FlowOS Boot ESP"; exit 1; }
grep -Fq 'KERNEL   SIG' build/verify/mdir-dualboot-esp.log || { echo "FAIL: KERNEL.SIG missing on FlowOS Boot ESP"; exit 1; }

test -s docs/verification/flow-installer.png || { echo "FAIL: Suite 14 flow-installer.png missing"; exit 1; }
test -s docs/verification/flow-settings-system-about.png || { echo "FAIL: Suite 14 flow-settings-system-about.png missing"; exit 1; }

echo "PASS: Suite 14 verified Non-Destructive Dual-Boot Partition Manager (sgdisk -v 0 problems + Windows EFI/MSR/NTFS 100% byte-for-byte preserved + FlowOS Boot ESP ready)!"
echo "=== SUITE 14 (DUAL-BOOT PARTITION MANAGER) SERIAL LOG ==="
grep -E '\[FLOW-INSTALL\]|SETTINGS_SYSTEM_ABOUT' "$SERIAL14"


# =============================================================================
# SUITE 15: FlowOS v2.3.1 Bare-Metal USB xHCI HID Keyboard + Mouse & Widescreen GOP
# =============================================================================
echo "=== [SUITE 15/15] Verifying FlowOS v2.3.1 USB xHCI HID Keyboard + Mouse + 1920x1080 GOP ==="
SERIAL15="build/verify/serial-suite15-usb-hid.log"
MON15="build/verify/mon-suite15.sock"
OVMF_VARS15="build/verify/ovmf-vars-suite15.fd"
rm -f "$SERIAL15" "$MON15" "$OVMF_VARS15"
cp "$OVMF_VARS_SRC" "$OVMF_VARS15"

qemu-system-x86_64 \
    -machine q35 \
    -cpu qemu64,+rdrand,+rdseed \
    -m 512M \
    -smp 2 \
    -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE" \
    -drive "if=pflash,format=raw,file=$OVMF_VARS15" \
    -drive "format=raw,file=build/flowos.img,if=ide" \
    -device qemu-xhci,id=xhci \
    -device usb-kbd,bus=xhci.0 \
    -device usb-mouse,bus=xhci.0 \
    -vga std \
    -display none \
    -serial "file:$SERIAL15" \
    -monitor "unix:$MON15,server,nowait" &
QEMU_PID=$!

python3 - "$SERIAL15" "$MON15" <<'PYEOF'
import os, socket, sys, time
from PIL import Image

serial_log, mon_sock = sys.argv[1], sys.argv[2]
t0 = time.time()
while not os.path.exists(mon_sock) and time.time() - t0 < 15:
    time.sleep(0.1)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(mon_sock)
s.settimeout(1.0)
try: s.recv(4096)
except Exception: pass

def send_mon(c):
    s.sendall((c + "\n").encode())
    time.sleep(0.15)
    try: s.recv(4096)
    except Exception: pass

def wait_marker(m, timeout=45.0):
    st = time.time()
    while time.time() - st < timeout:
        if os.path.exists(serial_log):
            txt = open(serial_log, errors="ignore").read()
            if m in txt:
                return True
        time.sleep(0.2)
    raise RuntimeError(f"Timeout waiting for {m}")

wait_marker("[FLOW-KERNEL] READY_INTERACTIVE", 45.0)
time.sleep(0.5)
send_mon("screendump build/verify/flow-oobe-v231.ppm")
time.sleep(0.3)
if os.path.exists("build/verify/flow-oobe-v231.ppm"):
    im = Image.open("build/verify/flow-oobe-v231.ppm")
    assert im.size[0] >= 1280 and im.size[1] >= 720, f"Expected widescreen GOP, got {im.size}"
    im.save("docs/verification/flow-oobe-setup.png")
    print(f"Saved docs/verification/flow-oobe-setup.png ({im.size[0]}x{im.size[1]})")

# Inject real USB HID Mouse movement + USB HID Keyboard Enter key
send_mon("mouse_move 40 30")
time.sleep(0.35)
send_mon("sendkey ret")
time.sleep(0.45)
wait_marker("[FLOW-XHCI] USB_MOUSE_REPORT_OK", 15.0)
wait_marker("[FLOW-XHCI] USB_KBD_REPORT_OK", 15.0)

send_mon("quit")
s.close()
PYEOF

wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=""

for m in \
    '[FLOW-BIOS] GOP=1920x1080' \
    '[FLOW-XHCI] CONTROLLER_READY' \
    '[FLOW-XHCI] USB HID Keyboard' \
    '[FLOW-XHCI] USB HID Mouse' \
    '[FLOW-USB] USB_HID_READY' \
    '[FLOW-XHCI] USB_MOUSE_REPORT_OK' \
    '[FLOW-XHCI] USB_KBD_REPORT_OK'
do
    grep -Fq "$m" "$SERIAL15" || { echo "FAIL: Suite 15 missing $m"; cat "$SERIAL15"; exit 1; }
done

echo "PASS: Suite 15 verified USB xHCI HID Keyboard + Mouse + 1920x1080 Widescreen GOP!"
echo "=== SUITE 15 (USB HID + WIDESCREEN GOP) SERIAL LOG ==="
grep -E '\[FLOW-BIOS\] GOP=|\[FLOW-XHCI\]|\[FLOW-USB\]' "$SERIAL15"

# =============================================================================
# SUITE 16: FlowOS v2.3.2 USB Hub Downstream HID Keyboard + Mouse & Auto-Installer
# =============================================================================
echo "=== [SUITE 16/16] Verifying FlowOS v2.3.2 USB Hub + Downstream HID Kbd/Mouse + Auto-Launched Dual-Boot Installer ==="
SERIAL16="build/verify/serial-suite16-usb-hub.log"
MON16="build/verify/mon-suite16.sock"
OVMF_VARS16="build/verify/ovmf-vars-suite16.fd"
rm -f "$SERIAL16" "$MON16" "$OVMF_VARS16"
cp "$OVMF_VARS_SRC" "$OVMF_VARS16"

qemu-system-x86_64 \
    -machine q35 \
    -cpu qemu64,+rdrand,+rdseed \
    -m 512M \
    -smp 2 \
    -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE" \
    -drive "if=pflash,format=raw,file=$OVMF_VARS16" \
    -drive "format=raw,file=build/flowos.img,if=ide" \
    -device qemu-xhci,id=xhci \
    -device usb-hub,bus=xhci.0,id=hub1 \
    -device usb-kbd,bus=xhci.0,port=1.1 \
    -device usb-mouse,bus=xhci.0,port=1.2 \
    -vga std \
    -display none \
    -serial "file:$SERIAL16" \
    -monitor "unix:$MON16,server,nowait" &
QEMU_PID=$!

python3 - "$SERIAL16" "$MON16" <<'PYEOF'
import os, socket, sys, time
from PIL import Image

serial_log, mon_sock = sys.argv[1], sys.argv[2]
t0 = time.time()
while not os.path.exists(mon_sock) and time.time() - t0 < 15:
    time.sleep(0.1)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(mon_sock)
s.settimeout(1.0)
try: s.recv(4096)
except Exception: pass

def send_mon(c):
    s.sendall((c + "\n").encode())
    time.sleep(0.15)
    try: s.recv(4096)
    except Exception: pass

def wait_marker(m, timeout=45.0):
    st = time.time()
    while time.time() - st < timeout:
        if os.path.exists(serial_log):
            txt = open(serial_log, errors="ignore").read()
            if m in txt:
                return True
        time.sleep(0.1)
    raise RuntimeError(f"Timeout waiting for {m}")

wait_marker("[FLOW-DRIVERS] HARDWARE_INIT_OK", 45.0)
send_mon("screendump build/verify/flow-driver-init-v232.ppm")
if os.path.exists("build/verify/flow-driver-init-v232.ppm"):
    im0 = Image.open("build/verify/flow-driver-init-v232.ppm")
    im0.save("docs/verification/flow-driver-init.png")
    print(f"Saved docs/verification/flow-driver-init.png ({im0.size[0]}x{im0.size[1]})")

wait_marker("[FLOW-INSTALL] AUTO_LAUNCHED_OK", 45.0)
wait_marker("[FLOW-KERNEL] READY_INTERACTIVE", 45.0)
time.sleep(0.5)
send_mon("screendump build/verify/flow-installer-v232.ppm")
time.sleep(0.3)
if os.path.exists("build/verify/flow-installer-v232.ppm"):
    im = Image.open("build/verify/flow-installer-v232.ppm")
    assert im.size[0] >= 1280 and im.size[1] >= 720, f"Expected widescreen GOP, got {im.size}"
    im.save("docs/verification/flow-installer.png")
    print(f"Saved docs/verification/flow-installer.png ({im.size[0]}x{im.size[1]})")

# Inject real USB HID Mouse movement + USB HID Keyboard Enter behind the USB Hub!
send_mon("mouse_move 40 30")
time.sleep(0.35)
send_mon("sendkey ret")
time.sleep(0.45)
wait_marker("[FLOW-XHCI] USB_MOUSE_REPORT_OK", 15.0)
wait_marker("[FLOW-XHCI] USB_KBD_REPORT_OK", 15.0)

send_mon("quit")
s.close()
PYEOF

wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=""

for m in \
    '[FLOW-BIOS] GOP=1920x1080' \
    '[FLOW-DRIVERS] HARDWARE_INIT_OK' \
    '[FLOW-XHCI] CONTROLLER_READY' \
    '[FLOW-XHCI] USB Hub SLOT=' \
    '[FLOW-XHCI] USB HID Keyboard' \
    '[FLOW-XHCI] USB HID Mouse' \
    '[FLOW-USB] USB_HID_READY' \
    '[FLOW-INSTALL] AUTO_LAUNCHED_OK' \
    '[FLOW-XHCI] USB_MOUSE_REPORT_OK' \
    '[FLOW-XHCI] USB_KBD_REPORT_OK'
do
    grep -Fq "$m" "$SERIAL16" || { echo "FAIL: Suite 16 missing $m"; cat "$SERIAL16"; exit 1; }
done

echo "PASS: Suite 16 verified USB Hub + Downstream HID Keyboard/Mouse + Driver Init + Auto-Launched Dual-Boot Installer!"
echo "=== SUITE 16 (USB HUB + AUTO-INSTALLER) SERIAL LOG ==="
grep -E '\[FLOW-BIOS\] GOP=|\[FLOW-DRIVERS\]|\[FLOW-XHCI\]|\[FLOW-USB\]|\[FLOW-INSTALL\]' "$SERIAL16"

echo "ALL 16 FLOWOS v2.3.2 VERIFICATION SUITES PASSED!"


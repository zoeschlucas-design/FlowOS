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
VAULT_DISK="build/verify/vault-test.img"

rm -f "$SERIAL1" "$SERIAL2" "$TAMPER_LOG" "$MON_SOCK" "$VAULT_DISK" build/verify/*.ppm
dd if=/dev/zero of="$VAULT_DISK" bs=1M count=4 status=none
cp "$OVMF_VARS_SRC" build/verify/OVMF_VARS.fd

# Start local HTTP/1.1 test server on 127.0.0.1:18080 (reachable from QEMU SLIRP as 10.0.2.2:18080)
python3 - <<'PYEOF' &
import http.server, socketserver

HTML = b"""<html><head><title>FlowOS Live Web</title></head><body>
<h1>FlowOS Live Web Page (HTTP 200 OK)</h1>
<p>Fetched directly over 100% Pure-Flow Intel e1000 NIC!</p>
<p>Stack: PCI -> Intel e1000 -> ARP -> IPv4 -> TCP -> HTTP</p>
<p>FlowGuard Net Filter: CLEAN (0 scripts, 0 threats)</p>
<h2>Zoesch Technologies - FlowBrowser v0.2</h2>
<p>Zero C, Zero Rust, Zero external libraries.</p>
<p>Endpoint: http://10.0.2.2:18080/ (QEMU SLIRP Gateway)</p>
</body></html>
"""

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(HTML)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(HTML)
    def log_message(self, *args):
        pass

socketserver.TCPServer.allow_reuse_address = True
with socketserver.TCPServer(("127.0.0.1", 18080), Handler) as httpd:
    httpd.serve_forever()
PYEOF
HTTP_PID=$!

QEMU_PID=""
cleanup() {
    [ -n "$QEMU_PID" ] && kill "$QEMU_PID" 2>/dev/null || true
    kill "$HTTP_PID" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup EXIT
sleep 0.4

echo "=== [Test 1/3] Boot #1: PQC Signed Boot + e1000 HTTP + VaultFS Save + FlowGuard EICAR Quarantine ==="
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
    s.sendall((cmd + chr(10)).encode())
    time.sleep(0.18)
    try: return s.recv(4096).decode(errors="replace")
    except Exception: return ""

def type_cmd(text):
    keymap = {"-": "minus", " ": "spc", ".": "dot", "/": "slash"}
    for ch in text:
        send_mon(f"sendkey {keymap.get(ch, ch)}")
    send_mon("sendkey ret")

def wait_marker(marker, timeout_s=30.0):
    t = time.time()
    while time.time() - t < timeout_s:
        if os.path.exists(serial_log):
            data = open(serial_log, errors="replace").read()
            if marker in data:
                return data
        time.sleep(0.1)
    cur = open(serial_log, errors="replace").read() if os.path.exists(serial_log) else "(no log)"
    raise RuntimeError(f"Timed out waiting for {marker}. Log:" + chr(10) + cur)

# 1. Capture Flow BIOS Portable screen
wait_marker("[FLOW-BIOS] UI_READY", 30.0)
time.sleep(0.2)
send_mon("screendump build/verify/flow-bios-boot.ppm")

# 2. Wait for Kernel desktop + e1000 NIC
wait_marker("[FLOW-KERNEL] READY_INTERACTIVE", 30.0)
time.sleep(0.2)

# 3. Live HTTP GET via Intel e1000 -> FlowBrowser v0.2!
type_cmd("browse")
wait_marker("[FLOW-BROWSER] HTTP_200_RENDERED", 20.0)
time.sleep(0.3)
send_mon("screendump build/verify/flow-desktop-boot.ppm")
print("Captured flow-desktop-boot.ppm (live e1000 HTTP 200 rendered!)")

# 4. Persist /home/persist.txt to encrypted ATA PIO disk (vault.img)
type_cmd("save")
wait_marker("[VAULTFS] DISK_SAVED_OK", 15.0)
time.sleep(0.2)

# 5. Test FlowGuard Pre-Exec PQC Signature Block
type_cmd("exec")
wait_marker("[FLOWGUARD] EXEC_BLOCKED_UNSIGNED", 15.0)
time.sleep(0.2)

# 6. Inject official 68-byte EICAR test file -> FlowGuard SHA3-256 detection + PQC Quarantine + switch to FlowGuard GUI!
type_cmd("threat-sim")
log_data = wait_marker("[FLOWGUARD] FLOWGUARD_THREAT_QUARANTINED", 20.0)
time.sleep(0.3)
send_mon("screendump build/verify/flow-guard-view.ppm")
print("Captured flow-guard-view.ppm (live FlowGuard EICAR quarantine!)")

send_mon("quit")

required = [
    "[FLOW-BIOS] PQC_SIG_VERIFIED",
    "[FLOW-BIOS] EXIT_BOOT_SERVICES_OK",
    "[FLOW-KERNEL] PURE_FLOW_KERNEL_START",
    "[FLOW-KERNEL] PQC_ATTESTATION_OK",
    "[FLOW-KERNEL] PQC_SELF_TEST_OK",
    "[FLOW-KERNEL] VAULTFS_MOUNTED",
    "[FLOW-NET] NIC_E1000_READY",
    "[FLOW-NET] TCP_CONNECTED",
    "[FLOW-BROWSER] HTTP_200_RENDERED",
    "[VAULTFS] DISK_SAVED_OK",
    "[FLOWGUARD] EXEC_BLOCKED_UNSIGNED",
    "[FLOWGUARD] FLOWGUARD_THREAT_QUARANTINED",
]
for m in required:
    if m not in log_data:
        raise RuntimeError(f"Missing marker: {m}")

for name in ("flow-bios-boot", "flow-desktop-boot", "flow-guard-view"):
    img = Image.open(f"build/verify/{name}.ppm").convert("RGB")
    img.save(f"build/verify/{name}.png", "PNG")
    img.save(f"docs/verification/{name}.png", "PNG")
    print(f"Verified docs/verification/{name}.png: {img.size[0]}x{img.size[1]}")
PYEOF

wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=""

echo "=== [Test 2/3] Boot #2: Cold Reboot Persistence Check (ATA PIO VaultFS decrypts /home/persist.txt) ==="
cp "$OVMF_VARS_SRC" build/verify/OVMF_VARS2.fd
timeout 20 qemu-system-x86_64     -machine q35 -cpu max -m 512M -display none -no-reboot -vga std     -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE"     -drive if=pflash,format=raw,file=build/verify/OVMF_VARS2.fd     -drive format=raw,file=build/flowos.img     -device piix3-ide,id=ide0     -drive file="$VAULT_DISK",format=raw,if=none,id=vaultdisk     -device ide-hd,drive=vaultdisk,bus=ide0.0     -serial "file:$SERIAL2" >/dev/null 2>&1 || true

grep -Fq '[VAULTFS] PERSISTENT_READ_OK' "$SERIAL2" || { echo "FAIL: Boot #2 missing PERSISTENT_READ_OK"; cat "$SERIAL2"; exit 1; }
grep -Fq '[VAULTFS] PERSISTED_USER_FILE_VERIFIED' "$SERIAL2" || { echo "FAIL: Boot #2 missing PERSISTED_USER_FILE_VERIFIED"; cat "$SERIAL2"; exit 1; }
echo "PASS: Boot #2 authenticated & decrypted persistent VaultFS + /home/persist.txt across full QEMU reboot!"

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
echo "=== BOOT #2 (PERSISTENCE) SERIAL LOG ==="
cat "$SERIAL2"
echo "ALL PASS 3 PURE-FLOW FLOWOS CHECKS PASSED!"

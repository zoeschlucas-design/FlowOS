#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

mkdir -p build/verify docs/verification
OVMF_CODE="/usr/share/OVMF/OVMF_CODE_4M.fd"
OVMF_VARS_SRC="/usr/share/OVMF/OVMF_VARS_4M.fd"
SERIAL_LOG="build/verify/serial.log"
TAMPER_LOG="build/verify/tamper-serial.log"
MON_SOCK="build/verify/qemu-mon.sock"

rm -f "$SERIAL_LOG" "$TAMPER_LOG" "$MON_SOCK" build/verify/*.ppm
cp "$OVMF_VARS_SRC" build/verify/OVMF_VARS.fd

echo "=== [Test 1/2] Live QEMU/OVMF Pure-Flow Signed Boot + Interactive FlowGuard Scan ==="
qemu-system-x86_64     -machine q35     -cpu max     -m 512M     -display none     -no-reboot     -vga std     -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE"     -drive if=pflash,format=raw,file=build/verify/OVMF_VARS.fd     -drive format=raw,file=build/flowos.img     -serial "file:$SERIAL_LOG"     -monitor "unix:$MON_SOCK,server,nowait" &
QEMU_PID=$!

cleanup() {
    kill "$QEMU_PID" 2>/dev/null || true
    wait "$QEMU_PID" 2>/dev/null || true
}
trap cleanup EXIT

python3 - <<'PYEOF'
import os, socket, time
from PIL import Image

mon_sock = "build/verify/qemu-mon.sock"
serial_log = "build/verify/serial.log"

t0 = time.time()
while not os.path.exists(mon_sock):
    if time.time() - t0 > 10:
        raise RuntimeError("QEMU monitor socket did not appear")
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
    time.sleep(0.25)
    try:
        return s.recv(4096).decode(errors="replace")
    except Exception:
        return ""

def wait_marker(marker, timeout_s=30.0):
    t = time.time()
    while time.time() - t < timeout_s:
        if os.path.exists(serial_log):
            with open(serial_log, "r", errors="replace") as f:
                data = f.read()
            if marker in data:
                return data
        time.sleep(0.1)
    cur = open(serial_log, errors="replace").read() if os.path.exists(serial_log) else "(no log)"
    raise RuntimeError(f"Timed out waiting for {marker}. Log so far:\n{cur}")

# 1. Capture Flow BIOS Portable screen (PQC verified)
wait_marker("[FLOW-BIOS] UI_READY", 30.0)
time.sleep(0.2)
send_mon("screendump build/verify/flow-bios-boot.ppm")
print("Captured build/verify/flow-bios-boot.ppm")

# 2. Wait for Flow Kernel interactive desktop
wait_marker("[FLOW-KERNEL] READY_INTERACTIVE", 30.0)
time.sleep(0.3)

# 3. Send live PS/2 keyboard command "scan" + Enter via QEMU monitor sendkey!
for k in ("s", "c", "a", "n", "ret"):
    send_mon(f"sendkey {k}")
log_data = wait_marker("[FLOWGUARD] SCAN_CLEAN", 15.0)
time.sleep(0.3)
send_mon("screendump build/verify/flow-desktop-boot.ppm")
print("Captured build/verify/flow-desktop-boot.ppm (with live FlowGuard scan!)")
send_mon("quit")

required = [
    "[FLOW-BIOS] INIT",
    "[FLOW-BIOS] LOADING_KERNEL",
    "[FLOW-BIOS] UI_READY",
    "[FLOW-BIOS] PQC_SIG_VERIFIED",
    "[FLOW-BIOS] EXIT_BOOT_SERVICES_OK",
    "[FLOW-BIOS] JUMP_KERNEL",
    "[FLOW-KERNEL] PURE_FLOW_KERNEL_START",
    "[FLOW-KERNEL] PQC_ATTESTATION_OK",
    "[FLOW-KERNEL] ENTROPY_POOL_SEEDED",
    "[FLOW-KERNEL] PQC_SELF_TEST_OK",
    "[FLOW-KERNEL] VAULTFS_MOUNTED",
    "[FLOW-KERNEL] DESKTOP_RENDERED",
    "[FLOW-KERNEL] READY_INTERACTIVE",
    "[FLOWGUARD] SCAN_CLEAN",
]
for m in required:
    if m not in log_data:
        raise RuntimeError(f"Missing required serial marker: {m}")

for name in ("flow-bios-boot", "flow-desktop-boot"):
    ppm = f"build/verify/{name}.ppm"
    png = f"build/verify/{name}.png"
    doc_png = f"docs/verification/{name}.png"
    img = Image.open(ppm).convert("RGB")
    img.save(png, "PNG")
    img.save(doc_png, "PNG")
    w, h = img.size
    colors = img.getcolors(maxcolors=200000)
    unique = len(colors) if colors else 200000
    print(f"Verified {png}: {w}x{h}, {unique} unique colors")
    if w < 1024 or h < 768 or unique < 10:
        raise RuntimeError(f"Invalid screenshot {png} ({w}x{h}, {unique} colors)")
PYEOF

wait "$QEMU_PID" 2>/dev/null || true
trap - EXIT

echo "=== [Test 2/2] Negative Tamper Test (1-byte flip in KERNEL.ELF must halt with PQC_SIG_FAILED) ==="
rm -rf build/verify/esp-tamper
cp -r build/esp build/verify/esp-tamper
python3 - <<'PYEOF'
p = "build/verify/esp-tamper/EFI/FLOWOS/KERNEL.ELF"
data = bytearray(open(p, "rb").read())
data[4200] ^= 0x01
open(p, "wb").write(data)
print("Flipped 1 bit at offset 4200 of tampered KERNEL.ELF")
PYEOF
cp "$OVMF_VARS_SRC" build/verify/OVMF_VARS_TAMPER.fd
timeout 15 qemu-system-x86_64     -machine q35 -cpu max -m 512M -display none -no-reboot -vga std     -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE"     -drive if=pflash,format=raw,file=build/verify/OVMF_VARS_TAMPER.fd     -drive format=raw,file="fat:rw:build/verify/esp-tamper"     -serial "file:$TAMPER_LOG" >/dev/null 2>&1 || true

grep -Fq '[FLOW-BIOS] PQC_SIG_FAILED' "$TAMPER_LOG" || { echo "FAIL: Tamper test did not log PQC_SIG_FAILED"; cat "$TAMPER_LOG"; exit 1; }
if grep -q 'PURE_FLOW_KERNEL_START' "$TAMPER_LOG"; then
    echo "FAIL: Tampered kernel booted!"
    exit 1
fi
echo "PASS: Tampered KERNEL.ELF rejected with [FLOW-BIOS] PQC_SIG_FAILED and boot halted!"

echo "=== SERIAL LOG (VALID BOOT) ==="
cat "$SERIAL_LOG"
echo "=== SERIAL LOG (TAMPER TEST) ==="
cat "$TAMPER_LOG"
echo "ALL PURE-FLOW FLOWOS + PQC + FLOWGUARD QEMU CHECKS PASSED!"

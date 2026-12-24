#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

mkdir -p build/verify docs/verification

OVMF_CODE="/usr/share/OVMF/OVMF_CODE_4M.fd"
OVMF_VARS_SRC="/usr/share/OVMF/OVMF_VARS_4M.fd"
OVMF_VARS="build/verify/OVMF_VARS.fd"
SERIAL_LOG="build/verify/serial.log"
MON_SOCK="build/verify/qemu-mon.sock"

if [ ! -f "$OVMF_CODE" ] || [ ! -f "$OVMF_VARS_SRC" ]; then
    echo "ERROR: OVMF firmware not found at $OVMF_CODE" >&2
    exit 1
fi

cp "$OVMF_VARS_SRC" "$OVMF_VARS"
rm -f "$SERIAL_LOG" "$MON_SOCK" build/verify/*.ppm build/verify/*.png

echo "==> Starting QEMU/OVMF live boot verification..."
qemu-system-x86_64     -machine q35     -cpu qemu64     -m 512M     -vga std     -display none     -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE"     -drive if=pflash,format=raw,file="$OVMF_VARS"     -drive format=raw,file=build/flowos.img     -serial file:"$SERIAL_LOG"     -monitor unix:"$MON_SOCK",server,nowait     -no-reboot &
QEMU_PID=$!

cleanup() {
    if kill -0 "$QEMU_PID" 2>/dev/null; then
        kill "$QEMU_PID" 2>/dev/null || true
        wait "$QEMU_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT

python3 - "$SERIAL_LOG" "$MON_SOCK" <<'PYEOF'
import os, socket, sys, time
from PIL import Image

serial_log, mon_sock = sys.argv[1], sys.argv[2]

def send_mon(cmd):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5.0)
    s.connect(mon_sock)
    time.sleep(0.05)
    try:
        s.recv(4096)
    except Exception:
        pass
    s.sendall((cmd + "\n").encode("ascii"))
    time.sleep(0.25)
    try:
        s.recv(4096)
    except Exception:
        pass
    s.close()

def wait_marker(marker, timeout_s=30.0):
    t0 = time.time()
    while time.time() - t0 < timeout_s:
        if os.path.exists(serial_log):
            with open(serial_log, "r", errors="replace") as f:
                data = f.read()
            if marker in data:
                return data
        time.sleep(0.1)
    raise RuntimeError(f"Timed out waiting for serial marker: {marker}")

# 1. Wait for Flow BIOS Portable UI to render
wait_marker("[FLOW-BIOS] UI_READY", 25.0)
time.sleep(0.3)
send_mon("screendump build/verify/flow-bios-boot.ppm")
print("Captured Flow BIOS Portable screendump")

# 2. Wait for Flow Kernel post-ExitBootServices splash
log_data = wait_marker("[FLOW-KERNEL] READY_SAFE_HALT", 25.0)
time.sleep(0.3)
send_mon("screendump build/verify/flow-kernel-boot.ppm")
print("Captured Flow Kernel screendump")

send_mon("quit")

# Verify all required markers
required = [
    "[FLOW-BIOS] INIT",
    "[FLOW-BIOS] UI_READY",
    "[FLOW-BIOS] LOADING_KERNEL",
    "[FLOW-BIOS] EXIT_BOOT_SERVICES_OK",
    "[FLOW-BIOS] JUMP_KERNEL",
    "[FLOW-KERNEL] BOOT_START",
    "[FLOW-KERNEL] ABI_VERIFIED",
    "[FLOW-KERNEL] SPLASH_RENDERED",
    "[FLOW-KERNEL] READY_SAFE_HALT",
]
for m in required:
    if m not in log_data:
        raise RuntimeError(f"Missing required serial marker: {m}")

# Convert PPM screendumps to PNG and verify non-blank graphics
for name in ("flow-bios-boot", "flow-kernel-boot"):
    ppm = f"build/verify/{name}.ppm"
    png = f"build/verify/{name}.png"
    doc_png = f"docs/verification/{name}.png"
    img = Image.open(ppm).convert("RGB")
    img.save(png, "PNG")
    img.save(doc_png, "PNG")
    w, h = img.size
    colors = img.getcolors(maxcolors=100000)
    unique = len(colors) if colors else 100000
    print(f"Verified {png}: {w}x{h}, {unique} unique colors")
    if w < 640 or h < 480 or unique < 10:
        raise RuntimeError(f"Screenshot {png} appears blank or invalid ({w}x{h}, {unique} colors)")

print("ALL QEMU/OVMF BOOT VERIFICATION CHECKS PASSED")
PYEOF

echo "=== SERIAL LOG ==="
cat "$SERIAL_LOG"

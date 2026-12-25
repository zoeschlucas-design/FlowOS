#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FLOW_DIR="${FLOW_DIR:-/workspace/flow-clean}"
FLOWC_NATIVE="$FLOW_DIR/bootstrap/linux-x86_64/flowc_native"
FLOWC_BARE="$FLOW_DIR/build/bin/flowc_bare"
HEX2BIN="$FLOW_DIR/build/hex2bin"

if [ ! -x "$FLOWC_BARE" ] || [ ! -x "$HEX2BIN" ]; then
    echo "ERROR: Missing flowc_bare or hex2bin in $FLOW_DIR/build." >&2
    exit 1
fi

cd "$ROOT"
mkdir -p build/pure build/pqc build/esp/EFI/BOOT build/esp/EFI/FLOWOS

echo "=== [1/5] Building & verifying pure-Flow PQC tool (pqc_tool) ==="
cat crypto/sha3.flow crypto/sha256.flow crypto/chacha20_poly1305.flow crypto/x25519.flow crypto/ml_kem768.flow crypto/slh_dsa.flow crypto/x509_pqc.flow crypto/pqc_tool.flow > build/pqc/pqc_tool_all.flow
{ printf 'native-x64
1
'; wc -l < build/pqc/pqc_tool_all.flow | tr -d ' '; cat build/pqc/pqc_tool_all.flow; } > build/pqc/pqc_tool.in
env -i PATH="" "$FLOWC_NATIVE" < build/pqc/pqc_tool.in > build/pqc/pqc_tool.hex
grep -q '^FLOW_ELF_HEX_BEGIN$' build/pqc/pqc_tool.hex || { grep -v '^$' build/pqc/pqc_tool.hex | head -20 >&2; exit 1; }
"$HEX2BIN" FLOW_ELF_HEX_BEGIN FLOW_ELF_HEX_END < build/pqc/pqc_tool.hex > build/pqc/pqc_tool
chmod +x build/pqc/pqc_tool
printf 'test
' | build/pqc/pqc_tool | tee build/pqc/pqc_test.log
grep -q '^ALL_PQC_TESTS_PASSED$' build/pqc/pqc_test.log

echo "=== [2/5] Compiling 100% pure-Flow BOOTX64.EFI (uefi-pe64, zero C) ==="
cat crypto/sha3.flow crypto/slh_dsa.flow shared/flow_font.flow shared/flow_gfx.flow bios/flow_bios.flow > build/pure/bios_all.flow
{ printf 'uefi-pe64
1
'; wc -l < build/pure/bios_all.flow | tr -d ' '; cat build/pure/bios_all.flow; } > build/pure/bios.in
env -i PATH="" "$FLOWC_BARE" < build/pure/bios.in > build/pure/bios.hex
grep -q '^FLOW_UEFI_HEX_BEGIN$' build/pure/bios.hex || { grep -v '^$' build/pure/bios.hex | head -20 >&2; exit 1; }
"$HEX2BIN" FLOW_UEFI_HEX_BEGIN FLOW_UEFI_HEX_END < build/pure/bios.hex > build/BOOTX64.EFI

echo "=== [3/5] Compiling 100% pure-Flow KERNEL.ELF (bare-elf64, zero C) ==="
cat crypto/sha3.flow crypto/sha256.flow crypto/chacha20_poly1305.flow crypto/x25519.flow crypto/ml_kem768.flow crypto/slh_dsa.flow crypto/x509_pqc.flow shared/flow_font.flow shared/flow_gfx.flow kernel/cpu_isolation.flow kernel/ring3_multitask.flow kernel/pmm_paging.flow kernel/smp_apic.flow kernel/power_thermal.flow kernel/usb_xhci.flow kernel/storage_nvme_ahci.flow kernel/flow_pack.flow kernel/ata_vault.flow kernel/gpt_installer.flow kernel/flowguard.flow kernel/net_intel_pixel.flow kernel/net_e1000.flow kernel/usb_ipheth.flow kernel/tls13.flow kernel/ps2_mouse.flow kernel/ui_theme.flow kernel/ui_widgets.flow kernel/ui_wm.flow kernel/ui_overlays.flow kernel/flow_css_js.flow kernel/flow_browser_net.flow kernel/flow_browser_layout.flow kernel/flow_browser_js.flow kernel/flow_browser.flow kernel/wallpaper_manager.flow kernel/fort_knox.flow kernel/flow_compiler_embed.flow kernel/ui_flowcode.flow kernel/ui_apps.flow kernel/ui_installer.flow kernel/ui_media.flow kernel/ui_word.flow kernel/flowwin_api.flow kernel/flowwin_reg.flow kernel/flowwin_gui.flow kernel/flowwin_dx.flow kernel/flowwin_net_crypto.flow kernel/flowwin_proc_ipc.flow kernel/flowwin_shell_ole.flow kernel/flowwin_chromium_core.flow kernel/flowwin_chromium_ui_sec.flow kernel/flowwin_pe.flow kernel/ui_shell.flow kernel/flow_shell.flow kernel/flow_bench.flow kernel/flow_kernel.flow > build/pure/kernel_all.flow
{ printf 'bare-elf64
1
'; wc -l < build/pure/kernel_all.flow | tr -d ' '; cat build/pure/kernel_all.flow; } > build/pure/kernel.in
env -i PATH="" "$FLOWC_BARE" < build/pure/kernel.in > build/pure/kernel.hex
grep -q '^FLOW_BARE_ELF_HEX_BEGIN$' build/pure/kernel.hex || { grep -v '^$' build/pure/kernel.hex | head -20 >&2; exit 1; }
"$HEX2BIN" FLOW_BARE_ELF_HEX_BEGIN FLOW_BARE_ELF_HEX_END < build/pure/kernel.hex > build/KERNEL.ELF

echo "=== [4/5] Signing KERNEL.ELF -> KERNEL.SIG with pure-Flow SLH-DSA-SHAKE-128f ==="
od -An -v -tx1 build/KERNEL.ELF | tr -d ' 	' | awk 'NF > 0 { print }' > build/pqc/kernel.hexlines
{ printf 'sign
'; wc -l < build/pqc/kernel.hexlines | tr -d ' '; cat build/pqc/kernel.hexlines; } > build/pqc/sign.in
build/pqc/pqc_tool < build/pqc/sign.in > build/pqc/sign.out
grep -q '^FLOW_PQC_SIGNED_OK$' build/pqc/sign.out || { head -20 build/pqc/sign.out >&2; exit 1; }
grep -E '^(KERNEL_SHA3_256|SLH_DSA_PK)=' build/pqc/sign.out
"$HEX2BIN" FLOW_PQC_SIG_HEX_BEGIN FLOW_PQC_SIG_HEX_END < build/pqc/sign.out > build/KERNEL.SIG
[ "$(wc -c < build/KERNEL.SIG | tr -d ' ')" = "17120" ] || { echo "ERROR: KERNEL.SIG size != 17120" >&2; exit 1; }

echo "=== [5/5] Packaging genuine GPT-partitioned bare-metal UEFI image (flowos.img) & VaultFS disk (vault.img) ==="
cp build/BOOTX64.EFI build/esp/EFI/BOOT/BOOTX64.EFI
cp build/KERNEL.ELF  build/esp/EFI/FLOWOS/KERNEL.ELF
cp build/KERNEL.SIG  build/esp/EFI/FLOWOS/KERNEL.SIG
cp build/KERNEL.ELF  build/esp/KERNEL.ELF
cp build/KERNEL.SIG  build/esp/KERNEL.SIG
python3 scripts/gen-hello-win64.py build/verify/hello_win64.exe
cp build/verify/hello_win64.exe build/esp/EFI/FLOWOS/HELLO.EXE
cp build/verify/hello_win64.exe build/esp/HELLO.EXE
python3 scripts/gen-gui-win64.py build/verify/gui_win64.exe
cp build/verify/gui_win64.exe build/esp/EFI/FLOWOS/GUIWIN64.EXE
cp build/verify/gui_win64.exe build/esp/GUIWIN64.EXE
python3 scripts/gen-dx11-win64.py build/verify/dx11_win64.exe
cp build/verify/dx11_win64.exe build/esp/EFI/FLOWOS/DX11WIN64.EXE
cp build/verify/dx11_win64.exe build/esp/DX11WIN64.EXE
python3 scripts/gen-mp-win64.py build/verify/mparent_win64.exe build/verify/mchild_win64.exe
cp build/verify/mparent_win64.exe build/esp/EFI/FLOWOS/MPARENT64.EXE
cp build/verify/mparent_win64.exe build/esp/MPARENT64.EXE
cp build/verify/mchild_win64.exe build/esp/EFI/FLOWOS/MCHILD64.EXE
cp build/verify/mchild_win64.exe build/esp/MCHILD64.EXE
python3 scripts/gen-chrome-win64.py build/verify/chost_win64.exe build/verify/crend_win64.exe
cp build/verify/chost_win64.exe build/esp/EFI/FLOWOS/CHOST64.EXE
cp build/verify/chost_win64.exe build/esp/CHOST64.EXE
cp build/verify/crend_win64.exe build/esp/EFI/FLOWOS/CREND64.EXE
cp build/verify/crend_win64.exe build/esp/CREND64.EXE

# Build a 64 MiB GPT disk with Protective MBR + EFI System Partition (C12A7328-F81F-11D2-BA4B-00A0C93EC93B) at 1 MiB (LBA 2048)
SGDISK="$(PATH="$PATH:/sbin:/usr/sbin" command -v sgdisk)"
if [ -z "$SGDISK" ]; then
    echo "ERROR: sgdisk not found for GPT UEFI disk creation" >&2
    exit 1
fi
rm -f build/flowos.img
dd if=/dev/zero of=build/flowos.img bs=1M count=64 status=none
"$SGDISK" --zap-all build/flowos.img >/dev/null
"$SGDISK" -n 1:2048:129023 -t 1:ef00 -c 1:"FlowOS ESP" build/flowos.img >/dev/null
# Format Partition 1 (offset 2048 * 512 = 1048576 bytes, 126976 sectors = 62 MiB) as FAT32 ESP
mformat -i build/flowos.img@@1048576 -T 126976 -F -v FLOWOS ::
mmd   -i build/flowos.img@@1048576 ::/EFI ::/EFI/BOOT ::/EFI/FLOWOS
mcopy -i build/flowos.img@@1048576 build/BOOTX64.EFI ::/EFI/BOOT/BOOTX64.EFI
mcopy -i build/flowos.img@@1048576 build/KERNEL.ELF  ::/EFI/FLOWOS/KERNEL.ELF
mcopy -i build/flowos.img@@1048576 build/KERNEL.SIG  ::/EFI/FLOWOS/KERNEL.SIG
mcopy -i build/flowos.img@@1048576 build/KERNEL.ELF  ::/KERNEL.ELF
mcopy -i build/flowos.img@@1048576 build/KERNEL.SIG  ::/KERNEL.SIG
mcopy -i build/flowos.img@@1048576 build/verify/hello_win64.exe ::/EFI/FLOWOS/HELLO.EXE
mcopy -i build/flowos.img@@1048576 build/verify/hello_win64.exe ::/HELLO.EXE
mcopy -i build/flowos.img@@1048576 build/verify/gui_win64.exe ::/EFI/FLOWOS/GUIWIN64.EXE
mcopy -i build/flowos.img@@1048576 build/verify/gui_win64.exe ::/GUIWIN64.EXE
mcopy -i build/flowos.img@@1048576 build/verify/dx11_win64.exe ::/EFI/FLOWOS/DX11WIN64.EXE
mcopy -i build/flowos.img@@1048576 build/verify/dx11_win64.exe ::/DX11WIN64.EXE
mcopy -i build/flowos.img@@1048576 build/verify/mparent_win64.exe ::/EFI/FLOWOS/MPARENT64.EXE
mcopy -i build/flowos.img@@1048576 build/verify/mparent_win64.exe ::/MPARENT64.EXE
mcopy -i build/flowos.img@@1048576 build/verify/mchild_win64.exe ::/EFI/FLOWOS/MCHILD64.EXE
mcopy -i build/flowos.img@@1048576 build/verify/mchild_win64.exe ::/MCHILD64.EXE
mcopy -i build/flowos.img@@1048576 build/verify/chost_win64.exe ::/EFI/FLOWOS/CHOST64.EXE
mcopy -i build/flowos.img@@1048576 build/verify/chost_win64.exe ::/CHOST64.EXE
mcopy -i build/flowos.img@@1048576 build/verify/crend_win64.exe ::/EFI/FLOWOS/CREND64.EXE
mcopy -i build/flowos.img@@1048576 build/verify/crend_win64.exe ::/CREND64.EXE
"$SGDISK" -v build/flowos.img
"$SGDISK" -p build/flowos.img

if [ ! -f build/vault.img ]; then
    dd if=/dev/zero of=build/vault.img bs=1M count=4 status=none
fi

echo "BUILD COMPLETE (100% Pure Flow — ZERO C, ZERO Rust):"
ls -lh build/BOOTX64.EFI build/KERNEL.ELF build/KERNEL.SIG build/flowos.img build/vault.img

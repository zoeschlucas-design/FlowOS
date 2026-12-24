#!/usr/bin/env bash
set -euo pipefail
export PATH="$PATH:/usr/sbin:/sbin"

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

FLOW_REPO="${FLOW_REPO:-/workspace/flow-clean}"
mkdir -p build/obj build/esp/EFI/BOOT build/esp/EFI/FLOWOS

echo "==> [0/4] Generating Flow theme tokens & anti-aliased font atlas"
if [ -x "$FLOW_REPO/build/bin/flowc" ] && [ -f "$FLOW_REPO/docs/course/run-example.sh" ]; then
    sh "$FLOW_REPO/docs/course/run-example.sh" flow/theme.flow > shared/include/flow_theme_gen.h
fi
python3 scripts/gen-font-atlas.py shared/graphics/flow_font_data.h

echo "==> [1/4] Building Flow BIOS Portable (PE32+ EFI/BOOT/BOOTX64.EFI)"
clang --target=x86_64-unknown-windows \
    -ffreestanding -fno-stack-protector -fshort-wchar -mno-red-zone -O2 -Wall -Wextra \
    -c bios/main.c -o build/obj/bios_main.obj
clang --target=x86_64-unknown-windows \
    -ffreestanding -fno-stack-protector -fshort-wchar -mno-red-zone -O2 -Wall -Wextra \
    -c shared/graphics/flow_gfx.c -o build/obj/bios_gfx.obj
lld-link /subsystem:efi_application /entry:efi_main /nodefaultlib \
    /out:build/BOOTX64.EFI build/obj/bios_main.obj build/obj/bios_gfx.obj

echo "==> [2/4] Building freestanding Flow Kernel (ELF64 EFI/FLOWOS/KERNEL.ELF)"
clang --target=x86_64-unknown-none-elf \
    -ffreestanding -fno-stack-protector -fno-pic -fno-pie -mno-red-zone -mcmodel=small -O2 -Wall -Wextra \
    -c kernel/entry.S -o build/obj/kernel_entry.o
clang --target=x86_64-unknown-none-elf \
    -ffreestanding -fno-stack-protector -fno-pic -fno-pie -mno-red-zone -mcmodel=small -O2 -Wall -Wextra \
    -c kernel/main.c -o build/obj/kernel_main.o
clang --target=x86_64-unknown-none-elf \
    -ffreestanding -fno-stack-protector -fno-pic -fno-pie -mno-red-zone -mcmodel=small -O2 -Wall -Wextra \
    -c shared/graphics/flow_gfx.c -o build/obj/kernel_gfx.o
ld.lld -nostdlib -static -T kernel/linker.ld \
    -o build/KERNEL.ELF build/obj/kernel_entry.o build/obj/kernel_main.o build/obj/kernel_gfx.o

echo "==> [3/4] Populating FAT32 ESP directory layout (build/esp)"
cp build/BOOTX64.EFI build/esp/EFI/BOOT/BOOTX64.EFI
cp build/KERNEL.ELF  build/esp/EFI/FLOWOS/KERNEL.ELF

echo "==> [4/4] Creating bootable GPT + FAT32 UEFI disk image (build/flowos.img)"
IMG="build/flowos.img"
ESP_PART="build/esp.fat32"
rm -f "$IMG" "$ESP_PART"
dd if=/dev/zero of="$ESP_PART" bs=1M count=60 status=none
mkfs.fat -F 32 -n "FLOWOS_ESP" "$ESP_PART" >/dev/null
mmd -i "$ESP_PART" ::/EFI ::/EFI/BOOT ::/EFI/FLOWOS
mcopy -i "$ESP_PART" build/BOOTX64.EFI ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$ESP_PART" build/KERNEL.ELF  ::/EFI/FLOWOS/KERNEL.ELF

dd if=/dev/zero of="$IMG" bs=1M count=64 status=none
sgdisk --clear \
    --new=1:2048:+60M \
    --typecode=1:EF00 \
    --change-name=1:"FLOWOS_ESP" \
    "$IMG" >/dev/null
dd if="$ESP_PART" of="$IMG" bs=512 seek=2048 conv=notrunc status=none
rm -f "$ESP_PART"

echo "Build complete:"
ls -lh build/BOOTX64.EFI build/KERNEL.ELF build/flowos.img

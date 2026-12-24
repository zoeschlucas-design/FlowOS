# Zoesch Technologies — FlowOS

An independent x86-64 graphical operating system platform (**Flow BIOS Portable** + **Flow Kernel** + **FlowOS**) built around the [Flow](https://github.com/zoeschlucas-design/Flow) programming language, targeting standard x86-64 UEFI with zero Windows or Linux host OS underneath the running kernel.

---

## Current Verified Status — Milestone 1 Complete

All Milestone 1 deliverables are built reproducibly and verified live in **QEMU/OVMF** (`qemu-system-x86_64` + EDK II OVMF):

- **Flow BIOS Portable (`EFI/BOOT/BOOTX64.EFI`):** Real PE32+ x86-64 UEFI application (`IMAGE_SUBSYSTEM_EFI_APPLICATION`). Discovers real hardware via CPUID, UEFI System Table, GOP, Memory Map, BlockIo, SecureBoot variable, ACPI RSDP, and SMBIOS (showing `Unavailable` for anything not exposed by firmware). Strictly read-only — never flashes firmware or writes host disks.
- **Flow Boot -> Flow Kernel (`EFI/FLOWOS/KERNEL.ELF`):** Loads the freestanding ELF64 kernel from the FAT32 ESP, captures GOP framebuffer + final UEFI memory map into `FlowBootInfo` v1, exits boot services cleanly, and transfers control via System V AMD64 ABI.
- **Flow Kernel:** Freestanding x86-64 kernel (`-ffreestanding -mno-red-zone`, zero host OS) that validates `FlowBootInfo`, renders the graphical boot splash & live subsystem verification card on the inherited GOP framebuffer, logs privately to `COM1 (0x3F8)`, and provides a graphical kernel panic screen.
- **Flow Integration:** `flow/theme.flow` is compiled and executed via Flow's zero-Rust native toolchain (`flowc` + `flowvm`) to generate `shared/include/flow_theme_gen.h`. See [`docs/COMPILER-CAPABILITY-MATRIX.md`](docs/COMPILER-CAPABILITY-MATRIX.md) for the exact compiler audit and minimal C11/ASM bootstrap boundary.

### Verified Live QEMU/OVMF Screenshots

| Flow BIOS Portable (`BOOTX64.EFI`) | Flow Kernel (`KERNEL.ELF`, post-`ExitBootServices`) |
| :---: | :---: |
| ![Flow BIOS Portable live QEMU boot](docs/verification/flow-bios-boot.png) | ![Flow Kernel live QEMU boot](docs/verification/flow-kernel-boot.png) |

---

## Repository Layout

```text
FlowOS/
├── bios/               # Flow BIOS Portable (UEFI PE32+ app + integrated Flow Boot ELF64 loader)
├── kernel/             # Freestanding x86-64 Flow Kernel (entry.S, linker.ld, main.c)
├── shared/
│   ├── include/        # FlowBootInfo ABI (flow_boot_abi.h) & Flow-generated theme tokens
│   └── graphics/       # Shared zero-libc anti-aliased framebuffer & TrueType font renderer
├── flow/               # Flow-authored build-time generators (theme.flow)
├── scripts/            # Reproducible build (build-image.sh), font atlas, QEMU/OVMF test runner
└── docs/
    ├── COMPILER-CAPABILITY-MATRIX.md
    ├── BOOT-ABI.md
    ├── ROADMAP.md
    ├── reference/      # Original Zoesch Technologies reference package & concept mockups
    └── verification/   # Real captured QEMU/OVMF boot screenshots
```

---

## Reproducible Build & QEMU/OVMF Verification

### Prerequisites (Debian / Ubuntu)
```bash
sudo apt-get install -y clang lld qemu-system-x86 ovmf dosfstools mtools gdisk python3-pil
```

### Build the Bootable UEFI Image (`build/flowos.img`)
```bash
bash scripts/build-image.sh
```
Outputs:
- `build/BOOTX64.EFI` — PE32+ UEFI application
- `build/KERNEL.ELF` — Freestanding x86-64 ELF64 kernel
- `build/esp/` — FAT32 USB / EFI System Partition directory layout (`EFI/BOOT/BOOTX64.EFI`, `EFI/FLOWOS/KERNEL.ELF`)
- `build/flowos.img` — 64 MiB bootable GPT + FAT32 UEFI disk image

### Run Automated QEMU/OVMF Boot Test & Screenshot Capture
```bash
bash scripts/test-qemu-boot.sh
```

### Boot Interactively in QEMU/OVMF
```bash
cp /usr/share/OVMF/OVMF_VARS_4M.fd build/OVMF_VARS.fd
qemu-system-x86_64 \
  -machine q35 -cpu qemu64 -m 512M -vga std \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
  -drive if=pflash,format=raw,file=build/OVMF_VARS.fd \
  -drive format=raw,file=build/flowos.img \
  -serial stdio
```

### FAT32 USB Layout (Read-Only Safe Mode)
To prepare a FAT32 USB stick for UEFI testing (Secure Boot disabled for unsigned dev builds), copy the contents of `build/esp/` onto a FAT32 partition:
```text
/EFI/BOOT/BOOTX64.EFI
/EFI/FLOWOS/KERNEL.ELF
```
*Note: Physical hardware testing is not yet certified in Milestone 1; test in QEMU/OVMF first.*

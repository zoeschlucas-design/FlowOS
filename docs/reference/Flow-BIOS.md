# Flow BIOS Portable
Build a graphical preboot UEFI application primarily in Flow. Boot from FAT32 USB using EFI/BOOT/BOOTX64.EFI (PE32+ EFI application, x86-64 UEFI ABI). Existing firmware performs initial hardware initialization; do not flash it.

## Features
- Graphical splash, GOP framebuffer, text/fonts, shapes, buttons and menus.
- Keyboard and mouse where firmware protocols support them; keyboard fallback.
- Overview, Hardware, Memory, Storage, Boot Manager, Security, Diagnostics, Settings.
- Discover actual hardware using supported UEFI protocols and SMBIOS; show unavailable rather than invented values.
- Read-only diagnostics, USB-local configuration, hidden logs, restart/shutdown.
- Discover EFI boot targets and launch them using LoadImage/StartImage; integrate Flow Boot and Flow Kernel.
- Do not write internal disks or change firmware variables, Secure Boot keys or settings automatically. Unsigned binaries may be blocked by Secure Boot.

## Compiler requirements
Audit Flow for freestanding compilation, PE32+ output, UEFI ABI, pointers, explicit layout/alignment, function pointers, binary structures, protocol bindings and runtime-independent execution. Implement missing capabilities; document necessary bootstrap and interoperability code.

## Deliverables
Source, reproducible build, BOOTX64.EFI, FAT32 USB layout, VM disk image, installation and compatibility docs, tests and verified graphical boot. Test QEMU/OVMF first; no physical firmware flashing.

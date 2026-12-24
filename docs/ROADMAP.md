# Zoesch Technologies — Unified FlowOS Roadmap

Dependency-ordered roadmap spanning **Flow Compiler**, **Flow BIOS Portable**, **Flow Kernel**, and **FlowOS**. Every milestone is verified in QEMU/OVMF before moving to physical hardware.

---

## Milestone 1 — Foundation, Private Repo, & Verified Graphical UEFI Boot (**COMPLETE**)
- Audit Flow compiler (`docs/COMPILER-CAPABILITY-MATRIX.md`) and define `FlowBootInfo` v1 (`docs/BOOT-ABI.md`).
- Integrate Flow into the build pipeline (`flow/theme.flow` -> `shared/include/flow_theme_gen.h`).
- Build shared zero-libc anti-aliased graphics & TrueType glyph renderer (`shared/graphics/`).
- Build **Flow BIOS Portable** (`EFI/BOOT/BOOTX64.EFI`): read-only hardware/UEFI discovery, 8-section graphical interface, keyboard navigation, and integrated **Flow Boot** ELF64 loader.
- Build freestanding **Flow Kernel** (`EFI/FLOWOS/KERNEL.ELF`): post-`ExitBootServices` boot splash, subsystem verification card, graphical panic screen, private `COM1` serial telemetry.
- Reproducible GPT + FAT32 UEFI disk image (`build/flowos.img`) and automated QEMU/OVMF boot regression test with real verified screenshots.

## Milestone 2 — Memory Management, Interrupts, & Timers
- **Kernel:** GDT, IDT, CPU exception handlers (Page Fault, GPF, Double Fault -> graphical kernel panic), PIC/APIC + PIT/HPET timer, physical frame allocator (from UEFI memory map), 4-level paging & virtual memory manager, kernel heap allocator.
- **Compiler (FC-1, FC-4, FC-5):** Add freestanding ELF64 target, fixed-width integer types, raw pointers, and `layout(C)` structs to Flow so kernel subsystems can migrate progressively from bootstrap C to Flow.

## Milestone 3 — Native Input, Graphics Compositing, & UI Controls
- **Kernel / Flow HAL:** Native PS/2 + USB HID keyboard and mouse drivers (post-`ExitBootServices`), double-buffered framebuffer blitting, damage rects.
- **Flow BIOS Portable:** Add UEFI SimplePointerProtocol mouse support, SMBIOS Type 17 DIMM parsing, and EFI boot target discovery (`LoadImage`/`StartImage`) for multi-OS USB booting.
- **Flow UI:** Shared reusable controls (buttons, lists, scrollbars, focus states, text inputs, light/dark themes).

## Milestone 4 — Scheduling, Process Isolation, Syscalls, & User Space
- **Kernel:** Preemptive multitasking scheduler, Ring-3 user-space execution, per-process address spaces, documented **FlowOS System Call ABI** (`SYSCALL`/`SYSRET`), IPC channels, and native Flow executable loader.

## Milestone 5 — Interactive User-Space Desktop (**Initial FlowOS Acceptance Target**)
- **Flow Desktop (user space):** Window manager/compositor, movable & resizable windows, taskbar, app launcher, system overview/monitor, settings, and graphical error/recovery screens.
- **Acceptance verification:** Automated QEMU test demonstrating UEFI boot -> Flow Kernel -> interactive user-space desktop -> keyboard/mouse input -> window open/close -> launching a native Flow application.

## Milestone 6 — Persistent Storage, Filesystem, & Core Native Apps
- **Kernel / Services:** AHCI/NVMe + VirtIO-blk drivers tested strictly on disposable virtual disks, FAT32/FlowFS filesystem, File Manager, and Flow SDK.
- **Core Native Applications:** **FlowPad** (text editor), **FlowCalc** (calculator using Flow's exact `decimal` math), and **FlowMonitor** (live CPU/RAM/process monitor).

## Milestone 7 — Networking, Security, Package Management, & **FlowBrowser**
- **Networking & Security:** VirtIO-net / Intel e1000e NIC drivers, TCP/IP stack, DNS, TLS 1.3, per-app permissions, signed package management, and recovery mode.
- **FlowBrowser (Native FlowOS Web Browser):**
  - **v1 Scope (honest & clean):** Native user-space graphical browser built on Flow UI and FlowOS networking/TLS, supporting HTTP/HTTPS requests, HTML5 parsing, core CSS layout/styling, tabs, back/forward/reload navigation, clickable links, basic forms, and local bookmarks.
  - **Future Evolution:** Incremental expansion toward richer web standards (DOM scripting/JavaScript engine, modern CSS Grid/Flexbox, media playback, and sandboxed tab processes) once the v1 native browser is stable and tested.

## Milestone 8 — Hardware Acceleration, Broader Hardware Support, & Live USB Release
- GPU acceleration (VirtIO-GPU, Intel/AMD modesetting), audio, Wi-Fi/USB-C hardware compatibility matrix, and verified read-only USB live media + explicit-confirmation installer.

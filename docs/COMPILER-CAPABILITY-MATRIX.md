# Flow Compiler Bare-Metal Capability Matrix

Updated for `zoeschlucas-design/Flow` commit `90cf4f2` (`flowc_bare` + `flowc_native`, GitHub Actions CI green).

| Capability | `uefi-pe64` (`BOOTX64.EFI`) | `bare-elf64` (`KERNEL.ELF`) | `native-x64` (Host CLI) | Used By |
|---|---|---|---|---|
| Zero C / Zero Rust / Zero ASM | Yes | Yes | Yes | Entire FlowOS stack |
| Static `.bss` size (0 B on disk) | **8 MiB** | **8 MiB** | **5 MiB** (4 MiB user) | Framebuffer back-buffer, PQC scratch, VaultFS, TLS 1.3 |
| 64-bit bitwise (`band`, `bor`, `bxor`, `bnot`, `bshl`, logical `bshr`, `bmod`) | Yes | Yes | Yes | `SHA-3`, `SHA-256`, `HKDF`, `ChaCha20-Poly1305`, `ML-KEM-768`, `SLH-DSA` |
| Volatile MMIO (`mem read/write u8/u16/u32/u64`) | Yes | Yes | Yes | GOP framebuffer, Intel `e1000` NIC, UEFI structs, ELF64 loader, PQC buffers |
| x86 Port I/O (`port inb/outb/inw/outw/inl/outl`) | Yes | Yes | N/A | COM1 serial (`0x3F8`), PS/2 keyboard & mouse (`0x60/0x64`), ATA PIO (`0x1F0..0x1F7`), PCI config (`0xCF8/0xCFC`) |
| CPU Intrinsics (`cpuid`, `rdtsc`, `cli`, `sti`, `hlt`, `pause`) | Yes | Yes | N/A | CPU detection, timing, safe halt |
| **CPU Isolation Intrinsics (`lgdt`, `lidt`, `read/write CR0/CR2/CR3/CR4`, `invlpg`, `isr stub`)** | Yes | **Yes** | N/A | Ring-0/Ring-3 GDT, 256-gate IDT + pure-Flow ISR, 4-level CR3 paging |
| Hardware Entropy (`cpu has rdrand/rdseed`, `cpu rdrand64/rdseed64`) | Yes | Yes | Yes | Kernel CSPRNG, PQC key seeding, TLS 1.3 ephemeral keys |
| Target-ABI Indirect Calls (`call ptr0..ptr6`) | MS-x64 | SysV AMD64 | N/A | UEFI Boot Services, GOP, SimpleFileSystem |
| Cross-ABI Kernel Handoff (`call sysv1`) | **Yes** | Yes | N/A | `BOOTX64.EFI` -> `KERNEL.ELF` (`rdi = boot_info`) |

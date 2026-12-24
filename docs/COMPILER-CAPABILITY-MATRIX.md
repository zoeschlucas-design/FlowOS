# Flow Compiler Bare-Metal Capability Matrix

Updated for `zoeschlucas-design/Flow` commit `c8cc89e` (`flowc_bare` + `flowc_native`).

| Capability | `uefi-pe64` (`BOOTX64.EFI`) | `bare-elf64` (`KERNEL.ELF`) | `native-x64` (Host CLI) | Used By |
|---|---|---|---|---|
| Zero C / Zero Rust / Zero ASM | Yes | Yes | Yes | Entire FlowOS stack |
| Static `.bss` size (0 B on disk) | **8 MiB** | **8 MiB** | **5 MiB** (4 MiB user) | Framebuffer back-buffer, PQC scratch, VaultFS |
| 64-bit bitwise (`band`, `bor`, `bxor`, `bnot`, `bshl`, logical `bshr`, `bmod`) | Yes | Yes | Yes | `SHA-3`, `ChaCha20-Poly1305`, `ML-KEM-768`, `SLH-DSA` |
| Volatile MMIO (`mem read/write u8/u16/u32/u64`) | Yes | Yes | Yes | GOP framebuffer, UEFI structs, ELF64 loader, PQC buffers |
| x86 Port I/O (`port inb/outb/inw/outw/inl/outl`) | Yes | Yes | N/A | COM1 serial (`0x3F8`), PS/2 keyboard (`0x60/0x64`) |
| CPU Intrinsics (`cpuid`, `rdtsc`, `cli`, `sti`, `hlt`, `pause`) | Yes | Yes | N/A | CPU detection, timing, safe halt |
| Hardware Entropy (`cpu has rdrand/rdseed`, `cpu rdrand64/rdseed64`) | Yes | Yes | Yes | Kernel CSPRNG, PQC key seeding |
| Target-ABI Indirect Calls (`call ptr0..ptr6`) | MS-x64 | SysV AMD64 | N/A | UEFI Boot Services, GOP, SimpleFileSystem |
| Cross-ABI Kernel Handoff (`call sysv1`) | **Yes** | Yes | N/A | `BOOTX64.EFI` -> `KERNEL.ELF` (`rdi = boot_info`) |

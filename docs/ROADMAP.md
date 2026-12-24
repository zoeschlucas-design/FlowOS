# FlowOS Roadmap — 100% Pure-Flow Post-Quantum OS

## Milestone 1 — Foundation & Bootable Prototype ✅ Complete
- [x] Bootable x86-64 UEFI GOP 1024x768 prototype & Flow BIOS UI
- [x] QEMU/OVMF automated boot & screenshot verification harness

## Milestone 2 — 100% Pure-Flow Migration & NIST PQC Suite ✅ Complete (`dbf1189`)
- [x] Extend `flowc_bare` (8 MiB `.bss`, `call sysv1`) & `flowc_native` (bitwise/memory/entropy intrinsics)
- [x] Implement 100% pure-Flow NIST FIPS 202 (`SHA3-256/512`, `SHAKE128/256`), RFC 8439 (`ChaCha20-Poly1305`), NIST FIPS 203 (`ML-KEM-768`), NIST FIPS 205 (`SLH-DSA-SHAKE-128f`)
- [x] Eliminate all C, Rust, and external assembly (`BOOTX64.EFI`, `KERNEL.ELF`, `pqc_tool` all compiled from `.flow`)
- [x] Enforce real `SLH-DSA-SHAKE-128f` Signed Boot in Flow BIOS with 1-byte tamper rejection (`PQC_SIG_FAILED`)

## Milestone 3 — FlowGuard AV, Persistent Encrypted Storage, Live Networking & Mouse UI ✅ Complete (v0.3)
- [x] **FlowGuard Antivirus & Runtime Integrity Suite** (`kernel/flowguard.flow`): SHA-3-256 Threat DB (official 68-byte EICAR), ELF64/syscall/script heuristics, isolated PQC-encrypted Quarantine Vault, pre-exec PQC signature enforcement, HTTP threat filter, dedicated GUI view & terminal commands (`scan`, `threat-sim`, `exec`, `audit`)
- [x] **Persistent Encrypted VaultFS** (`kernel/ata_vault.flow`): Pure-Flow ATA PIO (`0x1F0..0x1F7`) disk driver + `ChaCha20-Poly1305` authenticated disk storage on `vault.img`, verified across full cold QEMU reboot (`PERSISTENT_READ_OK`)
- [x] **Real PCI Networking & FlowBrowser v0.2** (`kernel/net_e1000.flow`): Pure-Flow PCI enumeration, Intel `e1000` (`8086:100E`) MMIO NIC driver, Ethernet + ARP + IPv4 + TCP + HTTP/1.1 client, FlowGuard network filter, HTML tag renderer (`HTTP_200_RENDERED`)
- [x] **Interactive PS/2 Mouse & Multi-View Desktop** (`kernel/ps2_mouse.flow`, `kernel/flow_kernel.flow`): PS/2 AUX cursor, clickable dock switching across FlowBrowser v0.2, FlowGuard Suite, VaultFS File Manager, and System Settings

## Milestone 4 — Next Horizon (Planned)
- [ ] Pure-Flow TLS 1.3 + Hybrid `X25519 + ML-KEM-768` post-quantum HTTPS in FlowBrowser
- [ ] Preemptive x86-64 IDT/APIC multitasking & Ring-3 isolated userland processes
- [ ] DNS UDP client & multi-page FlowBrowser navigation history
- [ ] USB HID + NVMe/AHCI storage drivers for bare-metal hardware boot

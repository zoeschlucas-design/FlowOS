# FlowOS Roadmap — 100% Pure-Flow Post-Quantum OS

## Milestone 1 — Foundation & Bootable Prototype ✅ Complete
- [x] Bootable x86-64 UEFI GOP 1024x768 prototype & Flow BIOS UI
- [x] QEMU/OVMF automated boot & screenshot verification harness

## Milestone 2 — 100% Pure-Flow Migration & NIST PQC Suite ✅ Complete (`dbf1189`)
- [x] Extend `flowc_bare` (8 MiB `.bss`, `call sysv1`) & `flowc_native` (bitwise/memory/entropy intrinsics)
- [x] Implement 100% pure-Flow NIST FIPS 202 (`SHA3-256/512`, `SHAKE128/256`), RFC 8439 (`ChaCha20-Poly1305`), NIST FIPS 203 (`ML-KEM-768`), NIST FIPS 205 (`SLH-DSA-SHAKE-128f`)
- [x] Eliminate all C, Rust, and external assembly (`BOOTX64.EFI`, `KERNEL.ELF`, `pqc_tool` all compiled from `.flow`)
- [x] Enforce real `SLH-DSA-SHAKE-128f` Signed Boot in Flow BIOS with 1-byte tamper rejection (`PQC_SIG_FAILED`)

## Milestone 3 — FlowGuard AV, Persistent Encrypted Storage, Live Networking & Mouse UI ✅ Complete (v0.3, `9a11734`)
- [x] **FlowGuard Antivirus & Runtime Integrity Suite** (`kernel/flowguard.flow`): SHA-3-256 Threat DB (official 68-byte EICAR), ELF64/syscall/script heuristics, isolated PQC-encrypted Quarantine Vault, pre-exec PQC signature enforcement, HTTP threat filter, dedicated GUI view & terminal commands
- [x] **Persistent Encrypted VaultFS** (`kernel/ata_vault.flow`): Pure-Flow ATA PIO (`0x1F0..0x1F7`) disk driver + `ChaCha20-Poly1305` authenticated disk storage on `vault.img`, verified across full cold QEMU reboot (`PERSISTENT_READ_OK`)
- [x] **Real PCI Networking & FlowBrowser v0.2** (`kernel/net_e1000.flow`): Pure-Flow PCI enumeration, Intel `e1000` (`8086:100E`) MMIO NIC driver, Ethernet + ARP + IPv4 + TCP + HTTP/1.1 client, FlowGuard network filter, HTML tag renderer
- [x] **Interactive PS/2 Mouse & Multi-View Desktop** (`kernel/ps2_mouse.flow`, `kernel/flow_kernel.flow`): PS/2 AUX cursor, clickable dock switching across FlowBrowser, FlowGuard Suite, VaultFS File Manager, and System Settings

## Milestone 4 — PQC-Hybrid TLS 1.3, CPU Isolation, macOS-Style Home Screen & OOBE ✅ Complete (v0.4)
- [x] **Flow Compiler CPU Isolation Intrinsics** (`zoeschlucas-design/Flow` `90cf4f2`): `lgdt`, `lidt`, `CR0/CR2/CR3/CR4`, `invlpg`, and pure-Flow ISR stubs in `flowc_bare`
- [x] **Pure-Flow SHA-256 & HKDF-SHA256** (`crypto/sha256.flow`): NIST FIPS 180-4 `SHA-256` & RFC 5869 `HKDF-SHA256` + TLS 1.3 `HKDF-Expand-Label` (12/12 PQC/crypto tests passing)
- [x] **x86-64 GDT, IDT, 4-Level CR3 Paging & 5-Task Scheduler** (`kernel/cpu_isolation.flow`): Ring-0/Ring-3 GDT (`GDT_LOADED_OK`), 256-gate IDT (`IDT_LOADED_OK`), live CR3 PML4 verification (`PAGING_CR3_VERIFIED`), 5-task scheduler (`SCHEDULER_TASKS_READY`, `ps`)
- [x] **UDP DNS & PQC-Hybrid TLS 1.3 in FlowBrowser v0.3** (`kernel/net_e1000.flow`, `kernel/tls13.flow`): RFC 1035 UDP DNS (`DNS_RESOLVED`), `ML-KEM-768 + HKDF-SHA256 + ChaCha20-Poly1305` TLS 1.3 handshake (`PQC_HANDSHAKE_OK`), live decrypted HTTPS 200 page (`HTTPS_PQC_200_RENDERED`) with green `PQC-TLS 1.3` lock badge
- [x] **macOS-Inspired UI Shell, First-Time Setup (OOBE) & Lock Screen** (`kernel/ui_shell.flow`): Global top menu bar, traffic-light window controls, 4-step OOBE saved to encrypted `vault.img`, cold-reboot Lock Screen (`LOCK_SCREEN_SHOWN` -> `LOCK_SCREEN_UNLOCKED`), clean Home Screen with Spotlight search & floating Dock

## Milestone 5 — Next Horizon (Planned)
- [ ] Preemptive APIC timer context switching & true Ring-3 `iretq`/`syscall` isolated userland ELF execution
- [ ] Full X.509 / PQC certificate chain verification & multi-tab FlowBrowser navigation history
- [ ] Bare-metal USB xHCI HID (keyboard/mouse) & NVMe/AHCI storage drivers for physical hardware boot
- [ ] Audio subsystem (Intel HDA) & Flow Studio / native app SDK

## FlowOS v0.5 (Completed — Dec 24, 2026)
- [x] **3D Glassmorphic UI & Animations:** Volumetric aurora wallpaper, feathered multi-layer drop shadows, specular glass rims, sculpted 3D gradient squircle icons, Dock hover lift, and smooth window open transitions.
- [x] **RFC 7748 X25519 + RFC 8446 Live TLS 1.3:** Verified `13/13` crypto tests and live public-internet HTTPS fetch to `https://example.com/`.
- [x] **Full-Window FlowBrowser v1.0 + FlowCSS v1 + FlowJS v1:** Standalone Safari/Chrome-style browser window with native CSS cascade and JavaScript DOM engine verified in QEMU/OVMF.

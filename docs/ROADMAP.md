# FlowOS Roadmap

## Milestone 1 — Initial UEFI/Kernel Proof of Concept (Completed, Replaced)
- Temporary C11 prototype proving OVMF GOP framebuffer, `ExitBootServices`, and ELF64 handoff.
- **Status:** Replaced completely in Milestone 2 by 100% pure-Flow code (zero C, zero Rust).

## Milestone 2 — 100% Pure-Flow FlowOS + Post-Quantum Security + FlowGuard v0.1 (Completed & Verified)
- [x] Upgraded `flowc_bare` (`zoeschlucas-design/Flow` `c8cc89e`): 8 MiB `.bss`, `call sysv1`, logical `bshr`, `RDRAND64`/`RDSEED64`, and host `native_x64` parity.
- [x] Built & verified 100% pure-Flow PQC suite (`crypto/*.flow`): NIST FIPS 202 `SHA3-256`/`SHAKE256`, RFC 8439 `ChaCha20-Poly1305`, NIST FIPS 203 `ML-KEM-768`, NIST FIPS 205 `SLH-DSA-SHAKE-128f`.
- [x] Replaced all C/ASM with 100% pure-Flow `BOOTX64.EFI` (Flow BIOS Portable v0.2) and `KERNEL.ELF` (Flow Kernel v0.2).
- [x] Live QEMU/OVMF verified: `SLH-DSA-SHAKE-128f` Signed Boot + 1-byte tamper rejection (`PQC_SIG_FAILED`).
- [x] Encrypted in-memory **VaultFS** (`ML-KEM-768` + `ChaCha20-Poly1305`).
- [x] Modern 1024x768 double-buffered Desktop UI: Top Bar (`PQC SHIELD: ACTIVE`), PQC Security Center, interactive PS/2 + COM1 Flow Terminal, FlowBrowser v0.1 (local engine), and Dock with **FlowGuard**.
- [x] **FlowGuard v0.1**: live `scan` command verifying SHA-3-256 + Poly1305 AEAD integrity of all VaultFS files + PQC boot attestation.

## Milestone 3 — Networking, Real Web FlowBrowser & Persistent Storage (Next Pass)
- [ ] Pure-Flow `virtio-net` PCI network driver + ARP/IPv4/UDP/TCP stack.
- [ ] Pure-Flow PQC-hybrid TLS 1.3 client (`X25519`/`ML-KEM-768` + `ChaCha20-Poly1305`) + HTTP/1.1 fetcher for **FlowBrowser v0.2**.
- [ ] HTML/CSS layout engine upgrade for FlowBrowser (links, scrolling, live web pages).
- [ ] Pure-Flow `virtio-blk` / AHCI disk driver for persistent encrypted VaultFS across reboots.
- [ ] PS/2 / USB mouse cursor, window dragging/focusing, and interactive dock launching.

## Milestone 4 — FlowGuard Native Antivirus & Runtime Integrity Suite (Full Build)
- [ ] **Heuristic Threat Engine:** static & behavioral anomaly detection for binaries and scripts.
- [ ] **Encrypted Quarantine Vault:** isolated `ML-KEM-768` + `ChaCha20-Poly1305` quarantine store with forensic metadata.
- [ ] **Real-Time Execution Guard:** mandatory kernel pre-exec `SLH-DSA` signature + `SHA3-256` verification before any process spawns.
- [ ] **Network Threat Filter:** DNS/IP reputation & payload inspection integrated with FlowOS TCP/IP stack.
- [ ] **FlowGuard GUI App:** dedicated desktop window with live threat telemetry, quarantine manager, and scan scheduler.

## Milestone 5 — Multitasking, Ring-3 Isolation & Native App Ecosystem
- [ ] Full x86-64 GDT/IDT/APIC preemptive scheduler and per-process 4-level paging (strict Ring-0 / Ring-3 isolation).
- [ ] FlowOS native syscall ABI and pure-Flow userspace SDK.
- [ ] Full desktop app roster: FlowBrowser, Flow Terminal, VaultFS Explorer, FlowGuard, System Monitor, Settings, and Flow Studio.

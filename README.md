# FlowOS — 100% Pure-Flow Post-Quantum Operating System

**Founder & Vision:** Lucas John Zoesch — Zoesch Technologies  
**Status:** Milestone 3 Complete (v0.3) — **100% Pure Flow** (**ZERO C, ZERO Rust, ZERO external ASM**)  
**Compiler:** `flowc_bare` & `flowc_native` from [`zoeschlucas-design/Flow`](https://github.com/zoeschlucas-design/Flow)

FlowOS is an original x86-64 UEFI operating system engineered from first principles in the **Flow** programming language with **Post-Quantum Cryptography (PQC)**, **FlowGuard** native antivirus & runtime integrity, **persistent encrypted ATA PIO storage**, and **real PCI Intel `e1000` TCP/HTTP networking** built into every layer.

---

## Verified Screenshots (1024x768 UEFI GOP, QEMU/OVMF)

### 1. Flow BIOS Portable — Live SLH-DSA-SHAKE-128f Signed Boot
![Flow BIOS Boot](docs/verification/flow-bios-boot.png)

### 2. FlowOS v0.3 Desktop — Live FlowBrowser v0.2 (Intel `e1000` HTTP/1.1)
![FlowOS Desktop with Live FlowBrowser](docs/verification/flow-desktop-boot.png)

### 3. FlowGuard Antivirus Suite — Live EICAR SHA-3-256 Detection & PQC Quarantine
![FlowGuard Antivirus Suite](docs/verification/flow-guard-view.png)

---

## Architecture & Pure-Flow Subsystems (v0.3)

Every single binary in FlowOS (`BOOTX64.EFI`, `KERNEL.ELF`, host `pqc_tool`) is compiled directly from `.flow` source files:

| Component | Pure-Flow Source | Output / Proof |
|---|---|---|
| **NIST FIPS 202 (SHA-3 / SHAKE)** | `crypto/sha3.flow` | `Keccak-f[1600]`, `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`, constant-time compare |
| **RFC 8439 AEAD** | `crypto/chacha20_poly1305.flow` | `ChaCha20-Poly1305` (exact 5×26-bit limb Poly1305 mod `2^130-5`) |
| **NIST FIPS 203 (ML-KEM-768)** | `crypto/ml_kem768.flow` | 128-pt NTT/INTT, Barrett `div3329`, `SampleNTT`, `CBD_2`, FO implicit rejection |
| **NIST FIPS 205 (SLH-DSA-SHAKE-128f)** | `crypto/slh_dsa.flow` | 17,088-byte stateless hash-based signatures (22-layer Hypertree + 33-tree FORS + WOTS+) |
| **Flow BIOS Portable** | `bios/flow_bios.flow` | `build/BOOTX64.EFI` (64 KiB PE32+) — UEFI GOP 1024x768, live SLH-DSA Signed Boot + tamper halt |
| **FlowGuard Antivirus Suite** | `kernel/flowguard.flow` | SHA-3-256 Threat DB (official 68-byte EICAR), ELF64/syscall/script heuristics, isolated ChaCha20-Poly1305 Quarantine Vault, Pre-Exec PQC guard, HTTP threat filter |
| **Persistent Encrypted VaultFS** | `kernel/ata_vault.flow` | Pure-Flow ATA PIO (`0x1F0..0x1F7`) disk driver + authenticated `ChaCha20-Poly1305` encryption at rest on `vault.img` (verified across cold QEMU reboot) |
| **PCI Networking & FlowBrowser v0.2** | `kernel/net_e1000.flow` | Pure-Flow PCI (`0xCF8/0xCFC`) Intel `e1000` (`8086:100E`) MMIO NIC driver, Ethernet, ARP, IPv4, TCP, HTTP/1.1 client + HTML renderer |
| **PS/2 Mouse & Desktop UI** | `kernel/ps2_mouse.flow`, `kernel/flow_kernel.flow` | `build/KERNEL.ELF` (141 KiB ELF64) — PS/2 AUX cursor, clickable dock (`Browser`, `FlowGuard`, `VaultFS`, `Settings`), interactive Flow Terminal |

---

## Build & End-to-End QEMU Verification

```bash
bash scripts/build-image.sh
bash scripts/test-qemu-boot.sh
```

`scripts/test-qemu-boot.sh` automatically verifies:
1. **10/10 NIST/RFC PQC host vector tests** (`pqc_tool test`).
2. **Boot #1:** UEFI/OVMF PQC Signed Boot (`PQC_SIG_VERIFIED`) → Intel `e1000` NIC init (`NIC_E1000_READY`) → live TCP/HTTP fetch from `10.0.2.2:18080` (`TCP_CONNECTED`, `HTTP_200_RENDERED`) → encrypted VaultFS save to ATA disk (`DISK_SAVED_OK`) → unsigned execution block (`EXEC_BLOCKED_UNSIGNED`) → live EICAR injection & PQC quarantine (`FLOWGUARD_THREAT_QUARANTINED`).
3. **Boot #2 (Cold Reboot Persistence):** Second full QEMU boot mounts `vault.img`, authenticates & decrypts VaultFS (`PERSISTENT_READ_OK`), and verifies `/home/persist.txt` (`PERSISTED_USER_FILE_VERIFIED`).
4. **Negative Tamper Test:** Flipping 1 byte in `KERNEL.ELF` halts boot immediately with `[FLOW-BIOS] PQC_SIG_FAILED`.

# FlowOS

**FlowOS** is a **100% pure-Flow**, post-quantum-secured x86-64 UEFI operating system built by **Zoesch Technologies** (Lucas John Zoesch).

Every executable byte of FlowOS — **Flow BIOS Portable (`BOOTX64.EFI`)**, **Flow Kernel (`KERNEL.ELF`)**, the **Post-Quantum Cryptography suite (`flow-pqc`)**, **Encrypted VaultFS**, **FlowGuard**, **Flow Terminal**, **FlowBrowser v0.1**, and the host signing/verification CLI (`pqc_tool`) — is compiled directly from `.flow` source files using the zero-Rust, zero-C `flowc_bare` and `flowc_native` compilers from [`zoeschlucas-design/Flow`](https://github.com/zoeschlucas-design/Flow).

**Zero C. Zero Rust. Zero external assembly.**

---

## Verified Screenshots (Real QEMU/OVMF 1024x768 Boot)

### Flow BIOS Portable v0.2 (NIST FIPS 205 `SLH-DSA-SHAKE-128f` Signed Boot)
![Flow BIOS Portable Boot](docs/verification/flow-bios-boot.png)

### FlowOS Desktop v0.2 (PQC Security Center, Flow Terminal + FlowGuard, FlowBrowser v0.1)
![FlowOS Desktop Boot](docs/verification/flow-desktop-boot.png)

---

## Architecture & Pure-Flow Source Tree

| Module | Path | Role |
|---|---|---|
| **NIST FIPS 202** | `crypto/sha3.flow` | `Keccak-f[1600]`, `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`, constant-time equality |
| **RFC 8439 AEAD** | `crypto/chacha20_poly1305.flow` | `ChaCha20-Poly1305` AEAD (exact five 26-bit limb Poly1305 mod `2^130 - 5`) |
| **NIST FIPS 203** | `crypto/ml_kem768.flow` | `ML-KEM-768` (Kyber-768) with 128-pt radix-2 NTT/INTT, Barrett `div3329`, FO implicit rejection |
| **NIST FIPS 205** | `crypto/slh_dsa.flow` | `SLH-DSA-SHAKE-128f` (17,088 B sig, 22-layer Hypertree + 33-tree FORS + WOTS+) |
| **Host PQC CLI** | `crypto/pqc_tool.flow` | Pure-Flow test runner (10/10 NIST/RFC checks) and `KERNEL.ELF` -> `KERNEL.SIG` signer |
| **Shared Graphics** | `shared/flow_font.flow`, `shared/flow_gfx.flow` | 8x16 Noto Sans Mono bitmap font + 32-bit BGRA double-buffered graphics + COM1 serial |
| **Flow BIOS Portable** | `bios/flow_bios.flow` | UEFI PE32+ (`BOOTX64.EFI`): GOP 1024x768, ESP loader, `SLH-DSA-SHAKE-128f` Signed Boot, ELF64 loader, `FlowBootInfo v2`, `ExitBootServices`, SysV handoff |
| **Flow Kernel** | `kernel/flow_kernel.flow` | Freestanding ELF64 (`KERNEL.ELF` @ `0x00201000`): `RDRAND64`/`RDSEED64` CSPRNG, boot PQC self-tests, **VaultFS** encrypted RAM storage, **FlowGuard** integrity scanner, interactive PS/2 + COM1 **Flow Terminal**, **FlowBrowser v0.1**, modern desktop UI |

---

## Build & Verify (Reproducible, Zero C / Zero Rust)

```bash
# 1. Build pure-Flow PQC tool, verify all 10 NIST/RFC test vectors, compile BOOTX64.EFI & KERNEL.ELF,
#    sign KERNEL.ELF -> KERNEL.SIG (SLH-DSA-SHAKE-128f), and package build/flowos.img
bash scripts/build-image.sh

# 2. Boot build/flowos.img in QEMU/OVMF, verify all serial markers, run live PS/2 'scan' via FlowGuard,
#    capture 1024x768 screenshots, and run 1-byte tamper negative test (must halt with PQC_SIG_FAILED)
bash scripts/test-qemu-boot.sh
```

---

## Interactive Flow Terminal Commands (PS/2 Keyboard & COM1 Serial)
- `help` — list available commands
- `scan` — run **FlowGuard** live SHA-3-256 + Poly1305 AEAD integrity scan across all VaultFS files + PQC boot attestation
- `pqc-test` — run live in-kernel `SHA3-256`, `ChaCha20-Poly1305`, and `ML-KEM-768` self-tests
- `ls` — list encrypted VaultFS files
- `cat` — decrypt and display `/home/welcome.txt` from VaultFS
- `encrypt` — re-encrypt `/home/welcome.txt` with a fresh AEAD tag
- `sysinfo` — display FlowOS system & PQC shield summary
- `browse` — display active FlowBrowser status

See [`docs/SECURITY-PQC.md`](docs/SECURITY-PQC.md) for verified NIST/RFC test vectors and security caveats, and [`docs/ROADMAP.md`](docs/ROADMAP.md) for upcoming milestones.

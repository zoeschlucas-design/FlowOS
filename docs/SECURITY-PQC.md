# FlowOS Post-Quantum Cryptography & FlowGuard Security Specification

FlowOS implements standard NIST Post-Quantum Cryptography (PQC) and RFC 8439 authenticated encryption in **100% pure Flow** (`crypto/*.flow`), compiled directly to native x86-64 machine code with zero C, zero Rust, and zero third-party crypto dependencies.

---

## Verified Cryptographic Primitives & Official Test Vectors

Every build (`bash scripts/build-image.sh`) compiles and runs `crypto/pqc_tool.flow` (`test` mode) to verify all 10 cryptographic checks before packaging `flowos.img`:

1. **NIST FIPS 202 — `SHA3-256` & `SHAKE256` (`crypto/sha3.flow`):**
   - `SHA3-256("")` = `a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a` (exact match)
   - `SHA3-256("abc")` = `3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532` (exact match)
   - `SHAKE256("abc", 32)` = `483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739` (exact match)

2. **RFC 8439 Section 2.8.2 — `ChaCha20-Poly1305` AEAD (`crypto/chacha20_poly1305.flow`):**
   - Exact ciphertext match (114-byte RFC 8439 sunscreen plaintext) and exact 16-byte authentication tag: `1ae10b594f09e26a7e902ecbd0600691`.
   - Exact `OPEN` plaintext recovery verified.
   - 1-byte ciphertext tamper verified to fail authentication and zero output buffer.
   - Poly1305 uses exact five 26-bit limb arithmetic modulo `2^130 - 5` (zero 64-bit overflow) with constant-time final reduction and tag comparison.

3. **NIST FIPS 203 — `ML-KEM-768` / Kyber-768 (`crypto/ml_kem768.flow`):**
   - Full `k=3`, `q=3329`, `n=256`, `eta1=eta2=2`, `du=10`, `dv=4` implementation (`ek=1184 B`, `dk=2400 B`, `ct=1088 B`, `ss=32 B`).
   - Real 128-point radix-2 NTT/INTT over `Z_3329[X]/(X^256+1)`, exact constant-time Barrett `div3329`, `SampleNTT` from `SHAKE128`, `SamplePolyCBD_2` from `SHAKE256`.
   - Verified `KeyGen -> Encaps -> Decaps` produces byte-identical 32-byte shared secrets AND 1-byte ciphertext tamper triggers Fujisaki-Okamoto implicit rejection (`K_bar = SHAKE256(z || ct)`).

4. **NIST FIPS 205 — `SLH-DSA-SHAKE-128f` Signed Boot (`crypto/slh_dsa.flow`):**
   - Full `n=16, h=66, d=22, h'=3, a=6, k=33, w=16, len=35, m=34` HashSLH-DSA implementation (`PK=32 B`, `SK=64 B`, `SIG=17,088 B`).
   - Signs `SHA3-256(KERNEL.ELF)` into `\EFI\FLOWOS\KERNEL.SIG` (17,120 bytes) at build time.
   - Verified live inside `BOOTX64.EFI` before `ExitBootServices`:
     - Valid kernel: logs `[FLOW-BIOS] PQC_SIG_VERIFIED` and hands off attestation digest in `FlowBootInfo v2`.
     - 1-byte tampered `KERNEL.ELF`: logs `[FLOW-BIOS] PQC_SIG_FAILED`, displays red PQC Secure Boot Alert, and halts without booting the kernel.

---

## FlowGuard Runtime Integrity & Antivirus Architecture

- **v0.1 (Live & Verified):**
  - On-demand `scan` command in Flow Terminal (and FlowGuard dock integration) performs live `SHA3-256` + `Poly1305` AEAD authentication across every mounted VaultFS file and verifies the PQC boot attestation chain.
  - QEMU-verified via live PS/2 keyboard input: `[FLOWGUARD] SCAN_CLEAN: 4/4 VaultFS files + PQC Boot Attestation verified (0 threats)`.
- **Planned (Pass 2+):**
  - Heuristic behavioral & binary pattern engine
  - PQC-encrypted Quarantine Vault (`ML-KEM-768` + `ChaCha20-Poly1305`)
  - Real-time execution guard (pre-exec `SLH-DSA` signature & hash check on every user binary)
  - Network threat filter integrated with the upcoming pure-Flow `virtio-net` + TCP/IP + PQC-TLS stack

---

## Honest Security Caveats

- **Constant-Time & Side-Channel Audit:** While key comparisons (`pqc ct eq`), Poly1305 final reduction, ML-KEM Barrett division, and FO implicit rejection are written branchlessly, `flowc_bare` has not yet undergone a formal machine-code side-channel / timing audit (e.g., `dudect` / formal constant-time verification).
- **Build Key Management:** The current reproducible build uses a deterministic development signing seed (`FLOWOS-PQC-BOOT-KEY-V1`) so CI and local builds remain reproducible. Production releases must move the `SLH-DSA` private signing key into an offline hardware security module (HSM) or air-gapped vault.
- **Hardware Entropy:** On CPUs without `RDRAND`/`RDSEED`, FlowOS falls back to `RDTSC` mixing, which is not cryptographically strong; always run on `-cpu max` or real x86-64 hardware with `RDRAND`/`RDSEED` enabled.

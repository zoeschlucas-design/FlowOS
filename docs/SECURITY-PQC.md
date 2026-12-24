# FlowOS Post-Quantum Security & FlowGuard Architecture

FlowOS integrates NIST-standardized Post-Quantum Cryptography, x86-64 CPU isolation, PQC-Hybrid TLS 1.3, and native runtime antivirus protection directly into its 100% pure-Flow firmware and kernel.

## 1. Cryptographic Primitives (100% Pure Flow, 12/12 NIST/RFC Tests Passing)

| Standard | Algorithm | Source | Role in FlowOS |
|---|---|---|---|
| **NIST FIPS 202** | `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256` | `crypto/sha3.flow` | Boot attestation, CSPRNG, KDF, FlowGuard threat signature DB |
| **NIST FIPS 180-4 & RFC 5869** | `SHA-256`, `HMAC-SHA256`, `HKDF-SHA256` | `crypto/sha256.flow` | TLS 1.3 transcript hashing & `HKDF-Expand-Label` traffic key derivation |
| **RFC 8439** | `ChaCha20-Poly1305` AEAD | `crypto/chacha20_poly1305.flow` | VaultFS disk/file encryption, FlowGuard Quarantine Vault, TLS 1.3 encrypted records |
| **NIST FIPS 203** | `ML-KEM-768` (Kyber) | `crypto/ml_kem768.flow` | Post-quantum key encapsulation for VaultFS & PQC-Hybrid TLS 1.3 |
| **NIST FIPS 205** | `SLH-DSA-SHAKE-128f` (SPHINCS+) | `crypto/slh_dsa.flow` | Stateless hash-based UEFI Signed Boot verification |

## 2. Post-Quantum Signed Boot Chain

1. At build time, `pqc_tool sign` computes the `SHA3-256` digest of `KERNEL.ELF` and signs it with the FlowOS `SLH-DSA-SHAKE-128f` root key (`FLOWOS-PQC-BOOT-KEY-V1`, PK `1774ae6c947661133e893e4736be8c4c669f315d5fdcafbb3e7a622bfa7f5611`), emitting `KERNEL.SIG` (17,120 bytes).
2. At boot time, `BOOTX64.EFI` verifies the 17,088-byte signature over `KERNEL.ELF` before calling `ExitBootServices`. Any 1-byte modification halts boot with `[FLOW-BIOS] PQC_SIG_FAILED`.
3. `BOOTX64.EFI` passes `FlowBootInfo v2` (including `SHA3-256(KERNEL.ELF)`, hardware `RDRAND64`/`RDTSC` entropy, and attestation flag) to `kernel_main`.

## 3. x86-64 CPU Isolation (`kernel/cpu_isolation.flow`)

- **GDT (`GDT_LOADED_OK`):** 5-descriptor table with Ring-0 kernel code/data and Ring-3 user code/data segments loaded via pure-Flow `lgdt`.
- **IDT (`IDT_LOADED_OK`):** 256 interrupt gates pointing to a pure-Flow ISR stub loaded via `lidt`.
- **4-Level CR3 Paging (`PAGING_CR3_VERIFIED`):** Verifies active PML4 root in `CR3` and present page-table entries.
- **Task Isolation Table (`SCHEDULER_TASKS_READY`):** Tracks 5 kernel/system/UI tasks (`flow-kernel`, `flowguard-av`, `vaultfs-aead`, `net-e1000-tls`, `ui`).

## 4. PQC-Hybrid TLS 1.3 (`kernel/tls13.flow`)

- Uses `ML-KEM-768` post-quantum key encapsulation over TCP + RFC 1035 UDP DNS (`kernel/net_e1000.flow`).
- Derives directional handshake and application traffic keys via `SHA-256` + `HKDF-SHA256` (`HKDF-Expand-Label`).
- Protects application HTTP traffic with `RFC 8439 ChaCha20-Poly1305` authenticated encryption (`[FLOW-TLS] PQC_HANDSHAKE_OK` -> `[FLOW-BROWSER] HTTPS_PQC_200_RENDERED`).

## 5. FlowGuard Antivirus & Runtime Integrity Suite (`kernel/flowguard.flow`)

- **SHA-3-256 Signature Database:** Matches known malicious hashes in constant time, verified live against the official 68-byte **EICAR** test string (`SHA3-256 = 8b4c4e204a8a039198e292d2291f4c451d80e4c38bf0cc04ad3841fea8755bd8`).
- **Heuristic & ELF Analyzer:** Detects unsigned `ELF64` headers (`0x7F 'E' 'L' 'F'`), raw `syscall` (`0x0F 0x05`) / `int 0x80` (`0xCD 0x80`) gadgets, and `<script` injection payloads.
- **Isolated PQC-Encrypted Quarantine Vault:** Detected threats are re-encrypted under a dedicated `qkey` (`SHAKE256(ML-KEM_SS || "FLOWGUARD-QUARANTINE-V1")`) using `ChaCha20-Poly1305` and wiped from active VaultFS slots (`[FLOWGUARD] FLOWGUARD_THREAT_QUARANTINED`).
- **Pre-Execution PQC Enforcement:** Unsigned VaultFS binaries are blocked before execution (`[FLOWGUARD] EXEC_BLOCKED_UNSIGNED`).
- **Network Threat Filter:** Inspects live HTTP/HTTPS payloads rendered in FlowBrowser v0.3 before display.

## 6. Security Caveat

While all cryptographic primitives match official NIST and RFC test vectors, any brand-new operating system crypto implementation should undergo an independent constant-time security audit before guarding high-stakes production secrets.

## RFC 7748 X25519 + RFC 8446 TLS 1.3 (FlowOS v0.5)
- **`crypto/x25519.flow`:** Constant-time Montgomery ladder over `GF(2^255 - 19)` using 16 non-negative 16-bit limbs; verified bit-exact against RFC 7748 Section 6.1 (`4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742`, test 13/13).
- **`kernel/tls13.flow`:** Full RFC 8446 TLS 1.3 client handshake (`TLS_CHACHA20_POLY1305_SHA256`, `X25519` key share, SNI, HKDF-Expand-Label key schedule, encrypted handshake & application records) verified live against `https://example.com:443`, alongside `ML-KEM-768` PQC-TLS 1.3.
- **FlowGuard Script Inspection:** Inspects inline `<script>` blocks before FlowJS v1 execution, allowing benign DOM updates while blocking `eval(` and `document.cookie` exfiltration patterns.

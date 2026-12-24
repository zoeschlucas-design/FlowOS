# FlowOS Post-Quantum Security & FlowGuard Architecture

FlowOS integrates NIST-standardized Post-Quantum Cryptography and native runtime antivirus protection directly into its 100% pure-Flow firmware and kernel.

## 1. Cryptographic Primitives (100% Pure Flow)

| Standard | Algorithm | Source | Role in FlowOS |
|---|---|---|---|
| **NIST FIPS 202** | `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256` | `crypto/sha3.flow` | Boot attestation, CSPRNG, KDF, FlowGuard threat signature DB |
| **RFC 8439** | `ChaCha20-Poly1305` AEAD | `crypto/chacha20_poly1305.flow` | VaultFS file & disk encryption, FlowGuard Quarantine Vault isolation |
| **NIST FIPS 203** | `ML-KEM-768` (Kyber) | `crypto/ml_kem768.flow` | Post-quantum key encapsulation & VaultFS key derivation |
| **NIST FIPS 205** | `SLH-DSA-SHAKE-128f` (SPHINCS+) | `crypto/slh_dsa.flow` | Stateless hash-based UEFI Signed Boot verification |

## 2. Post-Quantum Signed Boot Chain

1. At build time, `pqc_tool sign` computes the `SHA3-256` digest of `KERNEL.ELF` and signs it with the FlowOS `SLH-DSA-SHAKE-128f` root key (`FLOWOS-PQC-BOOT-KEY-V1`, PK `1774ae6c947661133e893e4736be8c4c669f315d5fdcafbb3e7a622bfa7f5611`), emitting `KERNEL.SIG` (17,120 bytes).
2. At boot time, `BOOTX64.EFI` verifies the 17,088-byte signature over `KERNEL.ELF` before calling `ExitBootServices`. Any 1-byte modification halts boot with `[FLOW-BIOS] PQC_SIG_FAILED`.
3. `BOOTX64.EFI` passes `FlowBootInfo v2` (including `SHA3-256(KERNEL.ELF)`, hardware `RDRAND64`/`RDTSC` entropy, and attestation flag) to `kernel_main`.

## 3. FlowGuard Antivirus & Runtime Integrity Suite (`kernel/flowguard.flow`)

- **SHA-3-256 Signature Database:** Matches known malicious hashes in constant time, verified live against the official 68-byte **EICAR** test string (`SHA3-256 = 8b4c4e204a8a039198e292d2291f4c451d80e4c38bf0cc04ad3841fea8755bd8`).
- **Heuristic & ELF Analyzer:** Detects unsigned `ELF64` headers (`0x7F 'E' 'L' 'F'`), raw `syscall` (`0x0F 0x05`) / `int 0x80` (`0xCD 0x80`) gadgets, and `<script` injection payloads.
- **Isolated PQC-Encrypted Quarantine Vault:** Detected threats are re-encrypted under a dedicated `qkey` (`SHAKE256(ML-KEM_SS || "FLOWGUARD-QUARANTINE-V1")`) using `ChaCha20-Poly1305` and wiped from active VaultFS slots (`[FLOWGUARD] FLOWGUARD_THREAT_QUARANTINED`).
- **Pre-Execution PQC Enforcement:** Unsigned VaultFS binaries are blocked before execution (`[FLOWGUARD] EXEC_BLOCKED_UNSIGNED`).
- **Network Threat Filter:** Inspects live HTTP payloads received by FlowBrowser v0.2 before rendering.

## 4. Persistent Encrypted VaultFS (`kernel/ata_vault.flow`)

- VaultFS persists to a dedicated 4 MiB ATA PIO disk (`vault.img`, Primary Master `0x1F0..0x1F7`).
- On disk, the 6 KiB VaultFS image is sealed with `ChaCha20-Poly1305` (header magic `"FLOWVFS2"`, version `2`, 96-bit `RDRAND64` nonce, 128-bit Poly1305 tag, 13 sectors).
- Keyed via deterministic PQC KDF derived from the attested boot key; verified across full cold QEMU reboots (`[VAULTFS] PERSISTENT_READ_OK`, `[VAULTFS] PERSISTED_USER_FILE_VERIFIED`).

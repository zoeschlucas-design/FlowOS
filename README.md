# FlowOS — 100% Pure-Flow Post-Quantum Operating System

**Founder & Vision:** Lucas John Zoesch — Zoesch Technologies  
**Status:** v2.0.0 (`FlowWin Chromium-Class` — Dynamic DLLs + TLS/SRW/InitOnce + Shared Memory + IOCP + Job Sandbox + DPAPI XChaCha20 + `dwmapi`/`dwrite`/`d2d1`/`winmm` + `FlowDX` — **240 APIs across 19 DLLs**) — **100% Pure Flow** (**ZERO C, ZERO Rust, ZERO external ASM**)  
**Compiler:** `flowc_bare` & `flowc_native` from [`zoeschlucas-design/Flow`](https://github.com/zoeschlucas-design/Flow) (`90cf4f2`, CI green)

FlowOS is an original x86-64 UEFI operating system engineered from first principles in the **Flow** programming language with **Post-Quantum Cryptography (PQC)**, **x86-64 GDT/IDT/CR3 CPU isolation**, **PQC-Hybrid TLS 1.3 HTTPS + UDP DNS**, **FlowGuard** native antivirus & runtime integrity, **persistent encrypted ATA PIO storage**, and a **macOS-inspired First-Time Setup (OOBE), Lock Screen, Home Screen & Desktop UI**.

---

## Verified Screenshots (1024x768 UEFI GOP, QEMU/OVMF)

### 0. FlowOS v2.0.0 — Chromium-Class Multi-Process Win32 Browser Host + Sandboxed Renderer (`FlowWin` + `FlowDX`, 240 APIs / 19 DLLs)
![FlowWin v2.0.0 Chromium-Class Host + Sandboxed Renderer](docs/verification/flow-win-chromium.png)
![FlowDX Direct3D 11 Native Win64 App](docs/verification/flow-dx11.png)
![FlowOS v2.0.0 System & About](docs/verification/flow-settings-system-about.png)

### 1. First-Time Setup Assistant (OOBE — Persisted to Encrypted VaultFS)
![FlowOS First-Time Setup Assistant](docs/verification/flow-oobe-setup.png)

### 2. macOS-Inspired Home Screen & Spotlight Launcher
![FlowOS Home Screen](docs/verification/flow-home-screen.png)

### 3. FlowOS v0.5 Desktop — Live FlowBrowser v0.3 (`PQC-TLS 1.3` over Intel `e1000`)
![FlowOS Desktop with Live PQC-TLS 1.3 FlowBrowser](docs/verification/flow-desktop-boot.png)

### 4. Cold-Reboot Lock Screen (VaultFS Persisted Account Unlock)
![FlowOS Lock Screen](docs/verification/flow-lock-screen.png)

### 5. FlowGuard Antivirus Suite — Live EICAR SHA-3-256 Detection & PQC Quarantine
![FlowGuard Antivirus Suite](docs/verification/flow-guard-view.png)

### 6. Flow BIOS Portable — Live SLH-DSA-SHAKE-128f Signed Boot
![Flow BIOS Boot](docs/verification/flow-bios-boot.png)

---

## Architecture & Pure-Flow Subsystems (v0.4)

Every single binary in FlowOS (`BOOTX64.EFI`, `KERNEL.ELF`, host `pqc_tool`) is compiled directly from `.flow` source files:

| Component | Pure-Flow Source | Output / Proof |
|---|---|---|
| **NIST FIPS 202 (SHA-3 / SHAKE)** | `crypto/sha3.flow` | `Keccak-f[1600]`, `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`, constant-time compare |
| **NIST FIPS 180-4 & RFC 5869** | `crypto/sha256.flow` | `SHA-256`, `HMAC-SHA256`, `HKDF-Extract`, `HKDF-Expand`, TLS 1.3 `HKDF-Expand-Label` |
| **RFC 8439 AEAD** | `crypto/chacha20_poly1305.flow` | `ChaCha20-Poly1305` (exact 5×26-bit limb Poly1305 mod `2^130-5`) |
| **NIST FIPS 203 (ML-KEM-768)** | `crypto/ml_kem768.flow` | 128-pt NTT/INTT, Barrett `div3329`, `SampleNTT`, `CBD_2`, FO implicit rejection |
| **NIST FIPS 205 (SLH-DSA-SHAKE-128f)** | `crypto/slh_dsa.flow` | 17,088-byte stateless hash-based signatures (22-layer Hypertree + 33-tree FORS + WOTS+) |
| **Flow BIOS Portable** | `bios/flow_bios.flow` | `build/BOOTX64.EFI` (103 KiB PE32+) — UEFI GOP 1024x768, live SLH-DSA Signed Boot + tamper halt |
| **CPU Isolation & Scheduler** | `kernel/cpu_isolation.flow` | Pure-Flow x86-64 GDT (5 descriptors: Ring-0 + Ring-3), 256-gate IDT -> pure-Flow ISR, 4-level CR3 paging verification, 5-task scheduler table |
| **PQC-Hybrid TLS 1.3 & UDP DNS** | `kernel/tls13.flow`, `kernel/net_e1000.flow` | PCI Intel `e1000` (`8086:100E`), Ethernet/ARP/IPv4/UDP/TCP, RFC 1035 UDP DNS, `ML-KEM-768 + HKDF-SHA256 + ChaCha20-Poly1305` TLS 1.3 HTTPS client |
| **macOS-Style UI Shell & OOBE** | `kernel/ui_shell.flow`, `shared/flow_gfx.flow` | Smooth anti-aliased proportional Pretendard typography (`shared/flow_font.flow`), Windows-style Desktop Icons (apps + encrypted user files + dynamic `desktop-add` / `+ New File`), minimal macOS top menu bar & floating glass Dock, consumer-friendly OOBE & Lock Screen |
| **FlowGuard Antivirus Suite** | `kernel/flowguard.flow` | SHA-3-256 Threat DB (official 68-byte EICAR), ELF64/syscall/script heuristics, isolated ChaCha20-Poly1305 Quarantine Vault, Pre-Exec PQC guard, HTTP/HTTPS threat filter |
| **Persistent Encrypted VaultFS** | `kernel/ata_vault.flow` | Pure-Flow ATA PIO (`0x1F0..0x1F7`) disk driver + authenticated `ChaCha20-Poly1305` disk storage (`vault.img`), verified across cold QEMU reboot |
| **Pure-Flow Kernel** | `kernel/flow_kernel.flow` | `build/KERNEL.ELF` (237 KiB ELF64) + `build/KERNEL.SIG` (17,120 B) |

---

## Build & Verify in QEMU/OVMF

```bash
# 1. Build 100% pure-Flow PQC suite (15/15 NIST/RFC/X.509 tests), BOOTX64.EFI, KERNEL.ELF, KERNEL.SIG, Win64 PE32+ binaries & flowos.img
bash scripts/build-image.sh

# 2. Run all 9 QEMU/OVMF verification suites (PQC Boot, Persistence, Tamper, Bare-Metal Drivers, Disk Installer, FlowWin Core/GUI, Terminal CLI v2, FlowDX D3D11/Winsock/BCrypt)
bash scripts/test-qemu-boot.sh
```

*Security note: All cryptographic primitives pass official NIST/RFC test vectors, but any new OS cryptographic implementation should undergo an independent constant-time security audit before protecting high-stakes production secrets.*

## FlowOS v0.5 Highlights (100% Pure Flow)
- **3D Glassmorphism, Volumetric Aurora Wallpaper & Smooth Animations:** Pre-rendered 1024×768 volumetric aurora wallpaper with diagonal silk ribbon and radial blooms, 4-layer feathered soft drop shadows, translucent glass cards with crisp 1px white specular top rims, sculpted 3D gradient squircle icons, Dock hover lift, and 6-frame double-buffered window open animations (`[FLOW-UI] ANIM_TRANSITION_OK`).
- **Full-Window Live-Internet FlowBrowser v1.0:** Standalone Safari/Chrome-style browser window with tabs, Back/Forward/Reload, centered HTTPS address bar, bookmarks, word-wrapped viewport, and **RFC 8446 TLS 1.3** (`X25519` + `TLS_CHACHA20_POLY1305_SHA256`) verified live against `https://example.com/` over Intel `e1000` + UDP DNS.
- **FlowCSS v1 & FlowJS v1 Engines:** Native pure-Flow CSS parser/cascade (`<style>` tag/`#id`/`.class` + inline `style="..."`, `color`, `background`, `light-dark()`, `font-size`, `padding`, `border-radius`, `text-align`) and pure-Flow JavaScript interpreter (`let`/`const`/`var`, expressions, `if`, `document.getElementById().innerText`/`.style.*`, `console.log`) with FlowGuard script threat inspection.
- **13/13 NIST/RFC Crypto Vectors Verified:** Added RFC 7748 Section 6.1 `X25519` ECDH (`crypto/x25519.flow`) alongside NIST FIPS 202/203/205, FIPS 180-4 SHA-256, RFC 5869 HKDF-SHA256, and RFC 8439 ChaCha20-Poly1305.

## FlowOS v1.5.1 — Terminal CLI v2 (Shell v2, 100% Pure Flow)

The built-in Terminal gained a shell engine (`kernel/flow_shell.flow`) with:

- **`flow` CLI:** `flow version`, `flow check <file.flow>`, `flow build <file.flow>` (embedded compiler + Fort Knox SLH-DSA-SHAKE-128f signature), `flow run <file.flow>` (runs the compiled program and prints its `Say` output).
- **Pipes:** `cmd1 | cmd2` (e.g. `ls | grep cli_demo`, `cat /home/cli_demo.flow | wc`, `flow run /home/cli_demo.flow | grep Hello`).
- **Redirection:** `> file` (overwrite) and `>> file` (append), e.g. `echo "Say \"Hello from Flow CLI\"" > /home/cli_demo.flow`.
- **Chaining & variables:** `cmd1 ; cmd2`, `set NAME=VALUE` / `export NAME=VALUE`, `env`, `$NAME` expansion (single quotes keep `$NAME` literal).
- **Utilities:** `echo`, `cat`, `grep`, `wc`, `head [N]`, `ls`, `rm`, `clear`.
- **Scripts:** `sh <script.fsh>` runs a script line by line.
- **Shifted keys:** the PS/2 driver now tracks Shift, so `|`, `>`, `$`, `"` can be typed.
- All shell state lives in one 96 KiB UEFI PMM block (see `docs/MEMORY-MAP.md`); zero static `.bss` growth.

**Storage note:** files created with `>` / `>>` live in an 8-slot RAM overlay inside the shell's PMM block (up to 2048 B each). They are visible to `ls`, `cat`, `flow check/run`, and `sh`, and removable with `rm`, but they are **not** written into the persistent encrypted VaultFS slots and do not survive a reboot.

Verification: QEMU Suite 8 (`scripts/test-qemu-boot.sh`) drives the Terminal live over the QEMU monitor and checks the `[FLOW-CLI]` serial markers. Screenshot: `docs/verification/flow-terminal-cli.png`.

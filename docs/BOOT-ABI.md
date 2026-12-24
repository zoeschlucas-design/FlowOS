# FlowOS Boot ABI Specification (v1)

This document defines the exact binary handoff contract between **Flow Boot** (integrated into Flow BIOS Portable `EFI/BOOT/BOOTX64.EFI`) and **Flow Kernel** (`EFI/FLOWOS/KERNEL.ELF`).

The canonical C header is `shared/include/flow_boot_abi.h`.

## 1. Memory & Execution State at Kernel Entry

When Flow Boot transfers control to Flow Kernel:

1. **CPU Mode:** x86-64 Long Mode (64-bit), interrupts disabled (`CLI`), UEFI identity-mapped page tables still active.
2. **UEFI Boot Services:** `ExitBootServices()` has already succeeded (with retry loop on `EFI_INVALID_PARAMETER` map-key updates). **No UEFI Boot Services may be called after handoff.**
3. **Kernel Load Address:** `EFI/FLOWOS/KERNEL.ELF` is an x86-64 static ELF64 executable linked at physical base `0x00200000` (2 MiB). All `PT_LOAD` segments are allocated via `AllocateAddress` (`EfiLoaderData`), copied for `p_filesz`, and zero-filled for `p_memsz - p_filesz`.
4. **Calling Convention:** System V AMD64 ABI:
   - `RDI` = physical pointer to `const FlowBootInfo *` (allocated in `EfiLoaderData`, page-aligned).
   - Kernel entry (`kernel/entry.S:_start`) immediately switches `RSP` to its own 16-byte-aligned 64 KiB `.bss` stack before calling `kernel_main(const FlowBootInfo *)`.

## 2. `FlowBootInfo` Structure Layout

- **Magic:** `FLOW_BOOT_MAGIC = 0x544F4F42574F4C46ULL` (`"FLOWBOOT"` little-endian)
- **ABI Version:** `FLOW_BOOT_VERSION = 1`
- **Validation:** `kernel_main` verifies `bi != NULL`, `bi->magic == FLOW_BOOT_MAGIC`, and `bi->abi_version == FLOW_BOOT_VERSION`. Any mismatch triggers a safe kernel panic.

### Sub-structures

- **`FlowFramebufferInfo fb`:**
  - `base` (`uint64_t`): physical base address of the UEFI GOP linear framebuffer.
  - `size` (`uint64_t`): framebuffer size in bytes.
  - `width`, `height` (`uint32_t`): active pixel resolution (e.g., `1024x768`).
  - `pixels_per_scanline` (`uint32_t`): scanline stride in 32-bit pixels.
  - `pixel_format` (`uint32_t`): `0 = RGBX8888`, `1 = BGRX8888`, `2 = BitMask`, `3 = Unknown`.
- **`FlowMemoryMapInfo mem`:**
  - `map_addr` (`uint64_t`): physical address of the final `EFI_MEMORY_DESCRIPTOR` buffer captured immediately prior to `ExitBootServices`.
  - `map_size`, `descriptor_size` (`uint64_t`), `descriptor_version`, `entry_count` (`uint32_t`).
  - `usable_ram_bytes`, `total_ram_bytes` (`uint64_t`): real summed RAM totals from UEFI descriptors.
- **Firmware & Hardware Discovery:**
  - `uefi_revision`, `firmware_revision` (`uint32_t`), `firmware_vendor[64]` (ASCII or `"Unavailable"`).
  - `block_device_count`, `gop_mode_count`, `secure_boot_state` (`0=Unavailable, 1=Disabled, 2=Enabled`).
  - `acpi_rsdp_addr`, `smbios_addr` (`uint64_t`, `0` if not provided by firmware).

## 3. Private Serial Diagnostic Protocol (`COM1`)

Normal user-facing operation is strictly graphical. Hidden diagnostics are emitted over `COM1` (I/O port `0x3F8`, `38400 8N1`) for QEMU/OVMF regression testing and bring-up:

- `[FLOW-BIOS] INIT ...`
- `[FLOW-BIOS] UI_READY`
- `[FLOW-BIOS] LOADING_KERNEL EFI\FLOWOS\KERNEL.ELF`
- `[FLOW-BIOS] EXIT_BOOT_SERVICES_OK`
- `[FLOW-BIOS] JUMP_KERNEL`
- `[FLOW-KERNEL] BOOT_START ...`
- `[FLOW-KERNEL] ABI_VERIFIED FlowBootInfo v1`
- `[FLOW-KERNEL] SPLASH_RENDERED`
- `[FLOW-KERNEL] READY_SAFE_HALT`

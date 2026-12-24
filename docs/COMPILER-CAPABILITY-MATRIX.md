# Flow Compiler Freestanding & Systems Capability Matrix

**Audited repository:** `zoeschlucas-design/Flow` (`main` @ `45845b3`, zero-Rust self-hosted native toolchain)  
**Audit date:** 2026-12-24  
**Scope:** Readiness of the pure-Flow native compiler (`compiler/native_x64.flow`, `compiler/native_win64.flow`, `compiler/frontend.flow`, `compiler/checker.flow`) for bare-metal x86-64 UEFI (`BOOTX64.EFI`) and freestanding x86-64 ELF64 kernel (`KERNEL.ELF`) targets.

## Summary

Flow's zero-Rust self-hosted compiler successfully generates standalone Linux x86-64 ELF64 binaries, Windows x86-64 PE32+ console binaries, WebAssembly modules, and FlowVM bytecode. However, it currently targets **hosted user-space environments** and does not yet expose low-level systems primitives required for direct bare-metal UEFI or kernel execution.

In **Milestone 1**, Flow participates directly in the FlowOS build pipeline via `flow/theme.flow` (compiled and executed by `flowc` + `flowvm` to generate the shared design-system header `shared/include/flow_theme_gen.h`). The minimal freestanding UEFI/kernel bootstrap and GOP framebuffer driver are implemented in zero-dependency freestanding C11 and x86-64 assembly (`clang` + `lld`) and strictly separated so Flow modules can replace them incrementally as compiler milestones land.

## Capability Matrix

| Capability | Current Status in Flow (`45845b3`) | Exact Finding | Required Compiler Milestone |
| :--- | :--- | :--- | :--- |
| **Freestanding ELF64 output** | Missing | `native_x64.flow` emits Linux ELF64 with hardcoded Linux syscalls (`mmap` 64 MiB bump arena, `write`, `exit_group(231)`). No `--freestanding` mode or custom linker script/load address support. | **FC-1:** Add freestanding ELF64 backend with configurable base address and zero OS syscalls. |
| **PE32+ UEFI subsystem** | Missing | `native_win64.flow` emits `IMAGE_SUBSYSTEM_WINDOWS_CUI` importing `kernel32.dll` (`GetStdHandle`, `WriteFile`, `ExitProcess`). Does not emit `IMAGE_SUBSYSTEM_EFI_APPLICATION` (`10`) or relocatable UEFI PE32+. | **FC-2:** Add UEFI PE32+ emitter (`subsystem=10`, `.reloc`, `efi_main(EFI_HANDLE, EFI_SYSTEM_TABLE*)` entry). |
| **Calling conventions (MS-x64 & SysV AMD64)** | Partial | Backends emit internal calling conventions for Flow functions, but cannot declare or invoke external `ms_abi` / `sysv_abi` function pointers (needed for UEFI protocol tables). | **FC-3:** Add ABI-annotated external function pointer calls. |
| **Raw pointers & address-of** | Missing | Language has managed values (`whole number`, `text`, `list`, `map`, `record`), no typed raw pointers (`*T` / `*mut T`) or integer-to-pointer casts for linear framebuffer / physical memory access. | **FC-4:** Add unsafe/systems raw pointer types and slice views. |
| **Explicit struct layout & alignment** | Missing | `record` types do not support `packed`, `align(N)`, fixed-size inline arrays, or C/UEFI ABI layout guarantees (`EFI_MEMORY_DESCRIPTOR`, `FlowBootInfo`). | **FC-5:** Add `layout(C)`, `packed`, `align(N)`, and fixed-width integer types (`u8`, `u16`, `u32`, `u64`, `i32`). |
| **Volatile memory / MMIO access** | Missing | No `volatile` load/store semantics for GOP framebuffer, APIC, or hardware registers. | **FC-6:** Add `volatile_read` / `volatile_write` intrinsics. |
| **Inline CPU instructions & Port I/O** | Missing | No `cpuid`, `inb`/`outb`, `cli`/`sti`/`hlt`, `lgdt`/`lidt`, `cr0`/`cr3` access. | **FC-7:** Add inline x86-64 assembly or compiler intrinsics. |
| **Interrupt / Exception handlers** | Missing | No interrupt-frame prologue/epilogue (`iretq`, `-mno-red-zone`) support. | **FC-8:** Add `interrupt` function attribute and red-zone disable flag. |
| **Atomics & memory barriers** | Missing | No atomic compare-exchange or fence primitives for SMP/spinlocks. | **FC-9:** Add atomic intrinsics. |
| **Host-side build-time Flow codegen** | **Working** | `flowc` + `flowvm` run cleanly on the build host and generate `shared/include/flow_theme_gen.h` from `flow/theme.flow`. | Active in Milestone 1; expand to UI layout & asset specs. |

## Bootstrap Boundary (Milestone 1)

- **Authored in Flow:** `flow/theme.flow` (design tokens, dark navy + cyan palette, layout geometry) compiled & run via `/workspace/flow-clean`.
- **Minimal freestanding bootstrap (C11 / x86-64 ASM):**
  - `bios/uefi.h`, `bios/main.c` — UEFI PE32+ entry, GOP/MemoryMap/BlockIo/SecureBoot discovery, ELF64 loader, `ExitBootServices`, SysV handoff.
  - `kernel/entry.S`, `kernel/linker.ld`, `kernel/main.c` — 64 KiB kernel stack setup, `FlowBootInfo` validation, COM1 serial diagnostics, graphical boot splash, panic screen, safe halt.
  - `shared/graphics/flow_gfx.c` — zero-libc anti-aliased framebuffer renderer shared identically by both Flow BIOS Portable and Flow Kernel.

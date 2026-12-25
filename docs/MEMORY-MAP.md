# FlowOS v1.2.0 — Kernel .bss Memory Map (8 MiB / 0x800000)

FlowOS `KERNEL.ELF` is compiled by `flowc_bare` (`bare-elf64`) with a fixed **8 MiB (`8,388,608` bytes = `0x800000`)** zero-initialized `.bss` region. Every subsystem allocation is statically partitioned with **zero overlapping ranges** and 4 KiB page alignment for all hardware DMA rings.

## v1.0 Audit Fix Applied
- **Fixed bare-metal xHCI/Ring-3 overlap:** Previously `xhci_st` was at `0x700000` (16 KiB before `r3_base` at `0x704000`), while `usb_xhci.flow` allocated up to 8x 4 KiB scratchpad buffers starting at `xhci_st + 0x4000`. On bare-metal Intel/AMD xHCI controllers requesting scratchpads, this overlapped `r3_base`.
- **Resolution:** Moved `r3_base` to `0x700000..0x70FFFF` (64 KiB), kept `font_ptr` at `0x710000..0x717FFF` (32 KiB; actual usage `32,284` B = `0x7E1C`), moved `xhci_st` to `0x718000..0x727FFF` (full 64 KiB, 4 KiB aligned), and placed `usb_net_st` (`usb_ipheth.flow`) at `0x728000..0x737FFF` (full 64 KiB, 4 KiB aligned), leaving `0x738000..0x73FFFF` (32 KiB) free reserve.

## Complete Audited .bss Map

| Offset (Dec) | Offset (Hex) | End (Hex) | Size | Alignment | Subsystem / Variable | Notes |
|---:|---:|---:|---:|---:|---|---|
| `0` | `0x000000` | `0x03FFFF` | 256 KiB | 4 KiB | `scr` | Shared PQC scratch (SHA-3, ML-KEM-768, SLH-DSA, AEAD, wallpaper disk staging) |
| `262144` | `0x040000` | `0x040FFF` | 4 KiB | 4 KiB | *(free)* | Reserved guard gap |
| `266240` | `0x041000` | `0x0411FF` | 512 B | 4 KiB | `gfx_ctx` | 32-bit BGRA graphics context (64 B used) |
| `266752` | `0x041200` | `0x041FFF` | 3.5 KiB | 512 B | `ks` | Kernel state pointer table |
| `270336` | `0x042000` | `0x045FFF` | 16 KiB | 4 KiB | `pool_ptr` | Hardware CSPRNG entropy pool + boot PQC self-test workspace |
| `286720` | `0x046000` | `0x04607F` | 128 B | 4 KiB | `ss_ptr` | ML-KEM-768 shared secret (32 B) |
| `286848` | `0x046080` | `0x0460FF` | 128 B | 128 B | `vkey` | VaultFS file encryption key (32 B) |
| `286976` | `0x046100` | `0x04617F` | 128 B | 128 B | `qkey` | FlowGuard Quarantine Vault key (32 B) |
| `287104` | `0x046180` | `0x0461FF` | 128 B | 128 B | `dkey` | Persistent disk XChaCha20-Poly1305 key (32 B) |
| `287232` | `0x046200` | `0x0462FF` | 256 B | 256 B | `fg_state` | FlowGuard Antivirus state |
| `287488` | `0x046300` | `0x046FFF` | 3.3 KiB | 256 B | `mstate` | PS/2 mouse cursor & button state |
| `290816` | `0x047000` | `0x048FFF` | 8 KiB | 4 KiB | `vfs_base` | VaultFS v3 (6 x 1024 B encrypted slots = 6144 B) |
| `299008` | `0x049000` | `0x04AFFF` | 8 KiB | 4 KiB | `qv_base` | FlowGuard Quarantine Vault (4096 B) |
| `307200` | `0x04B000` | `0x04CFFF` | 8 KiB | 4 KiB | `dbuf` | VaultFS ATA/NVMe disk sector staging buffer |
| `315392` | `0x04D000` | `0x04EFFF` | 8 KiB | 4 KiB | `dec_tmp` | Decryption & FlowPack decompression scratch |
| `323584` | `0x04F000` | `0x04F7FF` | 2 KiB | 4 KiB | `term_base` | Flow Terminal scrollback buffer (12 x 64 B) |
| `325632` | `0x04F800` | `0x04FFFF` | 2 KiB | 2 KiB | `cmd_buf` | Interactive command input buffer |
| `327680` | `0x050000` | `0x050FFF` | 4 KiB | 4 KiB | `page_lines` | Legacy HTTP parsed page lines |
| `331776` | `0x051000` | `0x052FFF` | 8 KiB | 4 KiB | `http_resp` | HTTP/1.1 & PQC-TLS response buffer |
| `339968` | `0x053000` | `0x054FFF` | 8 KiB | 4 KiB | `rx_tmp` | Network RX scratch buffer |
| `348160` | `0x055000` | `0x07FFFF` | 172 KiB | 4 KiB | `net_base` | Intel e1000 64-desc RX ring (128 KiB bufs) + 8-desc TX ring + 24-slot TCP OOO reassembly (170 KiB used, 2 KiB guard) |
| `524288` | `0x080000` | `0x08FFFF` | 64 KiB | 4 KiB | `cpu_st` | GDT, 256-entry IDT, CR3 paging & scheduler state (16 KiB used) |
| `589824` | `0x090000` | `0x09FFFF` | 64 KiB | 4 KiB | `tls_st` | PQC-Hybrid TLS 1.3 state |
| `655360` | `0x0A0000` | `0x0AFFFF` | 64 KiB | 4 KiB | `oobe_st` | First-Time Setup (OOBE) & Lock Screen state |
| `720896` | `0x0B0000` | `0x0BFFFF` | 64 KiB | 4 KiB | `tls_live` | Live RFC 8446 TLS 1.3 constant-RAM 64-bit multi-GB streaming state (16.5 KiB `dec_buf` + 30 KiB compacting `rx_buf` + `tot_dec` @ +960) |
| `786432` | `0x0C0000` | `0x0CFFFF` | 64 KiB | 4 KiB | `http_big` | Live HTTPS response body buffer (32 KiB) |
| `851968` | `0x0D0000` | `0x0FFFFF` | 192 KiB | 4 KiB | `dom_buf` | FlowBrowser HTML/DOM + FlowCSS v1 + FlowJS v1 engine |
| `1048576` | `0x100000` | `0x3FFFFF` | 3 MiB | 4 KiB | `wall_buf` | 1024x768x32 desktop wallpaper buffer (exact `3,145,728` B) |
| `4194304` | `0x400000` | `0x6FFFFF` | 3 MiB | 4 KiB | `bbuf` | 1024x768x32 double-buffered display backbuffer (exact `3,145,728` B) |
| `7340032` | `0x700000` | `0x70FFFF` | 64 KiB | 4 KiB | `r3_base` | Preemptive Ring-3 ELF64 user-mode code, stack & TSS (48 KiB used) |
| `7405568` | `0x710000` | `0x717FFF` | 32 KiB | 4 KiB | `font_ptr` | Anti-aliased Pretendard 15px + 26px glyph atlas (`32,284` B used) |
| `7438336` | `0x718000` | `0x727FFF` | 64 KiB | 4 KiB | `xhci_st` | USB xHCI DCBAA, Command/Event rings, ERST & 8x 4 KiB scratchpads |
| `7503872` | `0x728000` | `0x737FFF` | 64 KiB | 4 KiB | `usb_net_st` | Apple iPhone USB Hotspot (`ipheth` 0x05AC) + CDC-ECM + RFC 2131 DHCPv4 |
| `7569408` | `0x738000` | `0x739FFF` | 8 KiB | 4 KiB | `pmm_st` | v1.2.0 UEFI Physical Memory Manager (4 KiB page allocator, up to 48 regions) + dynamic 4-level paging + 64-bit PCIe MMIO BAR mapping |
| `7577600` | `0x73A000` | `0x73BFFF` | 8 KiB | 4 KiB | `smp_st` | v1.2.0 ACPI RSDP/XSDT/MADT CPU discovery, Local APIC, SMP online count + APIC ID table (64 CPUs) |
| `7585792` | `0x73C000` | `0x73DFFF` | 8 KiB | 4 KiB | `pnet_st` | v1.2.0 Pixel Intel I210/82576 (`igb`) + Intel X722 (`i40e`) NIC state (DMA rings allocated from the PMM, not .bss) |
| `7593984` | `0x73E000` | `0x73FFFF` | 8 KiB | 4 KiB | `pwr_st` | v1.2.0 CPUID 0x06 DTS/HWP probe, thermal MSRs, C1 `HLT` idle counter + `rdmsr` thunk |
| `7602176` | `0x740000` | `0x74FFFF` | 64 KiB | 4 KiB | `uist` | 95-element Liquid Glass UI & Window Manager state |
| `7667712` | `0x750000` | `0x75FFFF` | 64 KiB | 4 KiB | `fst` | FlowPack / FlowIMG / FlowVID compression stats |
| `7733248` | `0x760000` | `0x77FFFF` | 128 KiB | 4 KiB | `fmedia_buf` | FlowMedia decoded RGB photo & video frame buffer |
| `7864320` | `0x780000` | `0x78FFFF` | 64 KiB | 4 KiB | `mctrl` | FlowMedia playback & HUD control state |
| `7929856` | `0x790000` | `0x79FFFF` | 64 KiB | 4 KiB | `nvme_st` | Bare-metal NVMe Admin/IO queues + AHCI probe state (4 KiB aligned) |
| `7995392` | `0x7A0000` | `0x7AFFFF` | 64 KiB | 4 KiB | `wst` | FlowWord rich document editor state |
| `8060928` | `0x7B0000` | `0x7CFFFF` | 128 KiB | 4 KiB | `x509_base` | X.509 v3 ASN.1 DER + SLH-DSA-SHAKE-128f certificate chain verifier |
| `8192000` | `0x7D0000` | `0x7DFFFF` | 64 KiB | 4 KiB | `fc_st` | FlowCode IDE workspace & embedded pure-Flow compiler/VM |
| `8257536` | `0x7E0000` | `0x7EFFFF` | 64 KiB | 4 KiB | `fk_st` | Fort Knox 5-pillar security, SLH-DSA dev signer & audit chain |
| `8323072` | `0x7F0000` | `0x7FFFFF` | 64 KiB | 4 KiB | `wpm_st` | Custom Wallpaper Manager (160x100 RGB + FlowIMG decode/encode) |

**Total Ceiling:** `0x800000` = `8,388,608` bytes (**exact 8 MiB freestanding limit, 0 overlaps, 4 KiB free headroom**).

## v1.2.0 Dynamic Memory (outside .bss)
- The static `.bss` stays exactly 8 MiB. All new DMA workspaces (AHCI Command List / FIS / Command Table / buffers = 16 KiB, `igb` RX/TX rings + buffers = 64 KiB, AP stacks = 4 KiB each) and the dynamic page tables (PML4 + PDPT + one PD per GiB) are allocated by the **UEFI PMM** from `EfiConventionalMemory` above 16 MiB, handed off by `BOOTX64.EFI` in `FlowBootInfo` (+168 region count, +176 usable pages, +184 highest RAM address, +192 region table).
- Low memory `0x8000..0x8FFF` holds the 16→32→64-bit AP trampoline and its shared data block (inside the reserved < 16 MiB region, identity-mapped).
- After building the RAM identity map (minimum 4 GiB, up to 512 GiB), the PMM scans PCI configuration space and identity-maps every memory BAR, including **64-bit PCIe BARs above the RAM ceiling** (QEMU q35 places xHCI/NVMe/igb BARs near `0xC000000000`), plus the GOP framebuffer. Markers: `[FLOW-PMM] MMIO_BAR64_MAPPED ...` and `[FLOW-PMM] MMIO_MAP_OK ...`.
- xHCI Transfer Rings (EP0, Bulk OUT, Bulk IN) live inside the existing `xhci_st` block at `xhci_st + 53248..56319`.


## v1.3.0 Dynamic PMM & Boot Handoff Additions (0 Bytes Static .bss Added)
- **`FlowBootInfo` Payload Handoff (`boot_info+960..1007`):** `BOOTX64.EFI` reads `/EFI/BOOT/BOOTX64.EFI` into `efi_buf` (`bios_bss + 0x220000`, 512 KiB) alongside `kern_buf` (`bios_bss + 0x20000`, 2 MiB) and `sig_buf` (`bios_bss + 0x5000`, 20 KiB), and passes their physical addresses and byte lengths at `boot_info+960` (`efi_ptr`), `+968` (`efi_size`), `+976` (`kern_ptr`), `+984` (`kern_size`), `+992` (`sig_ptr`), `+1000` (`sig_size`). All reside in UEFI `EfiLoaderData` (protected from PMM `EfiConventionalMemory` allocation).
- **`inst_st` (Dynamic UEFI PMM Allocation, 128 KiB = 32 contiguous 4 KiB pages):** Holds the Disk Installer state, 8-disk enumerator table, 16-partition parsed GPT/MBR table, 16 KiB GPT entry array, 1 KiB IEEE 802.3 CRC32 table, and 64 KiB FAT32 active FAT staging buffer. Pointer stored at `ks+176` (0 bytes added to static kernel `.bss`).
- **`nvme_st+216..1023` (Existing 64 KiB `nvme_st` reserve):** Stores AHCI PMM DMA workspace pointer (`+216`), active AHCI VaultFS GPT partition base LBA (`+224`), NVMe namespace sector count (`+232`), NVMe VaultFS GPT base LBA (`+240`), AHCI disk count (`+248`), and up to 8 enumerated AHCI SATA drive entries at `+256..+1023` (96 B each).
- **Compact Typography (`font_ptr`):** Regenerated `shared/flow_font.flow` at 13 px Pretendard Medium + 18 px SemiBold, reducing `font_ptr` usage from `32,284` B to `19,965` B (saving `12.3 KiB` inside `0x710000..0x717FFF`).

## v1.4.0 Dynamic PMM Allocation — FlowWin Core (Zero Static `.bss` Growth)

- **`fw_st` (256 KiB / 64 PMM pages, pointer stored at `ks + 184`):** Coroutine CPU context, MS-x64 IAT trampoline thunks, 4 KiB Windows x86-64 TEB (`IA32_GS_BASE`), 4 KiB PEB, 16-slot virtual file handle table, 32-slot `VirtualAlloc` tracker, 64 KiB Win64 stack, and 64 KiB default Process Heap.
- **PE32+ Loaded Images:** Dynamically allocated per-process via `pmm_alloc_contiguous` and freed via `pmm_free_page` on `ExitProcess`.
- **UEFI Boot Handoff (`boot_info + 1008/+1016`):** `BOOTX64.EFI` stages `/EFI/FLOWOS/HELLO.EXE` at BIOS BSS `+5898240` (64 KiB, zero overlap with BIOS backbuffer/font).

## v1.5.0 Dynamic PMM Allocation — FlowWin GUI & Persistent Registry (Zero Static `.bss` Growth)

- **`fw_gui_st` (64 KiB / 16 PMM pages, pointer stored at `fw_st + 216`):** 16 Win32 window classes, 8 HWND slots (with per-HWND `gfx_ctx` wired to `font_ptr`), 64 GDI objects (`HBRUSH`/`HPEN`), 16 `HDC` handles, 64-entry Win32 FIFO message queue, and 4-level re-entrant `WndProc` context save stack.
- **Per-HWND ARGB32 Client Surfaces:** Dynamically allocated via `pmm_alloc_contiguous` (e.g. `680x420x4` = 279 PMM pages / ~1.1 MiB) and freed on reset/teardown.
- **`fw_reg_st` (64 KiB / 16 PMM pages, pointer stored at `fw_st + 224`):** 16 KiB Windows Registry Hive (30 keys, 64 `REG_SZ`/`REG_DWORD` values), 33-sector XChaCha20-Poly1305 VaultFS disk staging buffer (stored at `base_lba + 64..96`), and 16 open `HKEY` handles.
- **UEFI Boot Handoff:** `BOOTX64.EFI` stages `/EFI/FLOWOS/GUIWIN64.EXE` at BIOS BSS `+5963776` (`exe_buf + 65536`, 16-byte magic/size header + payload) with zero overlap with `FlowBootInfo` or `sig_buf`.

## v1.5.1 Dynamic PMM Allocation — Terminal CLI v2 / Shell v2 (Zero Static `.bss` Growth)

- **`sh_st` (96 KiB / 24 PMM pages, pointer stored at `ks + 192`):** one contiguous `pmm_alloc_contiguous(pmm_st, 24)` block holding all Terminal CLI v2 state. Marker: `[FLOW-CLI] SHELL_V2_READY PMM_PAGES=24 BYTES=98304`.
  - `+0` PS/2 Shift state; `+8` magic `0x46534832` ("FSH2"); `+16` command-queue count; `+32` pipe stage count.
  - `+128` command queue (32 slots x 128 B) with slot lengths at `+16512`.
  - `+16896` shell variables (16 x 64 B: name up to 15 B, value up to 31 B).
  - `+17920` shell file overlay (8 slots x 2176 B: 40 B name + 2048 B data) used by `>` / `>>` redirection.
  - `+35328` / `+51712` pipe buffers A and B (16 KiB each); `+68096` `.fsh` script buffer (8 KiB).
  - `+76288..+81279` scratch (expanded segment, stage text, path, formatted line, 4 KiB file read buffer).
  - `+81280..+81359` stdin/stdout/redirection state; `+81464..+81535` kernel context pointers (term base, vfs base, vkey, scratch, `fc_st`, `fk_st`).
- **Terminal capture block (`term_base + 768..+951`, inside the existing 2 KiB terminal slot `bss + 323584`):** `+0` active, `+8` capture buffer pointer, `+16` length, `+24` capacity, `+32` suppress-terminal flag, `+832` text staging (120 B). No new static `.bss` bytes.
- **Command line buffer:** the kernel command buffer (`bss + 325632`, 2 KiB before `page_lines`) now accepts up to 110 characters (was 36).

## v1.6.0 Dynamic PMM Allocation — FlowDX (Direct3D 11/DXGI) & Win32 Net/Crypto (Zero Static `.bss` Growth)

- **`fw_dx_st` (64 KiB / 16 PMM pages, pointer stored at `fw_st + 280`):** COM object slots, 9 COM vtables wired to IAT/COM thunks `130..153`, Direct3D 11 pipeline bindings (render target view, viewport, vertex buffer, stride, topology), and DXGI SwapChain -> Win32 HWND binding. Marker: `[FLOW-DX] SUBSYSTEM_READY D3D11=11_0 PMM_PAGES=16`.
- **`fw_nc_st` (64 KiB / 16 PMM pages, pointer stored at `fw_st + 288`):** Winsock 2.2 (`ws2_32.dll`) socket table, WinHTTP (`winhttp.dll`) 16-slot session/connect/request handle table, and CNG (`bcrypt.dll`) algorithm/SHA-256 hash context table, with kernel `net_base`/`rx_tmp` attached at `fw_st + 296/+304`. Marker: `[FLOW-WIN-NET] SUBSYSTEM_READY WS2_32=15 WINHTTP=8 BCRYPT=7`.
- **Expanded API Thunk Table (`fw_st + 28672`):** Emits thunks `1..160` (2,560 B inside the existing 256 KiB `fw_st` block, well below `stack_bot` at `fw_st + 65536`).
- **UEFI Boot Handoff:** `BOOTX64.EFI` stages `/EFI/FLOWOS/DX11WIN64.EXE` at BIOS BSS `+6029312` (`exe_buf + 131072`, 16-byte magic `5068591294879717446` + byte size + payload) and `fw_init` stores its pointer/length at `fw_st + 264/+272`.

## FlowOS v1.7.0 Dynamic PMM Allocations & BIOS Staging (Zero Static `.bss` Growth)
- **Kernel Dynamic PMM Blocks (allocated at runtime from UEFI Conventional Memory):**
  - `proc_st` (`kernel/flowwin_proc_ipc.flow`): **128 KiB (32 pages)** — 16 process slots, 16 thread slots, 16 event slots, 16 mutex slots, 8 VEH handlers, 8 runtime function tables, `EXCEPTION_RECORD`/`EXCEPTION_POINTERS`, saved parent context/TEB/PEB, and 16 x 4 KiB IPC pipe buffers.
  - `shole_st` (`kernel/flowwin_shell_ole.flow`): **16 KiB (4 pages)** — COM state, UTF-16LE path pool, and `_snprintf` scratch buffer.
  - Per-child `CreateProcessA` isolation: dynamically allocates child PE32+ image pages + 32 KiB stack (8 pages) + 4 KiB TEB + 4 KiB PEB, all freed cleanly to UEFI PMM on child exit.
  - Per-thread `CreateThread` / VEH callback: dynamically allocates 16 KiB stack (4 pages), freed cleanly on return.
- **BIOS UEFI ESP Staging (`bios/flow_bios.flow`, inside existing `exe_buf` window `0x5A0000..0x70FFFF` before `font_ptr` at `0x710000`):**
  - `exe_buf + 0` (64 KiB): `/EFI/FLOWOS/HELLO.EXE`
  - `exe_buf + 65536` (64 KiB): `/EFI/FLOWOS/GUIWIN64.EXE` (magic `5068591294879717445`)
  - `exe_buf + 131072` (64 KiB): `/EFI/FLOWOS/DX11WIN64.EXE` (magic `5068591294879717446`)
  - `exe_buf + 196608` (64 KiB): `/EFI/FLOWOS/MPARENT64.EXE` (magic `5068591294879717447`)
  - `exe_buf + 262144` (64 KiB): `/EFI/FLOWOS/MCHILD64.EXE` (magic `5068591294879717448`)

## FlowOS v2.0.0 Chromium-Class Win32 Surface Dynamic PMM Allocations & BIOS Staging (Zero Static `.bss` Growth)
- **Kernel Dynamic PMM Blocks (allocated at runtime from UEFI Conventional Memory):**
  - `chr_st` (`kernel/flowwin_chromium_core.flow`, stored at `fw_st + 368`): **128 KiB (32 pages)** — 8 per-process TLS tables (64 slots/process), 16 named shared-memory section descriptors (`CreateFileMappingA` / `OpenFileMappingA` / `MapViewOfFile`, handles `0xE000..0xE00F`), 8 I/O Completion Port FIFO queues (64 packets/port, handles `0xE100..0xE107`), 16 Sandbox Job Objects (handles `0xE200..0xE20F`), 16 Security Tokens (handles `0xE300..0xE30F`), and re-entrant MS-x64 `InitOnceExecuteOnce` callback context.
  - `chrui_st` (`kernel/flowwin_chromium_ui_sec.flow`, stored at `fw_st + 376`): **32 KiB (8 pages)** — `crypt32.dll` DPAPI XChaCha20-Poly1305 scratch + fallback key (uses VaultFS `dkey` at `fw_st + 240` when attached), `dwrite.dll` and `d2d1.dll` COM factory objects + shared `IUnknown` vtable, `dwmapi.dll` composition state, and `winmm.dll` timer period state.
  - Shared-memory section backing pages: allocated on-demand via `pmm_alloc_contiguous` (up to 2 MiB per named section; e.g., `FlowChromiumSharedSurface` = `680x420x4` = `1,142,400` bytes = 279 contiguous 4 KiB PMM pages mapped at the identical physical address in both browser host and sandboxed renderer).
  - IAT Thunk Table ceiling raised to **280 thunks** (`fw_st + 28672..33152`, well below process heap at `fw_st + 131072`).
- **BIOS UEFI ESP Staging (`bios/flow_bios.flow`, inside existing `exe_buf` window `0x5A0000..0x70FFFF` before `font_ptr` at `0x710000`):**
  - `exe_buf + 327680` (64 KiB): `/EFI/FLOWOS/CHOST64.EXE` (magic `5068591294879717449`, `fw_st + 384/+392`)
  - `exe_buf + 393216` (64 KiB): `/EFI/FLOWOS/CREND64.EXE` (magic `5068591294879717450`, `fw_st + 400/+408`)

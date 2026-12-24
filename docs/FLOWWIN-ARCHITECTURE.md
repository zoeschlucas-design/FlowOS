# FlowWin Architecture — 100% Pure-Flow Windows x86-64 Compatibility Layer

FlowWin (`kernel/flowwin_pe.flow`, `kernel/flowwin_api.flow`, `kernel/flowwin_gui.flow`, `kernel/flowwin_reg.flow`) is a 100% pure-Flow Windows x86-64 PE32+ loader, Win32 GUI/GDI subsystem, and persistent encrypted Registry engine with **zero C, zero Rust, and zero external assembly**.

## Milestones Implemented
- **Milestone 1 (`v1.4.0` — `FlowWin Core`):** Real PE32+ / COFF x86-64 loader, `IMAGE_REL_BASED_DIR64` relocations, ILT/IAT resolution, Microsoft x64 ABI coroutine thunks, `IA32_GS_BASE` TEB/PEB setup, and 43 core `kernel32.dll` / `ntdll.dll` / `msvcrt.dll` / `ucrtbase.dll` APIs.
- **Milestone 2 (`v1.5.0` — `FlowWin GUI`):**
  - **`user32.dll` (22 APIs):** `RegisterClassExA`, `RegisterClassA`, `CreateWindowExA`, `ShowWindow`, `UpdateWindow`, `GetMessageA`, `PeekMessageA`, `TranslateMessage`, `DispatchMessageA`, `DefWindowProcA`, `PostQuitMessage`, `PostMessageA`, `SendMessageA`, `BeginPaint`, `EndPaint`, `GetClientRect`, `InvalidateRect`, `SetWindowTextA`, `DestroyWindow`, `MessageBoxA`, `FillRect`, `DrawTextA`.
  - **`gdi32.dll` (13 APIs):** `CreateSolidBrush`, `CreatePen`, `GetStockObject`, `SelectObject`, `DeleteObject`, `Rectangle`, `MoveToEx`, `LineTo`, `SetPixel`, `SetTextColor`, `SetBkMode`, `SetBkColor`, `TextOutA` (rendering anti-aliased Pretendard proportional text directly into per-HWND ARGB32 surfaces).
  - **`advapi32.dll` Persistent Windows Registry Hive (6 APIs):** `RegCreateKeyExA`, `RegOpenKeyExA`, `RegSetValueExA`, `RegQueryValueExA`, `RegDeleteValueA`, `RegCloseKey` supporting `HKEY_CURRENT_USER` (`0x80000001`), `HKEY_LOCAL_MACHINE` (`0x80000002`), `REG_SZ`, and `REG_DWORD`, persisted encrypted at rest in VaultFS (`base_lba + 64..96`) using XChaCha20-Poly1305.
  - **Re-Entrant `WndProc` Callback Engine:** Up to 4 levels of nested Microsoft x64 ABI callbacks (`CreateWindowExA` -> `WM_CREATE`, `UpdateWindow` -> `WM_PAINT`, `DispatchMessageA`, `SendMessageA`) via `fw_wndproc_ret_thunk` (sentinel `API_WNDPROC_RET = 127`) with 16-byte stack alignment and `IA32_GS_BASE` preserved.
  - **Crystal Liquid Glass Desktop Compositor (`ui_render_flowwin_gui`):** Composites active Win32 HWNDs into FlowOS's desktop shell with dynamic Win32 window titles and 1:1 ARGB32 GDI framebuffer blits.

**Total Win32 Surface Area:** **84 APIs across 7 DLLs** (`kernel32.dll`, `ntdll.dll`, `msvcrt.dll`/`ucrtbase.dll`, `user32.dll`, `gdi32.dll`, `advapi32.dll`).

## Dynamic Memory Layout (Zero Static `.bss` Growth)
- `fw_st` (256 KiB = 64 PMM pages, pointer at `ks + 184`): Coroutine CPU context, API thunks (`fw_st + 28672`, up to 120 slots), `fw_wndproc_ret_thunk` (`fw_st + 2584`), TEB (`+4096`), PEB (`+8192`), virtual file table, 64 KiB Win64 stack, 64 KiB Process Heap.
- `fw_gui_st` (64 KiB = 16 PMM pages, pointer at `fw_st + 216`): 16 window classes, 8 HWND slots (each with its own PMM-allocated ARGB32 client framebuffer + 64 B `gfx_ctx`), 64 GDI object handles, 16 HDC handles, 64-entry Win32 FIFO message queue, and 4-level nested `WndProc` context save stack.
- `fw_reg_st` (64 KiB = 16 PMM pages, pointer at `fw_st + 224`): 16 KiB Registry Hive (30 keys + 64 values), 33-sector AEAD disk staging buffer, and 16 open HKEY handles.
- **UEFI Boot Handoff:** `BOOTX64.EFI` stages `/EFI/FLOWOS/HELLO.EXE` at BIOS BSS `+5898240` (64 KiB) and `/EFI/FLOWOS/GUIWIN64.EXE` at BIOS BSS `+5963776` (16-byte header + 64 KiB).

## Terminal Commands
- `win-info` — Displays FlowWin subsystem version, API/DLL counts, and status.
- `run-exe` / `flowwin` — Runs bundled Windows x86-64 console PE32+ `hello_win64.exe`.
- `run-gui-exe` / `flowwin-gui` — Runs bundled Windows x86-64 GUI PE32+ `gui_win64.exe` and composites its live Win32 window onto the FlowOS desktop.

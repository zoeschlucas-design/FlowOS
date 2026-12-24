# FlowWin Architecture — 100% Pure-Flow Windows x86-64 Compatibility Layer

FlowWin is FlowOS's native Windows x86-64 PE32+ compatibility subsystem written **100% in Pure Flow** (zero C, zero Rust, zero external assembly, zero static `.bss` growth).

## Milestone 1: FlowWin Core (`v1.4.0` — Shipped)

### 1. PE32+ / COFF x86-64 Loader (`kernel/flowwin_pe.flow`)
- Validates DOS Header (`MZ`, `e_lfanew`), PE Signature (`PE\0\0`), COFF Header (`Machine == 0x8664` AMD64), and PE32+ Optional Header (`Magic == 0x020B`).
- Allocates contiguous 4 KiB page-aligned executable memory directly from the UEFI Physical Memory Manager (`pmm_alloc_contiguous`) — zero static `.bss` usage.
- Maps `SizeOfHeaders` and all sections (`.text`, `.rdata`, `.data`, `.bss`, `.idata`, `.reloc`) with proper zero-fill for `VirtualSize > SizeOfRawData`.
- Applies **Base Relocations** (`DataDirectory[5]`): `IMAGE_REL_BASED_DIR64` (type 10) and `IMAGE_REL_BASED_ABSOLUTE` (type 0) whenever the PMM load base differs from `ImageBase` (e.g. `0x140000000`).
- Walks the **Import Directory Table** (`DataDirectory[1]`, `IMAGE_IMPORT_DESCRIPTOR`) and resolves `OriginalFirstThunk` (ILT) / `FirstThunk` (IAT) entries across `KERNEL32.dll`, `ntdll.dll`, `msvcrt.dll`, and `ucrtbase.dll` (case-insensitive) into callable x86-64 Microsoft-ABI trampoline thunks.
- Configures real Windows x86-64 **TEB** (`gs:[0x30]` self-pointer, `gs:[0x60]` PEB pointer, `StackBase`, `StackLimit`, `ClientId`) and **PEB** (`ImageBaseAddress`, `ProcessHeap`, Windows 10.0 Build 19045 version fields), switching `IA32_GS_BASE` (MSR `0xC0000101`) on entry and restoring FlowOS's `GS_BASE` cleanly on every API call and exit.
- Executes the `.exe` via a pure-Flow coroutine dispatch loop (`fw_resume_exe` / `fw_api_exit`) with a dedicated 64 KiB 16-byte-aligned Win64 stack and clean `ExitProcess` unwind (zero stack corruption or triple-fault risk).

### 2. Win32 / NTDLL / CRT API Subsystem (`kernel/flowwin_api.flow`)
43 exported APIs across 4 DLLs with Microsoft x64 ABI (`RCX, RDX, R8, R9` + stack args, return in `RAX`):
- **`kernel32.dll` (28 APIs):** `GetStdHandle`, `WriteFile`, `WriteConsoleA`, `ReadFile`, `CreateFileA`, `CloseHandle`, `SetFilePointerEx`, `GetFileSizeEx`, `VirtualAlloc`, `VirtualFree`, `GetProcessHeap`, `HeapAlloc`, `HeapReAlloc`, `HeapFree`, `ExitProcess`, `GetCurrentProcessId`, `GetCurrentThreadId`, `GetCommandLineA`, `GetLastError`, `SetLastError`, `GetTickCount64`, `QueryPerformanceCounter`, `QueryPerformanceFrequency`, `GetSystemInfo`, `GetVersionExA`, `GetModuleHandleA`, `GetProcAddress`, `Sleep`.
- **`ntdll.dll` (6 APIs):** `RtlAllocateHeap`, `RtlFreeHeap`, `RtlZeroMemory`, `RtlCopyMemory`, `NtTerminateProcess`, `NtQuerySystemInformation`.
- **`msvcrt.dll` / `ucrtbase.dll` (9 APIs):** `puts`, `printf` (`%s/%d/%u/%x/%p/%%`), `malloc`, `calloc`, `free`, `strlen`, `memcpy`, `memset`, `exit`.
- Win32 stdout (`STD_OUTPUT_HANDLE` / `puts` / `printf`) is routed simultaneously to the FlowOS GUI Terminal and COM1 serial (`[FLOW-WIN-OUT] ...`).

### 3. Dynamic Memory Footprint (Zero Static `.bss`)
- `fw_st`: 64 contiguous PMM pages (256 KiB): coroutine context, machine-code stubs & 64 API thunks, 4 KiB TEB, 4 KiB PEB, 16-slot virtual file handle table, 32-slot `VirtualAlloc` tracker, 64 KiB Win64 stack, and 64 KiB default Process Heap (with PMM overflow).
- Loaded PE32+ images are allocated from PMM and freed cleanly on process exit.
- `ks + 184` stores the `fw_st` pointer; `boot_info + 1008/+1016` hands off `/EFI/FLOWOS/HELLO.EXE` from `BOOTX64.EFI`.

## Roadmap
- **Milestone 2 (`v1.5.0` — FlowWin GUI):** `user32.dll` + `gdi32.dll` (`RegisterClassEx`, `CreateWindowEx`, message loop / `WndProc`, keyboard & mouse events, GDI blitting into FlowOS desktop windows) + persistent Windows Registry hive in VaultFS.
- **Milestone 3 (`v1.6.0` — FlowDX & Winsock):** Pure-Flow Direct3D 11 (`d3d11.dll`) & DXGI (`dxgi.dll`) software rendering pipeline, `ws2_32.dll` / `winhttp.dll` networking, and `bcrypt.dll` crypto backed by FlowOS's native crypto stack.
- **Milestone 4 (`v1.7.0+` — Heavy App Expansion):** `shell32.dll`, `advapi32.dll`, `ole32.dll`, dynamic DLL dependency loading, and multi-process IPC.

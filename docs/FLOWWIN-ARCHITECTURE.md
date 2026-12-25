# FlowWin & FlowDX Architecture — 100% Pure-Flow Windows x86-64 Compatibility Layer

FlowWin + FlowDX (`kernel/flowwin_pe.flow`, `kernel/flowwin_api.flow`, `kernel/flowwin_gui.flow`, `kernel/flowwin_reg.flow`, `kernel/flowwin_dx.flow`, `kernel/flowwin_net_crypto.flow`) is a 100% pure-Flow Windows x86-64 PE32+ loader, Win32 GUI/GDI subsystem, persistent encrypted Registry engine, Direct3D 11 / DXGI software graphics pipeline, and Win32 Networking + CNG Cryptography layer with **zero C, zero Rust, and zero external assembly**.

## Milestones Implemented
- **Milestone 1 (`v1.4.0` — `FlowWin Core`):** Real PE32+ / COFF x86-64 loader, `IMAGE_REL_BASED_DIR64` relocations, ILT/IAT resolution, Microsoft x64 ABI coroutine thunks, `IA32_GS_BASE` TEB/PEB setup, and 43 core `kernel32.dll` / `ntdll.dll` / `msvcrt.dll` / `ucrtbase.dll` APIs.
- **Milestone 2 (`v1.5.0` — `FlowWin GUI`):**
  - **`user32.dll` (22 APIs):** `RegisterClassExA`, `RegisterClassA`, `CreateWindowExA`, `ShowWindow`, `UpdateWindow`, `GetMessageA`, `PeekMessageA`, `TranslateMessage`, `DispatchMessageA`, `DefWindowProcA`, `PostQuitMessage`, `PostMessageA`, `SendMessageA`, `BeginPaint`, `EndPaint`, `GetClientRect`, `InvalidateRect`, `SetWindowTextA`, `DestroyWindow`, `MessageBoxA`, `FillRect`, `DrawTextA`.
  - **`gdi32.dll` (13 APIs):** `CreateSolidBrush`, `CreatePen`, `GetStockObject`, `SelectObject`, `DeleteObject`, `Rectangle`, `MoveToEx`, `LineTo`, `SetPixel`, `SetTextColor`, `SetBkMode`, `SetBkColor`, `TextOutA` (rendering anti-aliased Pretendard proportional text directly into per-HWND ARGB32 surfaces).
  - **`advapi32.dll` Persistent Windows Registry Hive (6 APIs):** `RegCreateKeyExA`, `RegOpenKeyExA`, `RegSetValueExA`, `RegQueryValueExA`, `RegDeleteValueA`, `RegCloseKey` supporting `HKEY_CURRENT_USER` (`0x80000001`), `HKEY_LOCAL_MACHINE` (`0x80000002`), `REG_SZ`, and `REG_DWORD`, persisted encrypted at rest in VaultFS (`base_lba + 64..96`) using XChaCha20-Poly1305.
  - **Re-Entrant `WndProc` Callback Engine:** Up to 4 levels of nested Microsoft x64 ABI callbacks (`CreateWindowExA` -> `WM_CREATE`, `UpdateWindow` -> `WM_PAINT`, `DispatchMessageA`, `SendMessageA`) via `fw_wndproc_ret_thunk` (sentinel `API_WNDPROC_RET = 127`) with 16-byte stack alignment and `IA32_GS_BASE` preserved.
  - **Crystal Liquid Glass Desktop Compositor (`ui_render_flowwin_gui`):** Composites active Win32 HWNDs into FlowOS's desktop shell with dynamic Win32 window titles and 1:1 ARGB32 GDI/D3D11 framebuffer blits.
- **Milestone 3 (`v1.6.0` — `FlowDX` Direct3D 11 / DXGI + `ws2_32` / `winhttp` / `bcrypt`):**
  - **`d3d11.dll` & `dxgi.dll` (26 APIs: 4 DLL exports + 22 COM vtable methods):** `D3D11CreateDeviceAndSwapChain`, `D3D11CreateDevice`, `CreateDXGIFactory`, `CreateDXGIFactory1`, plus COM vtables for `ID3D11Device`, `ID3D11DeviceContext`, `IDXGISwapChain`, `ID3D11Texture2D`, `ID3D11RenderTargetView`, `ID3D11Buffer`, `ID3D11VertexShader`, `ID3D11PixelShader`, and `ID3D11InputLayout`.
  - **Pure-Flow Software Rasterizer:** Exact IEEE-754 float32 decoder, 16-bit fixed-point barycentric edge-function Gouraud RGB triangle rasterizer, `ClearRenderTargetView`, `IASetVertexBuffers`/`Draw`, and `IDXGISwapChain::Present` blitting directly into the target Win32 `HWND` ARGB32 surface.
  - **`ws2_32.dll` (15 APIs):** `WSAStartup`, `WSACleanup`, `WSAGetLastError`, `socket`, `closesocket`, `connect`, `send`, `recv`, `bind`, `listen`, `accept`, `htons`, `htonl`, `inet_addr`, `getaddrinfo`, `freeaddrinfo`.
  - **`winhttp.dll` (8 APIs):** `WinHttpOpen`, `WinHttpConnect`, `WinHttpOpenRequest`, `WinHttpSendRequest`, `WinHttpReceiveResponse`, `WinHttpQueryDataAvailable`, `WinHttpReadData`, `WinHttpCloseHandle`.
  - **`bcrypt.dll` (7 APIs):** `BCryptOpenAlgorithmProvider`, `BCryptCloseAlgorithmProvider`, `BCryptCreateHash`, `BCryptHashData`, `BCryptFinishHash`, `BCryptDestroyHash`, `BCryptGenRandom` — backed by FlowOS's native NIST FIPS 180-4 SHA-256 and hardware RDRAND/RDSEED + ChaCha20 CSPRNG.

**Total Win32 + FlowDX Surface Area:** **140 APIs across 12 DLLs** (`kernel32.dll`, `ntdll.dll`, `msvcrt.dll`, `ucrtbase.dll`, `user32.dll`, `gdi32.dll`, `advapi32.dll`, `d3d11.dll`, `dxgi.dll`, `ws2_32.dll`, `winhttp.dll`, `bcrypt.dll`).

## Dynamic Memory Layout (Zero Static `.bss` Growth)
- `fw_st` (256 KiB = 64 PMM pages, pointer at `ks + 184`): Coroutine CPU context, API thunks (`fw_st + 28672`, 160 slots), `fw_wndproc_ret_thunk` (`fw_st + 2584`), TEB (`+4096`), PEB (`+8192`), virtual file table, 64 KiB Win64 stack, 64 KiB Process Heap.
- `fw_gui_st` (64 KiB = 16 PMM pages, pointer at `fw_st + 216`): 16 window classes, 8 HWND slots (each with its own PMM-allocated ARGB32 client framebuffer + 64 B `gfx_ctx`), 64 GDI object handles, 16 HDC handles, 64-entry Win32 FIFO message queue, and 4-level nested `WndProc` context save stack.
- `fw_reg_st` (64 KiB = 16 PMM pages, pointer at `fw_st + 224`): 16 KiB Registry Hive (30 keys + 64 values), 33-sector AEAD disk staging buffer, and 16 open HKEY handles.
- `fw_dx_st` (64 KiB = 16 PMM pages, pointer at `fw_st + 280`): COM object table, 9 COM vtable layouts wired to thunks `130..153`, active pipeline state (RTV, viewport, vertex buffer, stride, topology), and swapchain/HWND bindings.
- `fw_nc_st` (64 KiB = 16 PMM pages, pointer at `fw_st + 288`): Winsock 2.2 socket table, WinHTTP session/connect/request handle table, and BCrypt algorithm/SHA-256 hash state table.
- **UEFI Boot Handoff:** `BOOTX64.EFI` stages `/EFI/FLOWOS/HELLO.EXE` at BIOS BSS `+5898240` (64 KiB), `/EFI/FLOWOS/GUIWIN64.EXE` at BIOS BSS `+5963776` (16-byte header + 64 KiB), and `/EFI/FLOWOS/DX11WIN64.EXE` at BIOS BSS `+6029312` (16-byte header + 64 KiB).

## Terminal Commands
- `win-info` — Displays FlowWin + FlowDX v1.6.0 subsystem version, API/DLL counts (140 APIs / 12 DLLs), and status.
- `run-exe` / `flowwin` — Runs bundled Windows x86-64 console PE32+ `hello_win64.exe`.
- `run-gui-exe` / `flowwin-gui` — Runs bundled Windows x86-64 GUI PE32+ `gui_win64.exe` and composites its live Win32 window onto the FlowOS desktop.
- `run-dx-exe` / `flowdx` — Runs bundled Windows x86-64 Direct3D 11 + Winsock + WinHTTP + BCrypt PE32+ `dx11_win64.exe` and composites its live Direct3D 11 SwapChain onto the FlowOS desktop.

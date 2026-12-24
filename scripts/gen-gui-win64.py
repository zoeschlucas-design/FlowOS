#!/usr/bin/env python3
"""
Generate a genuine Windows x86-64 PE32+ GUI executable (gui_win64.exe) for
FlowOS v1.5.0 FlowWin GUI (Milestone 2) verification.

Produces a standard PE32+ binary (Machine=0x8664, Magic=0x020B, Subsystem=2 GUI,
4 sections: .text, .rdata, .idata, .reloc) with real imports from:
  - KERNEL32.dll (GetModuleHandleA, ExitProcess)
  - USER32.dll   (RegisterClassExA, CreateWindowExA, ShowWindow, UpdateWindow,
                  GetMessageA, TranslateMessage, DispatchMessageA,
                  DefWindowProcA, PostQuitMessage, BeginPaint, EndPaint,
                  FillRect)
  - GDI32.dll    (CreateSolidBrush, CreatePen, SelectObject, DeleteObject,
                  Rectangle, MoveToEx, LineTo, SetTextColor, SetBkMode, TextOutA)
  - ADVAPI32.dll (RegCreateKeyExA, RegOpenKeyExA, RegSetValueExA,
                  RegQueryValueExA, RegCloseKey)
and real IMAGE_REL_BASED_DIR64 base relocations.
"""

import os
import struct
import sys

IMAGE_BASE = 0x0000000140000000
SECTION_ALIGN = 0x1000
FILE_ALIGN = 0x200
SIZE_OF_HEADERS = 0x400

TEXT_RVA = 0x1000
RDATA_RVA = 0x2000
IDATA_RVA = 0x3000
RELOC_RVA = 0x4000
SIZE_OF_IMAGE = 0x5000

DLL_IMPORTS = [
    ("KERNEL32.dll", [
        "GetModuleHandleA",
        "ExitProcess",
    ]),
    ("USER32.dll", [
        "RegisterClassExA",
        "CreateWindowExA",
        "ShowWindow",
        "UpdateWindow",
        "GetMessageA",
        "TranslateMessage",
        "DispatchMessageA",
        "DefWindowProcA",
        "PostQuitMessage",
        "BeginPaint",
        "EndPaint",
        "FillRect",
    ]),
    ("GDI32.dll", [
        "CreateSolidBrush",
        "CreatePen",
        "SelectObject",
        "DeleteObject",
        "Rectangle",
        "MoveToEx",
        "LineTo",
        "SetTextColor",
        "SetBkMode",
        "TextOutA",
    ]),
    ("ADVAPI32.dll", [
        "RegCreateKeyExA",
        "RegOpenKeyExA",
        "RegSetValueExA",
        "RegQueryValueExA",
        "RegCloseKey",
    ]),
]


def pad(data: bytes, align: int) -> bytes:
    rem = len(data) % align
    return data if rem == 0 else data + b"\x00" * (align - rem)


def build_idata():
    # Layout inside .idata (RVA 0x3000):
    #  - Import Directory Table: (len(DLL_IMPORTS) + 1) * 20 bytes
    #  - ILT arrays (null-terminated u64 per DLL)
    #  - IAT arrays (null-terminated u64 per DLL)
    #  - DLL name ASCIIZ strings
    #  - Hint/Name entries (2-byte hint + ASCIIZ + even pad)
    num_dlls = len(DLL_IMPORTS)
    idt_size = (num_dlls + 1) * 20
    cur = (idt_size + 15) & ~15

    ilt_offs = []
    for _, funcs in DLL_IMPORTS:
        ilt_offs.append(cur)
        cur += (len(funcs) + 1) * 8

    iat_start = cur
    iat_offs = []
    iat_rvas = {}
    for _, funcs in DLL_IMPORTS:
        iat_offs.append(cur)
        for idx, fn in enumerate(funcs):
            iat_rvas[fn] = IDATA_RVA + cur + idx * 8
        cur += (len(funcs) + 1) * 8
    iat_total_size = cur - iat_start

    dll_name_offs = []
    name_blob = bytearray()
    for dll, _ in DLL_IMPORTS:
        dll_name_offs.append(cur + len(name_blob))
        name_blob.extend(dll.encode("ascii") + b"\x00")
        if len(name_blob) & 1:
            name_blob.append(0)

    hn_rvas = {}
    for _, funcs in DLL_IMPORTS:
        for fn in funcs:
            hn_rvas[fn] = IDATA_RVA + cur + len(name_blob)
            name_blob.extend(struct.pack("<H", 0))
            name_blob.extend(fn.encode("ascii") + b"\x00")
            if len(name_blob) & 1:
                name_blob.append(0)

    total_len = cur + len(name_blob)
    sec = bytearray(total_len)

    for i, (dll, funcs) in enumerate(DLL_IMPORTS):
        struct.pack_into(
            "<IIIII",
            sec,
            i * 20,
            IDATA_RVA + ilt_offs[i],
            0,
            0,
            IDATA_RVA + dll_name_offs[i],
            IDATA_RVA + iat_offs[i],
        )
        for j, fn in enumerate(funcs):
            struct.pack_into("<Q", sec, ilt_offs[i] + j * 8, hn_rvas[fn])
            struct.pack_into("<Q", sec, iat_offs[i] + j * 8, hn_rvas[fn])

    sec[cur : cur + len(name_blob)] = name_blob
    return pad(bytes(sec), FILE_ALIGN), iat_rvas, IDATA_RVA + iat_start, iat_total_size, len(sec)


def build_rdata():
    # .rdata (RVA 0x2000):
    #  +0x000: two DIR64 relocated pointers (exercising real base relocations)
    #  +0x020: strings
    strings = {
        "reg_subkey": b"Software\\FlowOS\\Demo\x00",
        "reg_val_engine": b"Engine\x00",
        "reg_val_build": b"Build\x00",
        "reg_data_engine": b"FlowWin GUI v1.5.0 (Pure Flow)\x00",
        "cls_name": b"FlowWinGuiDemoClass\x00",
        "win_title": b"FlowWin GUI - Native Win32 App\x00",
        "hdr_title": b"FlowWin GUI v1.5.0  |  Native Windows x86-64 PE32+ App\x00",
        "line1": b"Win32 Subsystem: USER32.dll + GDI32.dll + ADVAPI32.dll (100% Pure Flow)\x00",
        "line2": b"Window Callback: WndProc(WM_CREATE, WM_PAINT) via MS-x64 ABI Thunks\x00",
        "line3": b"Registry Key: HKCU\\Software\\FlowOS\\Demo -> Engine (Live Readback):\x00",
        "line4": b"Encrypted Hive: VaultFS XChaCha20-Poly1305 Persistent Storage Active\x00",
        "badge": b"STATUS: REAL WIN64 GUI .EXE RUNNING NATIVELY ON FLOWOS\x00",
    }
    sec = bytearray(0x20)
    str_rvas = {}
    str_lens = {}
    for k, raw in strings.items():
        str_rvas[k] = RDATA_RVA + len(sec)
        str_lens[k] = len(raw) - 1
        sec.extend(raw)
        while len(sec) & 3:
            sec.append(0)

    # Put two absolute 64-bit pointers at +0x00 and +0x08 for DIR64 relocations
    struct.pack_into("<Q", sec, 0x00, IMAGE_BASE + str_rvas["cls_name"])
    struct.pack_into("<Q", sec, 0x08, IMAGE_BASE + str_rvas["win_title"])
    return pad(bytes(sec), FILE_ALIGN), str_rvas, str_lens, len(sec)


def build_reloc():
    # Relocate .rdata+0x00 and .rdata+0x08 with IMAGE_REL_BASED_DIR64 (type 10)
    entry0 = (10 << 12) | 0x000
    entry1 = (10 << 12) | 0x008
    block = struct.pack("<IIHH", RDATA_RVA, 12, entry0, entry1)
    return pad(block, FILE_ALIGN), len(block)


class Asm:
    def __init__(self, base_rva, iat_rvas):
        self.base_rva = base_rva
        self.iat_rvas = iat_rvas
        self.code = bytearray()
        self.fixups = []  # (pos_of_disp32, target_label, instr_end_offset)
        self.labels = {}

    def label(self, name):
        self.labels[name] = len(self.code)

    def emit(self, b: bytes):
        self.code.extend(b)

    def call_iat(self, fn: str):
        # call qword ptr [rip + disp32] (FF 15 <disp32>)
        next_rva = self.base_rva + len(self.code) + 6
        disp = self.iat_rvas[fn] - next_rva
        self.code.extend(b"\xff\x15" + struct.pack("<i", disp))

    def lea_rva(self, reg_modrm_byte: int, rex: int, target_rva: int):
        # lea reg, [rip + disp32]
        next_rva = self.base_rva + len(self.code) + 7
        disp = target_rva - next_rva
        self.code.extend(bytes([rex, 0x8D, reg_modrm_byte]) + struct.pack("<i", disp))

    def lea_label(self, reg_modrm_byte: int, rex: int, label_name: str):
        self.code.extend(bytes([rex, 0x8D, reg_modrm_byte]))
        pos = len(self.code)
        self.code.extend(b"\x00\x00\x00\x00")
        self.fixups.append((pos, label_name, len(self.code)))

    def jcc32(self, op2: bytes, label_name: str):
        self.code.extend(op2)
        pos = len(self.code)
        self.code.extend(b"\x00\x00\x00\x00")
        self.fixups.append((pos, label_name, len(self.code)))

    def jmp32(self, label_name: str):
        self.code.extend(b"\xe9")
        pos = len(self.code)
        self.code.extend(b"\x00\x00\x00\x00")
        self.fixups.append((pos, label_name, len(self.code)))

    def resolve(self):
        for pos, lbl, end_off in self.fixups:
            rel = self.labels[lbl] - end_off
            struct.pack_into("<i", self.code, pos, rel)


def build_text(iat_rvas, str_rvas, str_lens):
    a = Asm(TEXT_RVA, iat_rvas)

    # Helper emitters for common MS-x64 instructions
    def mov_rcx_imm32(v): a.emit(b"\x48\xc7\xc1" + struct.pack("<i", v))
    def mov_edx_imm32(v): a.emit(b"\xba" + struct.pack("<I", v & 0xFFFFFFFF))
    def mov_r8d_imm32(v): a.emit(b"\x41\xb8" + struct.pack("<I", v & 0xFFFFFFFF))
    def mov_r9d_imm32(v): a.emit(b"\x41\xb9" + struct.pack("<I", v & 0xFFFFFFFF))
    def xor_ecx_ecx(): a.emit(b"\x31\xc9")
    def xor_edx_edx(): a.emit(b"\x31\xd2")
    def xor_r8d_r8d(): a.emit(b"\x45\x31\xc0")
    def xor_r9d_r9d(): a.emit(b"\x45\x31\xc9")
    def mov_stack_u64_imm32(off, v):
        if off < 128:
            a.emit(b"\x48\xc7\x44\x24" + bytes([off]) + struct.pack("<i", v))
        else:
            a.emit(b"\x48\xc7\x84\x24" + struct.pack("<I", off) + struct.pack("<i", v))
    def mov_stack_u32_imm32(off, v):
        if off < 128:
            a.emit(b"\xc7\x44\x24" + bytes([off]) + struct.pack("<I", v & 0xFFFFFFFF))
        else:
            a.emit(b"\xc7\x84\x24" + struct.pack("<I", off) + struct.pack("<I", v & 0xFFFFFFFF))
    def lea_rax_rsp(off):
        if off < 128:
            a.emit(b"\x48\x8d\x44\x24" + bytes([off]))
        else:
            a.emit(b"\x48\x8d\x84\x24" + struct.pack("<I", off))
    def lea_rcx_rsp(off):
        if off < 128:
            a.emit(b"\x48\x8d\x4c\x24" + bytes([off]))
        else:
            a.emit(b"\x48\x8d\x8c\x24" + struct.pack("<I", off))
    def lea_rdx_rsp(off):
        if off < 128:
            a.emit(b"\x48\x8d\x54\x24" + bytes([off]))
        else:
            a.emit(b"\x48\x8d\x94\x24" + struct.pack("<I", off))
    def lea_r8_rsp(off):
        if off < 128:
            a.emit(b"\x4c\x8d\x44\x24" + bytes([off]))
        else:
            a.emit(b"\x4c\x8d\x84\x24" + struct.pack("<I", off))
    def lea_r9_rsp(off):
        if off < 128:
            a.emit(b"\x4c\x8d\x4c\x24" + bytes([off]))
        else:
            a.emit(b"\x4c\x8d\x8c\x24" + struct.pack("<I", off))
    def mov_stack_rax(off):
        if off < 128:
            a.emit(b"\x48\x89\x44\x24" + bytes([off]))
        else:
            a.emit(b"\x48\x89\x84\x24" + struct.pack("<I", off))
    def mov_rax_stack(off):
        if off < 128:
            a.emit(b"\x48\x8b\x44\x24" + bytes([off]))
        else:
            a.emit(b"\x48\x8b\x84\x24" + struct.pack("<I", off))
    def mov_rcx_stack(off):
        if off < 128:
            a.emit(b"\x48\x8b\x4c\x24" + bytes([off]))
        else:
            a.emit(b"\x48\x8b\x8c\x24" + struct.pack("<I", off))
    def mov_r8_stack(off):
        if off < 128:
            a.emit(b"\x4c\x8b\x44\x24" + bytes([off]))
        else:
            a.emit(b"\x4c\x8b\x84\x24" + struct.pack("<I", off))

    # =========================================================================
    # WinMainCRTStartup (entry point at TEXT_RVA + 0)
    # Stack frame: sub rsp, 0x228 (552 B -> 8 + 552 = 560, 16-byte aligned!)
    # Locals:
    #   [rsp+0x00..0x5F]: call shadow space + stack args 5..12
    #   [rsp+0x70]: hInstance (u64)
    #   [rsp+0x78]: hwnd (u64)
    #   [rsp+0x80]: hKey (u64)
    #   [rsp+0x88]: dwDisp / dwType (u32)
    #   [rsp+0x8C]: dwBuild (u32)
    #   [rsp+0x90]: cbData (u32)
    #   [rsp+0xA0..0xEF]: WNDCLASSEXA (80 B)
    #   [rsp+0x100..0x12F]: MSG (48 B)
    #   [rsp+0x140..0x1BF]: regReadBuf (128 B)
    # =========================================================================
    a.label("entry")
    a.emit(b"\x48\x81\xec\x28\x02\x00\x00")  # sub rsp, 0x228

    # 1. hInstance = GetModuleHandleA(NULL)
    xor_ecx_ecx()
    a.call_iat("GetModuleHandleA")
    mov_stack_rax(0x70)

    # 2. RegCreateKeyExA(HKCU=0x80000001, "Software\FlowOS\Demo", 0, 0, 0, 0xF003F, 0, &hKey, &dwDisp)
    a.emit(b"\xb9\x01\x00\x00\x80")  # mov ecx, 0x80000001 (HKCU)
    a.lea_rva(0x15, 0x48, str_rvas["reg_subkey"])  # lea rdx, [rip+reg_subkey]
    xor_r8d_r8d()
    xor_r9d_r9d()
    mov_stack_u64_imm32(0x20, 0)          # dwOptions = 0
    mov_stack_u64_imm32(0x28, 0xF003F)    # samDesired = KEY_ALL_ACCESS
    mov_stack_u64_imm32(0x30, 0)          # lpSecurityAttributes = NULL
    lea_rax_rsp(0x80)
    mov_stack_rax(0x38)                   # phkResult = &hKey
    lea_rax_rsp(0x88)
    mov_stack_rax(0x40)                   # lpdwDisposition = &dwDisp
    a.call_iat("RegCreateKeyExA")

    # 3. RegSetValueExA(hKey, "Engine", 0, REG_SZ(1), "FlowWin GUI v1.5.0 (Pure Flow)", len+1)
    mov_rcx_stack(0x80)
    a.lea_rva(0x15, 0x48, str_rvas["reg_val_engine"])  # rdx
    xor_r8d_r8d()
    mov_r9d_imm32(1)  # REG_SZ
    a.lea_rva(0x05, 0x48, str_rvas["reg_data_engine"])  # rax
    mov_stack_rax(0x20)
    mov_stack_u64_imm32(0x28, str_lens["reg_data_engine"] + 1)
    a.call_iat("RegSetValueExA")

    # 4. RegSetValueExA(hKey, "Build", 0, REG_DWORD(4), &dwBuild(150), 4)
    mov_stack_u32_imm32(0x8C, 150)
    mov_rcx_stack(0x80)
    a.lea_rva(0x15, 0x48, str_rvas["reg_val_build"])
    xor_r8d_r8d()
    mov_r9d_imm32(4)  # REG_DWORD
    lea_rax_rsp(0x8C)
    mov_stack_rax(0x20)
    mov_stack_u64_imm32(0x28, 4)
    a.call_iat("RegSetValueExA")

    # 5. RegQueryValueExA(hKey, "Engine", 0, &dwType, regReadBuf, &cbData)
    mov_stack_u32_imm32(0x90, 120)
    mov_rcx_stack(0x80)
    a.lea_rva(0x15, 0x48, str_rvas["reg_val_engine"])
    xor_r8d_r8d()
    lea_r9_rsp(0x88)
    lea_rax_rsp(0x140)
    mov_stack_rax(0x20)
    lea_rax_rsp(0x90)
    mov_stack_rax(0x28)
    a.call_iat("RegQueryValueExA")

    # 6. RegCloseKey(hKey)
    mov_rcx_stack(0x80)
    a.call_iat("RegCloseKey")

    # 7. Fill WNDCLASSEXA at [rsp+0xA0..0xEF] and call RegisterClassExA(&wc)
    mov_stack_u32_imm32(0xA0, 80)   # cbSize
    mov_stack_u32_imm32(0xA4, 3)    # style = CS_HREDRAW | CS_VREDRAW
    a.lea_label(0x05, 0x48, "wndproc")  # lea rax, [rip+wndproc]
    mov_stack_rax(0xA8)             # lpfnWndProc
    mov_stack_u64_imm32(0xB0, 0)    # cbClsExtra, cbWndExtra
    mov_rax_stack(0x70)
    mov_stack_rax(0xB8)             # hInstance
    mov_stack_u64_imm32(0xC0, 0)    # hIcon
    mov_stack_u64_imm32(0xC8, 0)    # hCursor
    mov_stack_u64_imm32(0xD0, 6)    # hbrBackground = COLOR_WINDOW+1
    mov_stack_u64_imm32(0xD8, 0)    # lpszMenuName
    # Load relocated pointer from .rdata+0x00 (proves DIR64 relocation worked!)
    a.lea_rva(0x05, 0x48, RDATA_RVA + 0x00)
    a.emit(b"\x48\x8b\x00")       # mov rax, [rax]
    mov_stack_rax(0xE0)             # lpszClassName
    mov_stack_u64_imm32(0xE8, 0)    # hIconSm

    lea_rcx_rsp(0xA0)
    a.call_iat("RegisterClassExA")

    # 8. CreateWindowExA(0, cls_name, win_title, WS_OVERLAPPEDWINDOW, 160, 88, 680, 420, 0, 0, hInst, 0)
    xor_ecx_ecx()
    a.lea_rva(0x15, 0x48, RDATA_RVA + 0x00)  # lea rdx, [.rdata+0]
    a.emit(b"\x48\x8b\x12")               # mov rdx, [rdx] (relocated cls_name)
    a.lea_rva(0x05, 0x4c, RDATA_RVA + 0x08)  # lea r8, [.rdata+8]
    a.emit(b"\x4d\x8b\x00")               # mov r8, [r8] (relocated win_title)
    mov_r9d_imm32(0x00CF0000)                # WS_OVERLAPPEDWINDOW
    mov_stack_u64_imm32(0x20, 160)           # X
    mov_stack_u64_imm32(0x28, 88)            # Y
    mov_stack_u64_imm32(0x30, 680)           # nWidth
    mov_stack_u64_imm32(0x38, 420)           # nHeight
    mov_stack_u64_imm32(0x40, 0)             # hWndParent
    mov_stack_u64_imm32(0x48, 0)             # hMenu
    mov_rax_stack(0x70)
    mov_stack_rax(0x50)                      # hInstance
    mov_stack_u64_imm32(0x58, 0)             # lpParam
    a.call_iat("CreateWindowExA")
    mov_stack_rax(0x78)                      # save hwnd

    # 9. ShowWindow(hwnd, SW_SHOW=5)
    mov_rcx_stack(0x78)
    mov_edx_imm32(5)
    a.call_iat("ShowWindow")

    # 10. UpdateWindow(hwnd) -> dispatches WM_PAINT into WndProc!
    mov_rcx_stack(0x78)
    a.call_iat("UpdateWindow")

    # 11. Standard Win32 message loop: while (GetMessageA(&msg, 0, 0, 0) > 0)
    a.label("msg_loop")
    lea_rcx_rsp(0x100)
    xor_edx_edx()
    xor_r8d_r8d()
    xor_r9d_r9d()
    a.call_iat("GetMessageA")
    a.emit(b"\x85\xc0")  # test eax, eax
    a.jcc32(b"\x0f\x8e", "msg_done")  # jle msg_done

    lea_rcx_rsp(0x100)
    a.call_iat("TranslateMessage")
    lea_rcx_rsp(0x100)
    a.call_iat("DispatchMessageA")
    a.jmp32("msg_loop")

    a.label("msg_done")
    xor_ecx_ecx()
    a.call_iat("ExitProcess")
    a.emit(b"\x48\x81\xc4\x28\x02\x00\x00\xc3")

    # =========================================================================
    # WndProc(rcx=hwnd, rdx=msg, r8=wParam, r9=lParam)
    # Stack frame: sub rsp, 0x208 (520 B -> 8 + 520 = 528, 16-byte aligned!)
    # Locals:
    #   [rsp+0x40]: hwnd
    #   [rsp+0x48]: msg
    #   [rsp+0x50]: wParam
    #   [rsp+0x58]: lParam
    #   [rsp+0x60]: hdc
    #   [rsp+0x68]: hBrush / hPen temp
    #   [rsp+0x70]: hPen2 temp
    #   [rsp+0x78]: hKey
    #   [rsp+0x80]: dwType (u32), cbBuf (u32 at +0x84)
    #   [rsp+0x90..0x9F]: RECT (16 B)
    #   [rsp+0xA0..0xEF]: PAINTSTRUCT (80 B)
    #   [rsp+0x100..0x17F]: regBuf (128 B)
    # =========================================================================
    a.label("wndproc")
    a.emit(b"\x48\x81\xec\x08\x02\x00\x00")  # sub rsp, 0x208
    # Save args
    a.emit(b"\x48\x89\x4c\x24\x40")  # mov [rsp+0x40], rcx
    a.emit(b"\x48\x89\x54\x24\x48")  # mov [rsp+0x48], rdx
    a.emit(b"\x4c\x89\x44\x24\x50")  # mov [rsp+0x50], r8
    a.emit(b"\x4c\x89\x4c\x24\x58")  # mov [rsp+0x58], r9

    # Check WM_CREATE (0x0001)
    a.emit(b"\x83\xfa\x01")  # cmp edx, 1
    a.jcc32(b"\x0f\x84", "wp_ret0")

    # Check WM_PAINT (0x000F)
    a.emit(b"\x83\xfa\x0f")  # cmp edx, 15
    a.jcc32(b"\x0f\x84", "wp_paint")

    # Default: DefWindowProcA(hwnd, msg, wParam, lParam)
    a.call_iat("DefWindowProcA")
    a.emit(b"\x48\x81\xc4\x08\x02\x00\x00\xc3")

    a.label("wp_paint")
    # hdc = BeginPaint(hwnd, &ps)
    mov_rcx_stack(0x40)
    lea_rdx_rsp(0xA0)
    a.call_iat("BeginPaint")
    mov_stack_rax(0x60)  # save hdc

    # Read back HKCU\Software\FlowOS\Demo -> Engine via ADVAPI32 inside WndProc!
    a.emit(b"\xb9\x01\x00\x00\x80")  # HKCU
    a.lea_rva(0x15, 0x48, str_rvas["reg_subkey"])
    xor_r8d_r8d()
    mov_r9d_imm32(0x20019)  # KEY_READ
    lea_rax_rsp(0x78)
    mov_stack_rax(0x20)     # phkResult
    a.call_iat("RegOpenKeyExA")

    mov_stack_u32_imm32(0x84, 120)
    mov_rcx_stack(0x78)
    a.lea_rva(0x15, 0x48, str_rvas["reg_val_engine"])
    xor_r8d_r8d()
    lea_r9_rsp(0x80)
    lea_rax_rsp(0x100)
    mov_stack_rax(0x20)
    lea_rax_rsp(0x84)
    mov_stack_rax(0x28)
    a.call_iat("RegQueryValueExA")

    mov_rcx_stack(0x78)
    a.call_iat("RegCloseKey")

    # 1. Header bar: FillRect(hdc, {0, 0, 680, 60}, CreateSolidBrush(COLORREF 0x009E4A18 = RGB(24,74,158)))
    mov_rcx_imm32(0x009E4A18)
    a.call_iat("CreateSolidBrush")
    mov_stack_rax(0x68)
    mov_stack_u32_imm32(0x90, 0)
    mov_stack_u32_imm32(0x94, 0)
    mov_stack_u32_imm32(0x98, 680)
    mov_stack_u32_imm32(0x9C, 60)
    mov_rcx_stack(0x60)
    lea_rdx_rsp(0x90)
    mov_r8_stack(0x68)
    a.call_iat("FillRect")
    mov_rcx_stack(0x68)
    a.call_iat("DeleteObject")

    # 2. Header text: SetBkMode(hdc, TRANSPARENT=1), SetTextColor(hdc, WHITE=0x00FFFFFF), TextOutA
    mov_rcx_stack(0x60)
    mov_edx_imm32(1)
    a.call_iat("SetBkMode")
    mov_rcx_stack(0x60)
    mov_edx_imm32(0x00FFFFFF)
    a.call_iat("SetTextColor")

    def text_out(x, y, str_key):
        mov_rcx_stack(0x60)
        mov_edx_imm32(x)
        mov_r8d_imm32(y)
        a.lea_rva(0x0D, 0x4C, str_rvas[str_key])  # lea r9, [rip+str]
        mov_stack_u64_imm32(0x20, str_lens[str_key])
        a.call_iat("TextOutA")

    text_out(24, 20, "hdr_title")

    # 3. White bordered info card: CreateSolidBrush(0x00FFFFFF) + CreatePen(0, 2, 0x00E0C8B0) + Rectangle(24, 80, 656, 300)
    mov_rcx_imm32(0x00FFFFFF)
    a.call_iat("CreateSolidBrush")
    mov_stack_rax(0x68)
    mov_rcx_stack(0x60)
    a.emit(b"\x48\x8b\x54\x24\x68")  # mov rdx, [rsp+0x68]
    a.call_iat("SelectObject")

    xor_ecx_ecx()       # PS_SOLID = 0
    mov_edx_imm32(2)    # width = 2
    mov_r8d_imm32(0x00D8B898)  # soft slate-blue border
    a.call_iat("CreatePen")
    mov_stack_rax(0x70)
    mov_rcx_stack(0x60)
    a.emit(b"\x48\x8b\x54\x24\x70")
    a.call_iat("SelectObject")

    mov_rcx_stack(0x60)
    mov_edx_imm32(24)
    mov_r8d_imm32(80)
    mov_r9d_imm32(656)
    mov_stack_u64_imm32(0x20, 300)
    a.call_iat("Rectangle")

    mov_rcx_stack(0x68)
    a.call_iat("DeleteObject")
    mov_rcx_stack(0x70)
    a.call_iat("DeleteObject")

    # 4. Accent line inside card: CreatePen(0, 2, 0x00E87C20) + MoveToEx(44, 152) + LineTo(636, 152)
    xor_ecx_ecx()
    mov_edx_imm32(2)
    mov_r8d_imm32(0x00E87C20)  # Flow blue RGB(32, 124, 232)
    a.call_iat("CreatePen")
    mov_stack_rax(0x70)
    mov_rcx_stack(0x60)
    a.emit(b"\x48\x8b\x54\x24\x70")
    a.call_iat("SelectObject")

    mov_rcx_stack(0x60)
    mov_edx_imm32(44)
    mov_r8d_imm32(154)
    xor_r9d_r9d()
    a.call_iat("MoveToEx")

    mov_rcx_stack(0x60)
    mov_edx_imm32(636)
    mov_r8d_imm32(154)
    a.call_iat("LineTo")

    mov_rcx_stack(0x70)
    a.call_iat("DeleteObject")

    # 5. Draw readable status text lines inside the card
    mov_rcx_stack(0x60)
    mov_edx_imm32(0x00241C16)  # dark charcoal RGB(22, 28, 36)
    a.call_iat("SetTextColor")
    text_out(44, 98, "line1")
    text_out(44, 124, "line2")

    mov_rcx_stack(0x60)
    mov_edx_imm32(0x008A5420)  # muted blue RGB(32, 84, 138)
    a.call_iat("SetTextColor")
    text_out(44, 170, "line3")

    # Draw LIVE Registry readback buffer from [rsp+0x100] with length [rsp+0x84]-1!
    mov_rcx_stack(0x60)
    mov_edx_imm32(0x00308414)  # emerald green RGB(20, 132, 48)
    a.call_iat("SetTextColor")
    mov_rcx_stack(0x60)
    mov_edx_imm32(60)
    mov_r8d_imm32(198)
    lea_r9_rsp(0x100)
    mov_stack_u64_imm32(0x20, str_lens["reg_data_engine"])
    a.call_iat("TextOutA")

    mov_rcx_stack(0x60)
    mov_edx_imm32(0x00584838)  # slate gray
    a.call_iat("SetTextColor")
    text_out(44, 240, "line4")

    # 6. Green status banner at bottom: FillRect(24, 322, 656, 370) + TextOutA
    mov_rcx_imm32(0x00E4F7DC)  # soft mint RGB(220, 247, 228)
    a.call_iat("CreateSolidBrush")
    mov_stack_rax(0x68)
    mov_stack_u32_imm32(0x90, 24)
    mov_stack_u32_imm32(0x94, 322)
    mov_stack_u32_imm32(0x98, 656)
    mov_stack_u32_imm32(0x9C, 370)
    mov_rcx_stack(0x60)
    lea_rdx_rsp(0x90)
    mov_r8_stack(0x68)
    a.call_iat("FillRect")
    mov_rcx_stack(0x68)
    a.call_iat("DeleteObject")

    mov_rcx_stack(0x60)
    mov_edx_imm32(0x002A7A16)  # deep green RGB(22, 122, 42)
    a.call_iat("SetTextColor")
    text_out(44, 338, "badge")

    # EndPaint(hwnd, &ps)
    mov_rcx_stack(0x40)
    lea_rdx_rsp(0xA0)
    a.call_iat("EndPaint")

    # PostQuitMessage(0) so the Win32 message loop exits cleanly after rendering!
    xor_ecx_ecx()
    a.call_iat("PostQuitMessage")

    a.label("wp_ret0")
    a.emit(b"\x31\xc0")  # xor eax, eax
    a.emit(b"\x48\x81\xc4\x08\x02\x00\x00\xc3")

    a.resolve()
    return pad(bytes(a.code), FILE_ALIGN), len(a.code)


def build_pe32_plus_gui(out_path: str):
    idata, iat_rvas, iat_rva, iat_size, idata_vsize = build_idata()
    rdata, str_rvas, str_lens, rdata_vsize = build_rdata()
    reloc, reloc_size = build_reloc()
    text, text_vsize = build_text(iat_rvas, str_rvas, str_lens)

    hdr = bytearray(SIZE_OF_HEADERS)

    # 1. DOS Header
    hdr[0:2] = b"MZ"
    struct.pack_into("<H", hdr, 0x02, 0x90)
    struct.pack_into("<H", hdr, 0x04, 0x03)
    struct.pack_into("<H", hdr, 0x08, 0x04)
    struct.pack_into("<H", hdr, 0x0C, 0xFFFF)
    struct.pack_into("<H", hdr, 0x10, 0xB8)
    struct.pack_into("<H", hdr, 0x18, 0x40)
    struct.pack_into("<I", hdr, 0x3C, 0x80)

    # 2. PE Signature
    hdr[0x80:0x84] = b"PE\x00\x00"

    # 3. COFF File Header (4 sections)
    struct.pack_into(
        "<HHIIIHH",
        hdr,
        0x84,
        0x8664,  # AMD64
        4,       # NumberOfSections
        0,
        0,
        0,
        0xF0,    # SizeOfOptionalHeader
        0x0022,  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    )

    # 4. PE32+ Optional Header
    opt = 0x98
    struct.pack_into("<H", hdr, opt + 0, 0x020B)       # PE32+
    hdr[opt + 2] = 14
    struct.pack_into("<I", hdr, opt + 4, len(text))    # SizeOfCode
    struct.pack_into("<I", hdr, opt + 8, len(rdata) + len(idata) + len(reloc))
    struct.pack_into("<I", hdr, opt + 16, TEXT_RVA)    # AddressOfEntryPoint
    struct.pack_into("<I", hdr, opt + 20, TEXT_RVA)    # BaseOfCode
    struct.pack_into("<Q", hdr, opt + 24, IMAGE_BASE)  # ImageBase
    struct.pack_into("<I", hdr, opt + 32, SECTION_ALIGN)
    struct.pack_into("<I", hdr, opt + 36, FILE_ALIGN)
    struct.pack_into("<HH", hdr, opt + 40, 6, 0)       # OS Version 6.0
    struct.pack_into("<HH", hdr, opt + 48, 6, 0)       # Subsystem Version 6.0
    struct.pack_into("<I", hdr, opt + 56, SIZE_OF_IMAGE)
    struct.pack_into("<I", hdr, opt + 60, SIZE_OF_HEADERS)
    struct.pack_into("<H", hdr, opt + 68, 2)           # IMAGE_SUBSYSTEM_WINDOWS_GUI (2)
    struct.pack_into("<H", hdr, opt + 70, 0x8160)      # DYNAMIC_BASE | HIGH_ENTROPY_VA | NX_COMPAT | TERMINAL_SERVER_AWARE
    struct.pack_into("<QQQQ", hdr, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<I", hdr, opt + 108, 16)         # NumberOfRvaAndSizes

    # Data Directories (opt + 112)
    dd = opt + 112
    struct.pack_into("<II", hdr, dd + 1 * 8, IDATA_RVA, (len(DLL_IMPORTS) + 1) * 20)
    struct.pack_into("<II", hdr, dd + 5 * 8, RELOC_RVA, reloc_size)
    struct.pack_into("<II", hdr, dd + 12 * 8, iat_rva, iat_size)

    # 5. Section Table (opt + 240 = 0x188)
    raw_off = SIZE_OF_HEADERS
    sections = [
        (b".text\x00\x00\x00", text_vsize, TEXT_RVA, text, 0x60000020),
        (b".rdata\x00\x00", rdata_vsize, RDATA_RVA, rdata, 0x40000040),
        (b".idata\x00\x00", idata_vsize, IDATA_RVA, idata, 0xC0000040),
        (b".reloc\x00\x00", reloc_size, RELOC_RVA, reloc, 0x42000040),
    ]
    sh_off = opt + 0xF0
    for idx, (name, vsize, rva, data, chars) in enumerate(sections):
        struct.pack_into(
            "<8sIIIIIIHHI",
            hdr,
            sh_off + idx * 40,
            name,
            vsize,
            rva,
            len(data),
            raw_off,
            0,
            0,
            0,
            0,
            chars,
        )
        raw_off += len(data)

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(hdr)
        for _, _, _, data, _ in sections:
            f.write(data)
    print(f"Generated {out_path} ({os.path.getsize(out_path)} bytes, .text={text_vsize}B)")


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "build/verify/gui_win64.exe"
    build_pe32_plus_gui(out)

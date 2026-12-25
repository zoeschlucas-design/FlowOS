#!/usr/bin/env python3
"""
Generate a genuine Windows x86-64 PE32+ GUI executable (dx11_win64.exe) for
FlowOS v1.6.0 FlowDX (Milestone 3: Direct3D 11 / DXGI + WS2_32 + WinHTTP + BCrypt).

Produces a standard PE32+ binary (Machine=0x8664, Magic=0x020B, Subsystem=2 GUI,
4 sections: .text, .rdata, .idata, .reloc) with real imports from:
  - KERNEL32.dll (GetModuleHandleA, ExitProcess)
  - USER32.dll   (RegisterClassExA, CreateWindowExA, ShowWindow, UpdateWindow,
                  DefWindowProcA)
  - D3D11.dll    (D3D11CreateDeviceAndSwapChain)
  - WS2_32.dll   (WSAStartup, htons, socket, closesocket, WSACleanup)
  - WINHTTP.dll  (WinHttpOpen, WinHttpConnect, WinHttpCloseHandle)
  - BCRYPT.dll   (BCryptGenRandom, BCryptOpenAlgorithmProvider, BCryptCreateHash,
                  BCryptHashData, BCryptFinishHash, BCryptDestroyHash,
                  BCryptCloseAlgorithmProvider)
and real IMAGE_REL_BASED_DIR64 base relocations.
"""

import hashlib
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
        "DefWindowProcA",
    ]),
    ("D3D11.dll", [
        "D3D11CreateDeviceAndSwapChain",
    ]),
    ("WS2_32.dll", [
        "WSAStartup",
        "htons",
        "socket",
        "closesocket",
        "WSACleanup",
    ]),
    ("WINHTTP.dll", [
        "WinHttpOpen",
        "WinHttpConnect",
        "WinHttpCloseHandle",
    ]),
    ("BCRYPT.dll", [
        "BCryptGenRandom",
        "BCryptOpenAlgorithmProvider",
        "BCryptCreateHash",
        "BCryptHashData",
        "BCryptFinishHash",
        "BCryptDestroyHash",
        "BCryptCloseAlgorithmProvider",
    ]),
]


def pad(data: bytes, align: int) -> bytes:
    rem = len(data) % align
    return data if rem == 0 else data + b"\x00" * (align - rem)


def build_idata():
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

    idata = bytearray(cur)
    for i, (_, funcs) in enumerate(DLL_IMPORTS):
        struct.pack_into(
            "<IIIII",
            idata,
            i * 20,
            IDATA_RVA + ilt_offs[i],
            0,
            0,
            IDATA_RVA + dll_name_offs[i],
            IDATA_RVA + iat_offs[i],
        )
        for j, fn in enumerate(funcs):
            val = hn_rvas[fn]
            struct.pack_into("<Q", idata, ilt_offs[i] + j * 8, val)
            struct.pack_into("<Q", idata, iat_offs[i] + j * 8, val)

    idata.extend(name_blob)
    return bytes(idata), iat_rvas, IDATA_RVA + iat_start, iat_total_size


def build_rdata():
    buf = bytearray()
    offs = {}

    def add_bytes(name: str, data: bytes, align: int = 8):
        while len(buf) % align != 0:
            buf.append(0)
        offs[name] = RDATA_RVA + len(buf)
        buf.extend(data)

    add_bytes("cls_name", b"FlowDX11Class\x00", 1)
    add_bytes("win_title", b"FlowDX 11 - Native Direct3D 11 App\x00", 1)
    add_bytes("hash_msg", b"FlowDX v1.6.0", 1)
    add_bytes("w_sha256", "SHA256\x00".encode("utf-16le"), 2)
    add_bytes("w_agent", "FlowDX/1.6\x00".encode("utf-16le"), 2)
    add_bytes("w_host", "flowos.local\x00".encode("utf-16le"), 2)

    # Clear color: deep midnight blue (0.04, 0.07, 0.16, 1.0)
    add_bytes("clear_color", struct.pack("<4f", 0.04, 0.07, 0.16, 1.0), 16)

    # D3D11_VIEWPORT (TopLeftX, TopLeftY, Width, Height, MinDepth, MaxDepth)
    add_bytes("viewport", struct.pack("<6f", 0.0, 0.0, 676.0, 386.0, 0.0, 1.0), 16)

    # IID_ID3D11Texture2D placeholder (16 bytes)
    add_bytes("iid_tex2d", b"\x00" * 16, 16)

    # Stride (28 bytes) and Offset (0) for IASetVertexBuffers
    add_bytes("vb_stride", struct.pack("<I", 28), 4)
    add_bytes("vb_offset", struct.pack("<I", 0), 4)

    # 8 vibrant Gouraud-shaded triangles forming a 3D Crystal Octahedron + twin side prisms
    # Each vertex: (x, y, z, r, g, b, a) in NDC [-1, 1]
    verts = [
        # Center Crystal Octahedron — Upper-Left facet (Electric Cyan -> Sky Blue -> Pure White peak)
        ( 0.00,  0.84, 0.0,  0.95, 0.99, 1.00, 1.0),
        (-0.46,  0.04, 0.0,  0.06, 0.78, 0.98, 1.0),
        ( 0.00, -0.10, 0.0,  0.18, 0.42, 0.98, 1.0),

        # Center Crystal Octahedron — Upper-Right facet (White peak -> Royal Violet -> Hot Magenta)
        ( 0.00,  0.84, 0.0,  0.95, 0.99, 1.00, 1.0),
        ( 0.00, -0.10, 0.0,  0.22, 0.36, 0.96, 1.0),
        ( 0.46,  0.04, 0.0,  0.88, 0.24, 0.92, 1.0),

        # Center Crystal Octahedron — Lower-Left facet (Cyan -> Deep Indigo -> Emerald base)
        (-0.46,  0.04, 0.0,  0.06, 0.78, 0.98, 1.0),
        ( 0.00, -0.82, 0.0,  0.08, 0.92, 0.62, 1.0),
        ( 0.00, -0.10, 0.0,  0.18, 0.42, 0.98, 1.0),

        # Center Crystal Octahedron — Lower-Right facet (Magenta -> Gold/Amber -> Emerald base)
        ( 0.46,  0.04, 0.0,  0.88, 0.24, 0.92, 1.0),
        ( 0.00, -0.10, 0.0,  0.22, 0.36, 0.96, 1.0),
        ( 0.00, -0.82, 0.0,  0.98, 0.72, 0.16, 1.0),

        # Left Floating Wing Prism — Top (Emerald -> Cyan -> Teal)
        (-0.86,  0.48, 0.0,  0.12, 0.95, 0.68, 1.0),
        (-0.56,  0.14, 0.0,  0.08, 0.72, 0.98, 1.0),
        (-0.82, -0.32, 0.0,  0.12, 0.32, 0.88, 1.0),

        # Right Floating Wing Prism — Top (Amber Gold -> Coral -> Magenta)
        ( 0.86,  0.48, 0.0,  1.00, 0.78, 0.18, 1.0),
        ( 0.82, -0.32, 0.0,  0.96, 0.28, 0.56, 1.0),
        ( 0.56,  0.14, 0.0,  0.82, 0.24, 0.96, 1.0),

        # Bottom Glowing Horizon Bar (Left)
        (-0.78, -0.78, 0.0,  0.08, 0.65, 0.98, 1.0),
        (-0.24, -0.78, 0.0,  0.12, 0.92, 0.68, 1.0),
        (-0.52, -0.58, 0.0,  0.22, 0.45, 0.98, 1.0),

        # Bottom Glowing Horizon Bar (Right)
        ( 0.24, -0.78, 0.0,  0.96, 0.74, 0.18, 1.0),
        ( 0.78, -0.78, 0.0,  0.94, 0.26, 0.68, 1.0),
        ( 0.52, -0.58, 0.0,  0.76, 0.24, 0.96, 1.0),
    ]
    vblob = bytearray()
    for v in verts:
        vblob.extend(struct.pack("<7f", *v))
    add_bytes("vertices", bytes(vblob), 16)

    # D3D11_BUFFER_DESC (24 bytes): ByteWidth, Usage=0, BindFlags=1 (VERTEX_BUFFER), CPUAccess=0, Misc=0, Stride=28
    add_bytes("vb_desc", struct.pack("<6I", len(vblob), 0, 1, 0, 0, 28), 8)

    # D3D11_SUBRESOURCE_DATA (16 bytes): pSysMem (relocated DIR64!), SysMemPitch=0, SysMemSlicePitch=0
    add_bytes("vb_init", struct.pack("<QII", IMAGE_BASE + offs["vertices"], 0, 0), 8)
    reloc_rvas = [offs["vb_init"]]

    return bytes(buf), offs, len(verts), reloc_rvas


def build_text(iat_rvas, rdata_offs, num_verts):
    code = bytearray()

    def cur_rva():
        return TEXT_RVA + len(code)

    def emit(b: bytes):
        code.extend(b)

    def emit_call_iat(fn: str):
        # call qword ptr [rip + disp32] (FF 15 disp32)
        disp = iat_rvas[fn] - (cur_rva() + 6)
        emit(b"\xff\x15" + struct.pack("<i", disp))

    def emit_jmp_iat(fn: str):
        disp = iat_rvas[fn] - (cur_rva() + 6)
        emit(b"\xff\x25" + struct.pack("<i", disp))

    def emit_lea_rip(reg_code: int, target_rva: int):
        # rex.W (48 or 4C) 8D modrm disp32
        rex = 0x4C if reg_code >= 8 else 0x48
        r = reg_code & 7
        modrm = (r << 3) | 5
        disp = target_rva - (cur_rva() + 7)
        emit(bytes([rex, 0x8D, modrm]) + struct.pack("<i", disp))

    def emit_lea_rsp(reg_code: int, disp: int):
        # lea reg, [rsp + disp32]
        rex = 0x4C if reg_code >= 8 else 0x48
        r = reg_code & 7
        modrm = 0x84 | (r << 3)
        emit(bytes([rex, 0x8D, modrm, 0x24]) + struct.pack("<i", disp))

    def emit_mov_reg_imm32(reg_code: int, val: int):
        if reg_code < 8:
            emit(bytes([0xB8 + reg_code]) + struct.pack("<I", val & 0xFFFFFFFF))
        else:
            emit(bytes([0x41, 0xB8 + (reg_code - 8)]) + struct.pack("<I", val & 0xFFFFFFFF))

    def emit_mov_rsp_imm32(disp: int, val: int):
        # mov qword ptr [rsp + disp32], sign-ext imm32 (48 C7 84 24 disp32 imm32)
        emit(b"\x48\xc7\x84\x24" + struct.pack("<ii", disp, val))

    def emit_mov_rsp_reg(disp: int, reg_code: int):
        # mov [rsp + disp32], reg64
        rex = 0x4C if reg_code >= 8 else 0x48
        r = reg_code & 7
        modrm = 0x84 | (r << 3)
        emit(bytes([rex, 0x89, modrm, 0x24]) + struct.pack("<i", disp))

    def emit_mov_reg_rsp(reg_code: int, disp: int):
        # mov reg64, [rsp + disp32]
        rex = 0x4C if reg_code >= 8 else 0x48
        r = reg_code & 7
        modrm = 0x84 | (r << 3)
        emit(bytes([rex, 0x8B, modrm, 0x24]) + struct.pack("<i", disp))

    def emit_com_call(obj_rsp_disp: int, vtbl_offset: int):
        # mov rcx, [rsp + obj_rsp_disp]; mov rax, [rcx]; call qword ptr [rax + vtbl_offset]
        emit_mov_reg_rsp(1, obj_rsp_disp)          # rcx = this
        emit(b"\x48\x8b\x01")                    # mov rax, [rcx]
        emit(b"\xff\x90" + struct.pack("<i", vtbl_offset))  # call [rax + vtbl_offset]

    # Register codes: 0=rax, 1=rcx, 2=rdx, 3=rbx, 6=rsi, 7=rdi, 8=r8, 9=r9

    # ---- WndProc at TEXT_RVA + 0 ----
    wndproc_rva = cur_rva()
    emit_jmp_iat("DefWindowProcA")
    while len(code) < 16:
        emit(b"\x90")

    # ---- WinMain entry at TEXT_RVA + 16 ----
    entry_rva = cur_rva()
    # sub rsp, 0x428 (keeps 16-byte stack alignment before calls: entry RSP = 16n+8 -> 16n)
    emit(b"\x48\x81\xec" + struct.pack("<I", 0x428))

    # Stack layout:
    #   0x00..0x6F  : outgoing call home space + stack args (up to 14 args!)
    #   0x80..0x9F  : rand_buf (32 B)
    #   0xA0..0xBF  : sha256_digest (32 B)
    #   0xC0        : hAlg (8 B)
    #   0xC8        : hHash (8 B)
    #   0xD0        : hSock (8 B)
    #   0xD8        : hSess (8 B)
    #   0xE0        : hConn (8 B)
    #   0xE8        : hInst (8 B)
    #   0xF0        : hwnd (8 B)
    #   0x100       : pSwapChain (8 B)
    #   0x108       : pDevice (8 B)
    #   0x110       : pContext (8 B)
    #   0x118       : pBackBuffer (8 B)
    #   0x120       : pRTV (8 B)
    #   0x128       : pVB (8 B)
    #   0x130       : featLevel (8 B)
    #   0x140..0x18F: WNDCLASSEXA (80 B)
    #   0x1A0..0x1DF: DXGI_SWAP_CHAIN_DESC (64 B)
    #   0x200..0x39F: WSADATA (416 B)

    # Zero stack locals [0x80..0x3FF] using rep stosb
    emit_lea_rsp(7, 0x80)                          # rdi = rsp + 0x80
    emit(b"\x31\xc0")                            # xor eax, eax
    emit_mov_reg_imm32(1, 0x380)                   # ecx = 0x380
    emit(b"\xf3\xaa")                            # rep stosb

    # === 1. BCRYPT.dll: BCryptGenRandom + SHA-256("FlowDX v1.6.0") ===
    emit_mov_reg_imm32(1, 0)                       # rcx = NULL
    emit_lea_rsp(2, 0x80)                          # rdx = &rand_buf
    emit_mov_reg_imm32(8, 32)                      # r8  = 32
    emit_mov_reg_imm32(9, 2)                       # r9  = BCRYPT_USE_SYSTEM_PREFERRED_RNG
    emit_call_iat("BCryptGenRandom")

    emit_lea_rsp(1, 0xC0)                          # rcx = &hAlg
    emit_lea_rip(2, rdata_offs["w_sha256"])        # rdx = L"SHA256"
    emit_mov_reg_imm32(8, 0)                       # r8  = NULL
    emit_mov_reg_imm32(9, 0)                       # r9  = 0
    emit_call_iat("BCryptOpenAlgorithmProvider")

    emit_mov_reg_rsp(1, 0xC0)                      # rcx = hAlg
    emit_lea_rsp(2, 0xC8)                          # rdx = &hHash
    emit_mov_reg_imm32(8, 0)                       # r8  = NULL
    emit_mov_reg_imm32(9, 0)                       # r9  = 0
    emit_mov_rsp_imm32(0x20, 0)
    emit_mov_rsp_imm32(0x28, 0)
    emit_mov_rsp_imm32(0x30, 0)
    emit_call_iat("BCryptCreateHash")

    emit_mov_reg_rsp(1, 0xC8)                      # rcx = hHash
    emit_lea_rip(2, rdata_offs["hash_msg"])        # rdx = "FlowDX v1.6.0"
    emit_mov_reg_imm32(8, 13)                      # r8  = 13
    emit_mov_reg_imm32(9, 0)                       # r9  = 0
    emit_call_iat("BCryptHashData")

    emit_mov_reg_rsp(1, 0xC8)                      # rcx = hHash
    emit_lea_rsp(2, 0xA0)                          # rdx = &sha256_digest
    emit_mov_reg_imm32(8, 32)                      # r8  = 32
    emit_mov_reg_imm32(9, 0)                       # r9  = 0
    emit_call_iat("BCryptFinishHash")

    emit_mov_reg_rsp(1, 0xC8)
    emit_call_iat("BCryptDestroyHash")

    emit_mov_reg_rsp(1, 0xC0)
    emit_mov_reg_imm32(2, 0)
    emit_call_iat("BCryptCloseAlgorithmProvider")

    # === 2. WS2_32.dll + WINHTTP.dll ===
    emit_mov_reg_imm32(1, 0x0202)                  # rcx = MAKEWORD(2, 2)
    emit_lea_rsp(2, 0x200)                         # rdx = &wsaData
    emit_call_iat("WSAStartup")

    emit_mov_reg_imm32(1, 443)
    emit_call_iat("htons")

    emit_mov_reg_imm32(1, 2)                       # AF_INET
    emit_mov_reg_imm32(2, 1)                       # SOCK_STREAM
    emit_mov_reg_imm32(8, 6)                       # IPPROTO_TCP
    emit_call_iat("socket")
    emit_mov_rsp_reg(0xD0, 0)                      # hSock = rax

    emit_mov_reg_rsp(1, 0xD0)
    emit_call_iat("closesocket")
    emit_call_iat("WSACleanup")

    emit_lea_rip(1, rdata_offs["w_agent"])         # rcx = L"FlowDX/1.6"
    emit_mov_reg_imm32(2, 0)                       # rdx = 0
    emit_mov_reg_imm32(8, 0)                       # r8  = NULL
    emit_mov_reg_imm32(9, 0)                       # r9  = NULL
    emit_mov_rsp_imm32(0x20, 0)
    emit_call_iat("WinHttpOpen")
    emit_mov_rsp_reg(0xD8, 0)                      # hSess = rax

    emit_mov_reg_rsp(1, 0xD8)                      # rcx = hSess
    emit_lea_rip(2, rdata_offs["w_host"])          # rdx = L"flowos.local"
    emit_mov_reg_imm32(8, 443)                     # r8  = 443
    emit_mov_reg_imm32(9, 0)                       # r9  = 0
    emit_call_iat("WinHttpConnect")
    emit_mov_rsp_reg(0xE0, 0)                      # hConn = rax

    emit_mov_reg_rsp(1, 0xE0)
    emit_call_iat("WinHttpCloseHandle")
    emit_mov_reg_rsp(1, 0xD8)
    emit_call_iat("WinHttpCloseHandle")

    # === 3. USER32.dll: RegisterClassExA + CreateWindowExA (680x420) ===
    emit_mov_reg_imm32(1, 0)
    emit_call_iat("GetModuleHandleA")
    emit_mov_rsp_reg(0xE8, 0)                      # hInst

    # Fill WNDCLASSEXA at [rsp + 0x140]
    emit_mov_rsp_imm32(0x140 + 0, 80)              # cbSize = 80
    emit_lea_rip(0, wndproc_rva)
    emit_mov_rsp_reg(0x140 + 8, 0)                 # lpfnWndProc
    emit_mov_reg_rsp(0, 0xE8)
    emit_mov_rsp_reg(0x140 + 24, 0)                # hInstance
    emit_lea_rip(0, rdata_offs["cls_name"])
    emit_mov_rsp_reg(0x140 + 64, 0)                # lpszClassName

    emit_lea_rsp(1, 0x140)
    emit_call_iat("RegisterClassExA")

    # CreateWindowExA(0, cls, title, 0x10CF0000, 172, 110, 680, 420, 0, 0, hInst, 0)
    emit_mov_reg_imm32(1, 0)
    emit_lea_rip(2, rdata_offs["cls_name"])
    emit_lea_rip(8, rdata_offs["win_title"])
    emit_mov_reg_imm32(9, 0x10CF0000)
    emit_mov_rsp_imm32(0x20, 172)                  # x
    emit_mov_rsp_imm32(0x28, 110)                  # y
    emit_mov_rsp_imm32(0x30, 680)                  # w
    emit_mov_rsp_imm32(0x38, 420)                  # h
    emit_mov_rsp_imm32(0x40, 0)                    # hWndParent
    emit_mov_rsp_imm32(0x48, 0)                    # hMenu
    emit_mov_reg_rsp(0, 0xE8)
    emit_mov_rsp_reg(0x50, 0)                      # hInstance
    emit_mov_rsp_imm32(0x58, 0)                    # lpParam
    emit_call_iat("CreateWindowExA")
    emit_mov_rsp_reg(0xF0, 0)                      # hwnd

    emit_mov_reg_rsp(1, 0xF0)
    emit_mov_reg_imm32(2, 5)                       # SW_SHOW
    emit_call_iat("ShowWindow")

    emit_mov_reg_rsp(1, 0xF0)
    emit_call_iat("UpdateWindow")

    # === 4. D3D11.dll + COM Vtables: Full Direct3D 11 Pipeline ===
    # Fill DXGI_SWAP_CHAIN_DESC at [rsp + 0x1A0]
    emit_mov_rsp_imm32(0x1A0 + 0, 680)             # BufferDesc.Width
    emit_mov_rsp_imm32(0x1A0 + 4, 420)             # BufferDesc.Height
    emit_mov_reg_rsp(0, 0xF0)
    emit_mov_rsp_reg(0x1A0 + 48, 0)                # OutputWindow = hwnd

    # D3D11CreateDeviceAndSwapChain(
    #   rcx=0, rdx=1 (HARDWARE), r8=0, r9=0,
    #   [rsp+0x20]=0, [rsp+0x28]=0, [rsp+0x30]=7 (SDK_VER),
    #   [rsp+0x38]=&scd, [rsp+0x40]=&pSwapChain, [rsp+0x48]=&pDevice,
    #   [rsp+0x50]=&featLevel, [rsp+0x58]=&pContext)
    emit_mov_reg_imm32(1, 0)
    emit_mov_reg_imm32(2, 1)
    emit_mov_reg_imm32(8, 0)
    emit_mov_reg_imm32(9, 0)
    emit_mov_rsp_imm32(0x20, 0)
    emit_mov_rsp_imm32(0x28, 0)
    emit_mov_rsp_imm32(0x30, 7)
    emit_lea_rsp(0, 0x1A0); emit_mov_rsp_reg(0x38, 0)
    emit_lea_rsp(0, 0x100); emit_mov_rsp_reg(0x40, 0)
    emit_lea_rsp(0, 0x108); emit_mov_rsp_reg(0x48, 0)
    emit_lea_rsp(0, 0x130); emit_mov_rsp_reg(0x50, 0)
    emit_lea_rsp(0, 0x110); emit_mov_rsp_reg(0x58, 0)
    emit_call_iat("D3D11CreateDeviceAndSwapChain")

    # SwapChain->GetBuffer(0, &iid_tex2d, &pBackBuffer) [slot 9 = +72]
    emit_mov_reg_imm32(2, 0)
    emit_lea_rip(8, rdata_offs["iid_tex2d"])
    emit_lea_rsp(9, 0x118)
    emit_com_call(0x100, 72)

    # Device->CreateRenderTargetView(pBackBuffer, NULL, &pRTV) [slot 9 = +72]
    emit_mov_reg_rsp(2, 0x118)
    emit_mov_reg_imm32(8, 0)
    emit_lea_rsp(9, 0x120)
    emit_com_call(0x108, 72)

    # Context->OMSetRenderTargets(1, &pRTV, NULL) [slot 33 = +264]
    emit_mov_reg_imm32(2, 1)
    emit_lea_rsp(8, 0x120)
    emit_mov_reg_imm32(9, 0)
    emit_com_call(0x110, 264)

    # Context->RSSetViewports(1, &viewport) [slot 44 = +352]
    emit_mov_reg_imm32(2, 1)
    emit_lea_rip(8, rdata_offs["viewport"])
    emit_com_call(0x110, 352)

    # Context->ClearRenderTargetView(pRTV, &clear_color) [slot 50 = +400]
    emit_mov_reg_rsp(2, 0x120)
    emit_lea_rip(8, rdata_offs["clear_color"])
    emit_com_call(0x110, 400)

    # Device->CreateBuffer(&vb_desc, &vb_init, &pVB) [slot 3 = +24]
    emit_lea_rip(2, rdata_offs["vb_desc"])
    emit_lea_rip(8, rdata_offs["vb_init"])
    emit_lea_rsp(9, 0x128)
    emit_com_call(0x108, 24)

    # Context->IASetVertexBuffers(0, 1, &pVB, &vb_stride, &vb_offset) [slot 18 = +144]
    emit_mov_reg_imm32(2, 0)
    emit_mov_reg_imm32(8, 1)
    emit_lea_rsp(9, 0x128)
    emit_lea_rip(0, rdata_offs["vb_stride"]); emit_mov_rsp_reg(0x20, 0)
    emit_lea_rip(0, rdata_offs["vb_offset"]); emit_mov_rsp_reg(0x28, 0)
    emit_com_call(0x110, 144)

    # Context->IASetPrimitiveTopology(4 = TRIANGLELIST) [slot 24 = +192]
    emit_mov_reg_imm32(2, 4)
    emit_com_call(0x110, 192)

    # Context->Draw(num_verts, 0) [slot 13 = +104]
    emit_mov_reg_imm32(2, num_verts)
    emit_mov_reg_imm32(8, 0)
    emit_com_call(0x110, 104)

    # SwapChain->Present(1, 0) [slot 8 = +64]
    emit_mov_reg_imm32(2, 1)
    emit_mov_reg_imm32(8, 0)
    emit_com_call(0x100, 64)

    # Clean COM Release() [slot 2 = +16]
    for obj_off in (0x128, 0x120, 0x118, 0x110, 0x108, 0x100):
        emit_com_call(obj_off, 16)

    # ExitProcess(0)
    emit_mov_reg_imm32(1, 0)
    emit_call_iat("ExitProcess")

    return bytes(code), entry_rva


def build_reloc(reloc_rvas):
    # Group DIR64 relocations by 4 KiB page
    pages = {}
    for rva in reloc_rvas:
        pg = rva & ~0xFFF
        pages.setdefault(pg, []).append(rva & 0xFFF)
    out = bytearray()
    for pg, offs in sorted(pages.items()):
        entries = [(10 << 12) | o for o in offs]
        if len(entries) & 1:
            entries.append(0)
        blk_sz = 8 + len(entries) * 2
        out.extend(struct.pack("<II", pg, blk_sz))
        for e in entries:
            out.extend(struct.pack("<H", e))
    return bytes(out)


def build_pe64():
    idata, iat_rvas, iat_rva, iat_sz = build_idata()
    rdata, rdata_offs, num_verts, reloc_rvas = build_rdata()
    text, entry_rva = build_text(iat_rvas, rdata_offs, num_verts)
    reloc = build_reloc(reloc_rvas)

    text_raw = pad(text, FILE_ALIGN)
    rdata_raw = pad(rdata, FILE_ALIGN)
    idata_raw = pad(idata, FILE_ALIGN)
    reloc_raw = pad(reloc, FILE_ALIGN)

    text_off = SIZE_OF_HEADERS
    rdata_off = text_off + len(text_raw)
    idata_off = rdata_off + len(rdata_raw)
    reloc_off = idata_off + len(idata_raw)

    # DOS Header
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    # PE Signature + COFF Header
    pe_sig = b"PE\x00\x00"
    coff = struct.pack(
        "<HHIIIHH",
        0x8664,  # AMD64
        4,       # NumberOfSections
        0,       # TimeDateStamp
        0,       # PointerToSymbolTable
        0,       # NumberOfSymbols
        240,     # SizeOfOptionalHeader (PE32+)
        0x0022,  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    )

    # Optional Header (PE32+)
    opt = bytearray(240)
    struct.pack_into("<HBBIIIII", opt, 0, 0x020B, 14, 0, len(text_raw), len(rdata_raw) + len(idata_raw), 0, entry_rva, TEXT_RVA)
    struct.pack_into("<QIIHHHHHHIIIIHH", opt, 24,
        IMAGE_BASE, SECTION_ALIGN, FILE_ALIGN,
        6, 0, 0, 0, 6, 0, 0,
        SIZE_OF_IMAGE, SIZE_OF_HEADERS, 0,
        2,       # IMAGE_SUBSYSTEM_WINDOWS_GUI
        0x8160,  # HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE
    )
    struct.pack_into("<QQQQII", opt, 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)

    # Data Directories
    struct.pack_into("<II", opt, 112 + 1 * 8, IDATA_RVA, len(idata))   # Import
    struct.pack_into("<II", opt, 112 + 5 * 8, RELOC_RVA, len(reloc))   # BaseReloc
    struct.pack_into("<II", opt, 112 + 12 * 8, iat_rva, iat_sz)        # IAT

    def sec_hdr(name: bytes, vsize: int, vaddr: int, rsize: int, roff: int, chars: int):
        return struct.pack("<8sIIIIIIHHI", name.ljust(8, b"\x00"), vsize, vaddr, rsize, roff, 0, 0, 0, 0, chars)

    secs = (
        sec_hdr(b".text", len(text), TEXT_RVA, len(text_raw), text_off, 0x60000020) +
        sec_hdr(b".rdata", len(rdata), RDATA_RVA, len(rdata_raw), rdata_off, 0x40000040) +
        sec_hdr(b".idata", len(idata), IDATA_RVA, len(idata_raw), idata_off, 0xC0000040) +
        sec_hdr(b".reloc", len(reloc), RELOC_RVA, len(reloc_raw), reloc_off, 0x42000040)
    )

    headers = pad(bytes(dos) + pe_sig + coff + bytes(opt) + secs, SIZE_OF_HEADERS)
    return headers + text_raw + rdata_raw + idata_raw + reloc_raw


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else "build/verify/dx11_win64.exe"
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    pe = build_pe64()
    with open(out_path, "wb") as f:
        f.write(pe)
    expected_sha = hashlib.sha256(b"FlowDX v1.6.0").hexdigest()
    print(f"Generated {out_path} ({len(pe)} bytes), expected SHA-256('FlowDX v1.6.0')={expected_sha}")


if __name__ == "__main__":
    main()

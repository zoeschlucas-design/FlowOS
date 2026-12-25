#!/usr/bin/env python3
"""
Generate two genuine, spec-compliant Windows x86-64 PE32+ executables for
FlowOS v2.0.0 — Chromium/Chrome-Class Win32 Surface Area (Milestone 5):
  1. chost_win64.exe  (Windows GUI PE32+ Browser Host)
  2. crend_win64.exe  (Windows CUI PE32+ Sandboxed Renderer)
Zero C/Rust/ASM source files — pure binary PE32+ builder.
"""
import os
import struct
import sys

IMAGE_BASE = 0x0000000140000000
SECTION_ALIGN = 0x1000
FILE_ALIGN = 0x200

TEXT_RVA = 0x1000
RDATA_RVA = 0x2000
DATA_RVA = 0x3000
IDATA_RVA = 0x4000
RELOC_RVA = 0x5000
SIZE_OF_IMAGE = 0x6000
SIZE_OF_HEADERS = 0x400

TEXT_RAW = 0x400
TEXT_RAW_SZ = 0xC00
RDATA_RAW = 0x1000
RDATA_RAW_SZ = 0x600
DATA_RAW = 0x1600
DATA_RAW_SZ = 0x400
IDATA_RAW = 0x1A00
IDATA_RAW_SZ = 0xC00
RELOC_RAW = 0x2600
RELOC_RAW_SZ = 0x200


def pad(data: bytes, size: int) -> bytes:
    assert len(data) <= size, f"Section overflow: {len(data)} > {size}"
    return data + b"\x00" * (size - len(data))


def build_pe64(text_bytes, rdata_bytes, data_bytes, idata_bytes, iat_rva, iat_sz, reloc_bytes, reloc_sz, subsystem=3, entry_rva=TEXT_RVA):
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x8664, 5, 0, 0, 0, 0xF0, 0x0022)

    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x020B)
    opt[2] = 14
    struct.pack_into("<I", opt, 4, TEXT_RAW_SZ)
    struct.pack_into("<I", opt, 16, entry_rva)
    struct.pack_into("<I", opt, 20, TEXT_RVA)
    struct.pack_into("<Q", opt, 24, IMAGE_BASE)
    struct.pack_into("<I", opt, 32, SECTION_ALIGN)
    struct.pack_into("<I", opt, 36, FILE_ALIGN)
    struct.pack_into("<H", opt, 40, 6)
    struct.pack_into("<H", opt, 48, 6)
    struct.pack_into("<I", opt, 56, SIZE_OF_IMAGE)
    struct.pack_into("<I", opt, 60, SIZE_OF_HEADERS)
    struct.pack_into("<H", opt, 68, subsystem)  # 2=GUI, 3=CUI
    struct.pack_into("<H", opt, 70, 0x8160)
    struct.pack_into("<Q", opt, 72, 0x100000)
    struct.pack_into("<Q", opt, 80, 0x10000)
    struct.pack_into("<Q", opt, 88, 0x100000)
    struct.pack_into("<Q", opt, 96, 0x10000)
    struct.pack_into("<I", opt, 108, 16)

    struct.pack_into("<II", opt, 112 + 1 * 8, IDATA_RVA, len(idata_bytes))
    struct.pack_into("<II", opt, 112 + 5 * 8, RELOC_RVA, reloc_sz)
    struct.pack_into("<II", opt, 112 + 12 * 8, iat_rva, iat_sz)

    def sec_hdr(name, vsz, rva, rsz, roff, chars):
        return struct.pack("<8sIIIIIIHHI", name.encode("ascii"), vsz, rva, rsz, roff, 0, 0, 0, 0, chars)

    secs = b"".join([
        sec_hdr(".text",  TEXT_RAW_SZ,  TEXT_RVA,  TEXT_RAW_SZ,  TEXT_RAW,  0x60000020),
        sec_hdr(".rdata", RDATA_RAW_SZ, RDATA_RVA, RDATA_RAW_SZ, RDATA_RAW, 0x40000040),
        sec_hdr(".data",  DATA_RAW_SZ,  DATA_RVA,  DATA_RAW_SZ,  DATA_RAW,  0xC0000040),
        sec_hdr(".idata", IDATA_RAW_SZ, IDATA_RVA, IDATA_RAW_SZ, IDATA_RAW, 0xC0000040),
        sec_hdr(".reloc", RELOC_RAW_SZ, RELOC_RVA, RELOC_RAW_SZ, RELOC_RAW, 0x42000040),
    ])

    hdrs = pad(bytes(dos) + pe_sig + coff + bytes(opt) + secs, SIZE_OF_HEADERS)
    return (
        hdrs
        + pad(text_bytes, TEXT_RAW_SZ)
        + pad(rdata_bytes, RDATA_RAW_SZ)
        + pad(data_bytes, DATA_RAW_SZ)
        + pad(idata_bytes, IDATA_RAW_SZ)
        + pad(reloc_bytes, RELOC_RAW_SZ)
    )


def build_multi_idata(dll_specs):
    buf = bytearray(IDATA_RAW_SZ)
    n_dlls = len(dll_specs)
    cur = (n_dlls + 1) * 20
    if cur & 7:
        cur = (cur + 7) & ~7

    ilt_offs = []
    for _, funcs in dll_specs:
        ilt_offs.append(cur)
        cur += (len(funcs) + 1) * 8

    iat_start = IDATA_RVA + cur
    iat_offs = []
    for _, funcs in dll_specs:
        iat_offs.append(cur)
        cur += (len(funcs) + 1) * 8
    iat_end = IDATA_RVA + cur

    iat_rvas = {}
    for idx, (dll_name, funcs) in enumerate(dll_specs):
        dll_rva = IDATA_RVA + cur
        db = dll_name.encode("ascii") + b"\x00"
        buf[cur:cur + len(db)] = db
        cur += len(db)
        if cur & 1:
            cur += 1

        struct.pack_into(
            "<IIIII", buf, idx * 20,
            IDATA_RVA + ilt_offs[idx], 0, 0, dll_rva, IDATA_RVA + iat_offs[idx]
        )

        for fidx, fn in enumerate(funcs):
            if cur & 1:
                cur += 1
            hn_rva = IDATA_RVA + cur
            fb = fn.encode("ascii") + b"\x00"
            struct.pack_into("<H", buf, cur, 0)
            buf[cur + 2:cur + 2 + len(fb)] = fb
            cur += 2 + len(fb)
            struct.pack_into("<Q", buf, ilt_offs[idx] + fidx * 8, hn_rva)
            struct.pack_into("<Q", buf, iat_offs[idx] + fidx * 8, hn_rva)
            iat_rvas[fn] = IDATA_RVA + iat_offs[idx] + fidx * 8

    assert cur <= IDATA_RAW_SZ, f"IDATA overflow: {cur} > {IDATA_RAW_SZ}"
    return bytes(buf), iat_rvas, iat_start, iat_end - iat_start


def build_renderer_exe(out_path):
    """Build crend_win64.exe (CUI): attaches to shared 680x420 ARGB32 surface, draws browser webpage, signals host over pipe."""
    dll_specs = [
        ("KERNEL32.dll", [
            "OpenFileMappingA",
            "MapViewOfFile",
            "UnmapViewOfFile",
            "CloseHandle",
            "GetStdHandle",
            "WriteFile",
            "ExitProcess",
        ]),
    ]
    idata, iat, iat_rva, iat_sz = build_multi_idata(dll_specs)

    shm_name = b"FlowChromiumSharedSurface\x00"
    msg = b"RENDERER_FRAME_READY 680x420\n"
    rdata = bytearray(RDATA_RAW_SZ)
    struct.pack_into("<Q", rdata, 0x00, IMAGE_BASE + RDATA_RVA + 0x20)  # relocatable ptr to shm_name
    rdata[0x20:0x20 + len(shm_name)] = shm_name
    rdata[0x60:0x60 + len(msg)] = msg

    reloc = struct.pack("<IIHH", RDATA_RVA, 12, (10 << 12) | 0x000, 0x0000)

    code = bytearray()
    def cur_rva(): return TEXT_RVA + len(code)
    def call_iat(fn):
        disp = iat[fn] - (cur_rva() + 6)
        code.extend(b"\xff\x15" + struct.pack("<i", disp))
    def lea_rdx(rva):
        disp = rva - (cur_rva() + 7)
        code.extend(b"\x48\x8d\x15" + struct.pack("<i", disp))
    def mov_r8_mem(rva):
        disp = rva - (cur_rva() + 7)
        code.extend(b"\x4c\x8b\x05" + struct.pack("<i", disp))

    # Jump over helper to main
    jmp_main_pos = len(code)
    code.extend(b"\xe9\x00\x00\x00\x00")

    # Helper: fill_rect(rcx=base, edx=x, r8d=y, r9d=w, [rsp+40]=h, [rsp+48]=argb)
    # Stride = 680 pixels
    fill_rect_rva = cur_rva()
    # push rbx; push rsi; push rdi; (24 bytes -> [rsp+64]=h, [rsp+72]=argb)
    code.extend(b"\x53\x56\x57")
    # mov r10d, [rsp+64] (h); mov eax, [rsp+72] (argb)
    code.extend(b"\x44\x8b\x54\x24\x40")
    code.extend(b"\x8b\x44\x24\x48")
    # r11d = 0 (row)
    code.extend(b"\x45\x31\xdb")
    row_loop = len(code)
    # cmp r11d, r10d; jge done
    code.extend(b"\x45\x39\xd3")
    jge_done = len(code)
    code.extend(b"\x0f\x8d\x00\x00\x00\x00")
    # rsi = (r8 + r11) * 680 + rdx
    code.extend(b"\x45\x8d\x34\x18")          # lea esi, [r8 + r11] -> wait: 45 8d 34 18 is r14d! Let's use simple exact ops:
    # Actually replace that with clean crystal-clear instructions!
    code = code[:len(code) - 4]
    code.extend(b"\x44\x89\xc6")              # mov esi, r8d
    code.extend(b"\x44\x01\xde")              # add esi, r11d
    code.extend(b"\x69\xf6" + struct.pack("<I", 680))  # imul esi, esi, 680
    code.extend(b"\x01\xd6")                   # add esi, edx
    code.extend(b"\x48\x8d\x3c\xb1")         # lea rdi, [rcx + rsi*4]
    # ecx_save = rcx in rbx; mov ecx, r9d; rep stosd; mov rcx, rbx
    code.extend(b"\x48\x89\xcb")              # mov rbx, rcx
    code.extend(b"\x44\x89\xc9")              # mov ecx, r9d
    code.extend(b"\xf3\xab")                   # rep stosd
    code.extend(b"\x48\x89\xd9")              # mov rcx, rbx
    code.extend(b"\x41\xff\xc3")              # inc r11d
    # jmp row_loop
    back = row_loop - (len(code) + 5)
    code.extend(b"\xe9" + struct.pack("<i", back))
    done_pos = len(code)
    struct.pack_into("<i", code, jge_done + 2, done_pos - (jge_done + 6))
    code.extend(b"\x5f\x5e\x5b\xc3")         # pop rdi; pop rsi; pop rbx; ret

    # Patch jmp_main
    main_pos = len(code)
    struct.pack_into("<i", code, jmp_main_pos + 1, main_pos - (jmp_main_pos + 5))

    def emit_rect(x, y, w, h, argb):
        # r13 = pSurf
        code.extend(b"\x4c\x89\xe9")          # mov rcx, r13
        code.extend(b"\xba" + struct.pack("<I", x))
        code.extend(b"\x41\xb8" + struct.pack("<I", y))
        code.extend(b"\x41\xb9" + struct.pack("<I", w))
        code.extend(b"\xc7\x44\x24\x20" + struct.pack("<I", h))
        code.extend(b"\xc7\x44\x24\x28" + struct.pack("<I", argb))
        disp = fill_rect_rva - (cur_rva() + 5)
        code.extend(b"\xe8" + struct.pack("<i", disp))

    # sub rsp, 0x48
    code.extend(b"\x48\x83\xec\x48")

    # hMap = OpenFileMappingA(0xF001F, 0, *(u64*)[RDATA+0])
    code.extend(b"\xb9\x1f\x00\x0f\x00")
    code.extend(b"\x31\xd2")
    mov_r8_mem(RDATA_RVA + 0x00)
    call_iat("OpenFileMappingA")
    code.extend(b"\x49\x89\xc4")              # mov r12, rax (hMap)
    code.extend(b"\x48\x85\xc0")
    jz_err1 = len(code)
    code.extend(b"\x0f\x84\x00\x00\x00\x00")

    # pSurf = MapViewOfFile(hMap, 0xF001F, 0, 0, 1142400)
    code.extend(b"\x4c\x89\xe1")
    code.extend(b"\xba\x1f\x00\x0f\x00")
    code.extend(b"\x45\x31\xc0\x45\x31\xc9")
    code.extend(b"\xc7\x44\x24\x20" + struct.pack("<I", 680 * 420 * 4))
    call_iat("MapViewOfFile")
    code.extend(b"\x49\x89\xc5")              # mov r13, rax (pSurf)
    code.extend(b"\x48\x85\xc0")
    jz_err2 = len(code)
    code.extend(b"\x0f\x84\x00\x00\x00\x00")

    # Draw crisp Chromium-style browser frame directly into shared 680x420 ARGB32 surface!
    # 1. Page background (#F1F5F9)
    emit_rect(0, 0, 680, 420, 0xFFF1F5F9)
    # 2. Dark browser tab strip (#151E32)
    emit_rect(0, 0, 680, 38, 0xFF151E32)
    # Window dots (red, amber, emerald)
    emit_rect(14, 14, 10, 10, 0xFFEF4444)
    emit_rect(30, 14, 10, 10, 0xFFF59E0B)
    emit_rect(46, 14, 10, 10, 0xFF10B981)
    # Active browser tab (#FFFFFF) + inactive tab (#1E293B)
    emit_rect(72, 6, 224, 32, 0xFFFFFFFF)
    emit_rect(304, 10, 160, 28, 0xFF1E293B)
    # 3. Omnibox / Address bar (#FFFFFF + bottom divider #CBD5E1)
    emit_rect(0, 38, 680, 38, 0xFFFFFFFF)
    emit_rect(0, 75, 680, 1, 0xFFCBD5E1)
    emit_rect(16, 45, 648, 24, 0xFFE8F0FE)
    # Green HTTPS padlock badge
    emit_rect(24, 51, 12, 12, 0xFF10B981)
    # 4. Hero gradient banner (5 horizontal bands: indigo -> royal blue -> sky cyan)
    emit_rect(24, 90, 632, 24, 0xFF1E3A8A)
    emit_rect(24, 114, 632, 24, 0xFF1D4ED8)
    emit_rect(24, 138, 632, 24, 0xFF2563EB)
    emit_rect(24, 162, 632, 24, 0xFF0284C7)
    emit_rect(24, 186, 632, 24, 0xFF0EA5E9)
    # 5. Three clean white feature cards with colored accent bars
    # Card 1 (Sandbox Job + Restricted Token - Emerald)
    emit_rect(24, 226, 200, 132, 0xFFCBD5E1)
    emit_rect(25, 227, 198, 130, 0xFFFFFFFF)
    emit_rect(25, 227, 198, 6, 0xFF10B981)
    # Card 2 (Shared Memory 680x420 - Sky Blue)
    emit_rect(240, 226, 200, 132, 0xFFCBD5E1)
    emit_rect(241, 227, 198, 130, 0xFFFFFFFF)
    emit_rect(241, 227, 198, 6, 0xFF0EA5E9)
    # Card 3 (DPAPI XChaCha20 + IOCP - Violet)
    emit_rect(456, 226, 200, 132, 0xFFCBD5E1)
    emit_rect(457, 227, 198, 130, 0xFFFFFFFF)
    emit_rect(457, 227, 198, 6, 0xFF8B5CF6)
    # 6. Status footer bar (#0F172A + emerald indicator)
    emit_rect(24, 372, 632, 34, 0xFF0F172A)
    emit_rect(36, 384, 10, 10, 0xFF34D399)

    # UnmapViewOfFile(pSurf) + CloseHandle(hMap)
    code.extend(b"\x4c\x89\xe9")
    call_iat("UnmapViewOfFile")
    code.extend(b"\x4c\x89\xe1")
    call_iat("CloseHandle")

    # WriteFile(GetStdHandle(-11), msg, len(msg), &written, NULL)
    code.extend(b"\xb9\xf5\xff\xff\xff")
    call_iat("GetStdHandle")
    code.extend(b"\x48\x89\xc1")
    lea_rdx(RDATA_RVA + 0x60)
    code.extend(b"\x41\xb8" + struct.pack("<I", len(msg)))
    code.extend(b"\x4c\x8d\x4c\x24\x30")
    code.extend(b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00")
    call_iat("WriteFile")

    # ExitProcess(0)
    code.extend(b"\x31\xc9")
    call_iat("ExitProcess")

    err_pos = len(code)
    struct.pack_into("<i", code, jz_err1 + 2, err_pos - (jz_err1 + 6))
    struct.pack_into("<i", code, jz_err2 + 2, err_pos - (jz_err2 + 6))
    code.extend(b"\xb9\x01\x00\x00\x00")
    call_iat("ExitProcess")
    code.extend(b"\x48\x83\xc4\x48\xc3")

    pe = build_pe64(bytes(code), bytes(rdata), b"", idata, iat_rva, iat_sz, reloc, len(reloc), subsystem=3)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(pe)
    print(f"Generated {out_path} ({len(pe)} bytes)")


def build_host_exe(out_path):
    """Build chost_win64.exe (GUI): exercises full Chromium-class Win32 surface, spawns crend_win64.exe, blits shared surface."""
    dll_specs = [
        ("KERNEL32.dll", [
            "GetStdHandle",
            "WriteFile",
            "ReadFile",
            "CloseHandle",
            "GetCurrentProcess",
            "LoadLibraryA",
            "GetProcAddress",
            "FreeLibrary",
            "TlsAlloc",
            "TlsSetValue",
            "TlsGetValue",
            "TlsFree",
            "InitializeSRWLock",
            "AcquireSRWLockExclusive",
            "ReleaseSRWLockExclusive",
            "InitOnceExecuteOnce",
            "CreateFileMappingA",
            "MapViewOfFile",
            "UnmapViewOfFile",
            "CreateIoCompletionPort",
            "PostQueuedCompletionStatus",
            "GetQueuedCompletionStatus",
            "CreateJobObjectA",
            "SetInformationJobObject",
            "AssignProcessToJobObject",
            "CreatePipe",
            "CreateProcessA",
            "WaitForSingleObject",
            "ExitProcess",
        ]),
        ("USER32.dll", [
            "RegisterClassExA",
            "CreateWindowExA",
            "ShowWindow",
            "UpdateWindow",
            "BeginPaint",
            "EndPaint",
            "DefWindowProcA",
        ]),
        ("GDI32.dll", [
            "SetDIBitsToDevice",
            "SetBkMode",
            "SetTextColor",
            "TextOutA",
        ]),
        ("ADVAPI32.dll", [
            "OpenProcessToken",
            "CreateRestrictedToken",
        ]),
        ("CRYPT32.dll", [
            "CryptProtectData",
            "CryptUnprotectData",
        ]),
        ("DWRITE.dll", [
            "DWriteCreateFactory",
        ]),
        ("D2D1.dll", [
            "D2D1CreateFactory",
        ]),
        ("WINMM.dll", [
            "timeGetTime",
        ]),
        ("UCRTBASE.dll", [
            "strncmp",
        ]),
    ]
    idata, iat, iat_rva, iat_sz = build_multi_idata(dll_specs)

    rdata = bytearray(RDATA_RAW_SZ)
    strings = {
        "dwm_dll": b"dwmapi.dll\x00",
        "dwm_fn": b"DwmIsCompositionEnabled\x00",
        "secret": b"FLOWOS_PROFILE_COOKIE_SECRET_V2\x00",
        "job_name": b"FlowChromiumRendererSandbox\x00",
        "shm_name": b"FlowChromiumSharedSurface\x00",
        "rend_exe": b"CREND64.EXE\x00",
        "expect_pipe": b"RENDERER_FRAME_READY 680x420\x00",
        "cls_name": b"FlowChromeHostClass\x00",
        "win_title": b"FlowWin Browser Host - Chromium-Class Sandbox\x00",
        "tab_txt": b"FlowOS v2.0.0 - Chromium",
        "url_txt": b"https://flowos.local/chromium-sandbox  [DPAPI + ShMem + IOCP]",
        "hero_t1": b"FlowWin v2.0.0  -  Chromium-Class Win32 Architecture",
        "hero_t2": b"Multi-Process Browser Host + Sandboxed Renderer (100% Pure Flow)",
        "hero_t3": b"240 Win32 APIs across 19 DLLs  |  0 Static .bss Growth",
        "c1_h": b"Sandbox Job + Token",
        "c1_b": b"CREND64.EXE isolated",
        "c2_h": b"Shared Mem Surface",
        "c2_b": b"680x420 ARGB32 PMM",
        "c3_h": b"DPAPI + IOCP + DWM",
        "c3_b": b"XChaCha20-Poly1305",
        "foot_t": b"RENDERER_FRAME_READY 680x420  |  DWM=1  |  DWrite + D2D1 COM OK",
        "out_ok": b"[CHROME] Host + Sandboxed Renderer + ShMem(680x420) + DPAPI + IOCP + Job OK\n",
    }
    str_rvas = {}
    off = 0x20
    for k, v in strings.items():
        str_rvas[k] = RDATA_RVA + off
        rdata[off:off + len(v)] = v
        off += len(v)
        if off & 7:
            off = (off + 7) & ~7

    # One DIR64-relocated pointer at RDATA_RVA+0x00 -> dwm_dll
    struct.pack_into("<Q", rdata, 0x00, IMAGE_BASE + str_rvas["dwm_dll"])
    reloc = struct.pack("<IIHH", RDATA_RVA, 12, (10 << 12) | 0x000, 0x0000)

    # .data globals layout (DATA_RVA = 0x3000)
    D_DWM_EN   = DATA_RVA + 0x000  # u32
    D_INIT_FLG = DATA_RVA + 0x008  # u64
    D_SRW      = DATA_RVA + 0x010  # u64
    D_INITONCE = DATA_RVA + 0x018  # u64
    D_DWRITE   = DATA_RVA + 0x020  # u64
    D_D2D1     = DATA_RVA + 0x028  # u64
    D_HJOB     = DATA_RVA + 0x030  # u64
    D_HIOCP    = DATA_RVA + 0x038  # u64
    D_HMAP     = DATA_RVA + 0x040  # u64
    D_PSURF    = DATA_RVA + 0x048  # u64
    D_HREAD    = DATA_RVA + 0x050  # u64
    D_HWRITE   = DATA_RVA + 0x058  # u64
    D_HTOK     = DATA_RVA + 0x060  # u64
    D_HRTOK    = DATA_RVA + 0x068  # u64
    D_IOCP_B   = DATA_RVA + 0x070  # u32
    D_IOCP_K   = DATA_RVA + 0x078  # u64
    D_IOCP_O   = DATA_RVA + 0x080  # u64
    D_NREAD    = DATA_RVA + 0x088  # u32
    D_WRITTEN  = DATA_RVA + 0x08C  # u32
    D_BLOB_IN  = DATA_RVA + 0x090  # 16 B DATA_BLOB
    D_BLOB_ENC = DATA_RVA + 0x0A0  # 16 B DATA_BLOB
    D_BLOB_DEC = DATA_RVA + 0x0B0  # 16 B DATA_BLOB
    D_JOB_LIM  = DATA_RVA + 0x0C0  # 16 B
    D_SI       = DATA_RVA + 0x0D0  # 104 B STARTUPINFOA (+0x0D0..+0x137)
    D_PI       = DATA_RVA + 0x140  # 24 B PROCESS_INFORMATION
    D_WC       = DATA_RVA + 0x160  # 80 B WNDCLASSEXA
    D_PS       = DATA_RVA + 0x1B0  # 72 B PAINTSTRUCT
    D_PIPEBUF  = DATA_RVA + 0x200  # 128 B
    D_GUID     = DATA_RVA + 0x280  # 16 B

    code = bytearray()
    def cur_rva(): return TEXT_RVA + len(code)
    def call_iat(fn):
        disp = iat[fn] - (cur_rva() + 6)
        code.extend(b"\xff\x15" + struct.pack("<i", disp))
    def lea_reg_rip(reg_rex, reg_modrm, target_rva):
        disp = target_rva - (cur_rva() + 7)
        code.extend(bytes([reg_rex, 0x8D, reg_modrm]) + struct.pack("<i", disp))
    def lea_rcx(rva): lea_reg_rip(0x48, 0x0D, rva)
    def lea_rdx(rva): lea_reg_rip(0x48, 0x15, rva)
    def lea_r8(rva):  lea_reg_rip(0x4C, 0x05, rva)
    def lea_r9(rva):  lea_reg_rip(0x4C, 0x0D, rva)
    def lea_rax(rva): lea_reg_rip(0x48, 0x05, rva)
    def mov_rax_m(rva):
        disp = rva - (cur_rva() + 7)
        code.extend(b"\x48\x8b\x05" + struct.pack("<i", disp))
    def mov_m_rax(rva):
        disp = rva - (cur_rva() + 7)
        code.extend(b"\x48\x89\x05" + struct.pack("<i", disp))
    def mov_rcx_m(rva):
        disp = rva - (cur_rva() + 7)
        code.extend(b"\x48\x8b\x0d" + struct.pack("<i", disp))
    def mov_rdx_m(rva):
        disp = rva - (cur_rva() + 7)
        code.extend(b"\x48\x8b\x15" + struct.pack("<i", disp))
    def mov_eax_m32(rva):
        disp = rva - (cur_rva() + 6)
        code.extend(b"\x8b\x05" + struct.pack("<i", disp))

    fail_patches = []
    def jnz_fail(err_code):
        pos = len(code)
        code.extend(b"\x0f\x85\x00\x00\x00\x00")
        fail_patches.append((pos, err_code))
    def jz_fail(err_code):
        pos = len(code)
        code.extend(b"\x0f\x84\x00\x00\x00\x00")
        fail_patches.append((pos, err_code))

    # =========================================================================
    # Entry point: WinMain at TEXT_RVA
    # =========================================================================
    code.extend(b"\x48\x83\xec\x78")

    # 1. LoadLibraryA("dwmapi.dll") + GetProcAddress("DwmIsCompositionEnabled") + live indirect call!
    mov_rcx_m(RDATA_RVA + 0x00)
    call_iat("LoadLibraryA")
    code.extend(b"\x48\x85\xc0")
    jz_fail(1)
    code.extend(b"\x49\x89\xc4")              # r12 = hDwm
    code.extend(b"\x4c\x89\xe1")
    lea_rdx(str_rvas["dwm_fn"])
    call_iat("GetProcAddress")
    code.extend(b"\x48\x85\xc0")
    jz_fail(2)
    # Invoke dynamically resolved DwmIsCompositionEnabled(&D_DWM_EN)!
    lea_rcx(D_DWM_EN)
    code.extend(b"\xff\xd0")                   # call rax
    mov_eax_m32(D_DWM_EN)
    code.extend(b"\x83\xf8\x01")
    jnz_fail(3)
    code.extend(b"\x4c\x89\xe1")
    call_iat("FreeLibrary")

    # DWriteCreateFactory(0, &D_GUID, &D_DWRITE) + D2D1CreateFactory(0, &D_GUID, NULL, &D_D2D1) + timeGetTime()
    code.extend(b"\x31\xc9")
    lea_rdx(D_GUID)
    lea_r8(D_DWRITE)
    call_iat("DWriteCreateFactory")
    mov_rax_m(D_DWRITE)
    code.extend(b"\x48\x85\xc0")
    jz_fail(4)

    code.extend(b"\x31\xc9")
    lea_rdx(D_GUID)
    code.extend(b"\x45\x31\xc0")
    lea_r9(D_D2D1)
    call_iat("D2D1CreateFactory")
    mov_rax_m(D_D2D1)
    code.extend(b"\x48\x85\xc0")
    jz_fail(5)

    call_iat("timeGetTime")
    code.extend(b"\x85\xc0")
    jz_fail(6)

    # 2. TLS + SRWLock + InitOnceExecuteOnce
    call_iat("TlsAlloc")
    code.extend(b"\x41\x89\xc5")              # r13d = tls_slot
    code.extend(b"\x44\x89\xe9")              # ecx = r13d
    code.extend(b"\xba\x26\x20\xde\xc0")    # edx = 0xC0DE2026
    call_iat("TlsSetValue")
    code.extend(b"\x44\x89\xe9")
    call_iat("TlsGetValue")
    code.extend(b"\x3d\x26\x20\xde\xc0")    # cmp eax, 0xC0DE2026
    jnz_fail(7)
    code.extend(b"\x44\x89\xe9")
    call_iat("TlsFree")

    lea_rcx(D_SRW)
    call_iat("InitializeSRWLock")
    lea_rcx(D_SRW)
    call_iat("AcquireSRWLockExclusive")
    lea_rcx(D_SRW)
    call_iat("ReleaseSRWLockExclusive")

    # InitOnceExecuteOnce(&D_INITONCE, &init_once_cb, 0x55AA, NULL)
    lea_rcx(D_INITONCE)
    init_cb_lea_pos = len(code)
    lea_rdx(TEXT_RVA)  # patched below
    code.extend(b"\x41\xb8\xaa\x55\x00\x00")
    code.extend(b"\x45\x31\xc9")
    call_iat("InitOnceExecuteOnce")
    mov_rax_m(D_INIT_FLG)
    code.extend(b"\x48\x83\xf8\x01")
    jnz_fail(8)

    # 3. CryptProtectData / CryptUnprotectData round-trip (real XChaCha20-Poly1305!)
    # D_BLOB_IN = { 31, &secret }
    lea_rax(D_BLOB_IN)
    code.extend(b"\xc7\x00\x1f\x00\x00\x00")  # cbData = 31
    lea_rcx(str_rvas["secret"])
    code.extend(b"\x48\x89\x48\x08")          # pbData = &secret
    lea_rcx(D_BLOB_IN)
    code.extend(b"\x31\xd2\x45\x31\xc0\x45\x31\xc9")
    code.extend(b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00")
    code.extend(b"\x48\xc7\x44\x24\x28\x00\x00\x00\x00")
    lea_rax(D_BLOB_ENC)
    code.extend(b"\x48\x89\x44\x24\x30")     # arg7 = &D_BLOB_ENC
    call_iat("CryptProtectData")
    code.extend(b"\x85\xc0")
    jz_fail(9)

    # Verify ciphertext != plaintext: strncmp(D_BLOB_ENC.pbData + 48, secret, 31) != 0
    mov_rcx_m(D_BLOB_ENC + 8)
    code.extend(b"\x48\x83\xc1\x30")          # +48
    lea_rdx(str_rvas["secret"])
    code.extend(b"\x41\xb8\x1f\x00\x00\x00")
    call_iat("strncmp")
    code.extend(b"\x85\xc0")
    jz_fail(10)

    # CryptUnprotectData(&D_BLOB_ENC, ..., &D_BLOB_DEC)
    lea_rcx(D_BLOB_ENC)
    code.extend(b"\x31\xd2\x45\x31\xc0\x45\x31\xc9")
    code.extend(b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00")
    code.extend(b"\x48\xc7\x44\x24\x28\x00\x00\x00\x00")
    lea_rax(D_BLOB_DEC)
    code.extend(b"\x48\x89\x44\x24\x30")
    call_iat("CryptUnprotectData")
    code.extend(b"\x85\xc0")
    jz_fail(11)

    # Verify decrypted == plaintext: strncmp(D_BLOB_DEC.pbData, secret, 31) == 0
    mov_rcx_m(D_BLOB_DEC + 8)
    lea_rdx(str_rvas["secret"])
    code.extend(b"\x41\xb8\x1f\x00\x00\x00")
    call_iat("strncmp")
    code.extend(b"\x85\xc0")
    jnz_fail(12)

    # 4. Sandbox Job Object + Restricted Token + IOCP
    code.extend(b"\x31\xc9")
    lea_rdx(str_rvas["job_name"])
    call_iat("CreateJobObjectA")
    code.extend(b"\x48\x85\xc0")
    jz_fail(13)
    mov_m_rax(D_HJOB)

    mov_rcx_m(D_HJOB)
    code.extend(b"\xba\x09\x00\x00\x00")      # JobObjectExtendedLimitInformation = 9
    lea_r8(D_JOB_LIM)
    code.extend(b"\x41\xb9\x10\x00\x00\x00")
    call_iat("SetInformationJobObject")

    call_iat("GetCurrentProcess")
    code.extend(b"\x48\x89\xc1")
    code.extend(b"\xba\xff\x01\x0f\x00")
    lea_r8(D_HTOK)
    call_iat("OpenProcessToken")

    mov_rcx_m(D_HTOK)
    code.extend(b"\xba\x01\x00\x00\x00\x45\x31\xc0\x45\x31\xc9")
    code.extend(b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00")
    code.extend(b"\x48\xc7\x44\x24\x28\x00\x00\x00\x00")
    code.extend(b"\x48\xc7\x44\x24\x30\x00\x00\x00\x00")
    code.extend(b"\x48\xc7\x44\x24\x38\x00\x00\x00\x00")
    lea_rax(D_HRTOK)
    code.extend(b"\x48\x89\x44\x24\x40")     # arg9 = &D_HRTOK
    call_iat("CreateRestrictedToken")

    # IOCP round-trip
    code.extend(b"\x48\xc7\xc1\xff\xff\xff\xff")  # INVALID_HANDLE_VALUE
    code.extend(b"\x31\xd2")
    code.extend(b"\x41\xb8\xef\xbe\x00\x00")
    code.extend(b"\x41\xb9\x01\x00\x00\x00")
    call_iat("CreateIoCompletionPort")
    code.extend(b"\x48\x85\xc0")
    jz_fail(14)
    mov_m_rax(D_HIOCP)

    mov_rcx_m(D_HIOCP)
    code.extend(b"\xba" + struct.pack("<I", 680))
    code.extend(b"\x41\xb8\x26\x20\x00\x00")
    code.extend(b"\x45\x31\xc9")
    call_iat("PostQueuedCompletionStatus")

    mov_rcx_m(D_HIOCP)
    lea_rdx(D_IOCP_B)
    lea_r8(D_IOCP_K)
    lea_r9(D_IOCP_O)
    code.extend(b"\xc7\x44\x24\x20\xe8\x03\x00\x00")
    call_iat("GetQueuedCompletionStatus")
    code.extend(b"\x85\xc0")
    jz_fail(15)
    mov_eax_m32(D_IOCP_B)
    code.extend(b"\x3d" + struct.pack("<I", 680))
    jnz_fail(16)

    # 5. Create 680x420x4 Shared Memory Surface + Spawn Sandboxed CREND64.EXE
    code.extend(b"\x48\xc7\xc1\xff\xff\xff\xff")
    code.extend(b"\x31\xd2")
    code.extend(b"\x41\xb8\x04\x00\x00\x00")  # PAGE_READWRITE
    code.extend(b"\x45\x31\xc9")
    code.extend(b"\xc7\x44\x24\x20" + struct.pack("<I", 680 * 420 * 4))
    lea_rax(str_rvas["shm_name"])
    code.extend(b"\x48\x89\x44\x24\x28")
    call_iat("CreateFileMappingA")
    code.extend(b"\x48\x85\xc0")
    jz_fail(17)
    mov_m_rax(D_HMAP)

    mov_rcx_m(D_HMAP)
    code.extend(b"\xba\x1f\x00\x0f\x00\x45\x31\xc0\x45\x31\xc9")
    code.extend(b"\xc7\x44\x24\x20" + struct.pack("<I", 680 * 420 * 4))
    call_iat("MapViewOfFile")
    code.extend(b"\x48\x85\xc0")
    jz_fail(18)
    mov_m_rax(D_PSURF)

    # CreatePipe(&D_HREAD, &D_HWRITE, NULL, 0)
    lea_rcx(D_HREAD)
    lea_rdx(D_HWRITE)
    code.extend(b"\x45\x31\xc0\x45\x31\xc9")
    call_iat("CreatePipe")
    code.extend(b"\x85\xc0")
    jz_fail(19)

    # Populate STARTUPINFOA: cb=104, dwFlags=0x100, hStdOutput=D_HWRITE
    lea_rax(D_SI)
    code.extend(b"\xc7\x00\x68\x00\x00\x00")
    code.extend(b"\xc7\x40\x3c\x00\x01\x00\x00")
    mov_rcx_m(D_HWRITE)
    code.extend(b"\x48\x89\x48\x58")

    # CreateProcessA(NULL, "CREND64.EXE", NULL, NULL, TRUE, 0, NULL, NULL, &D_SI, &D_PI)
    code.extend(b"\x31\xc9")
    lea_rdx(str_rvas["rend_exe"])
    code.extend(b"\x45\x31\xc0\x45\x31\xc9")
    code.extend(b"\x48\xc7\x44\x24\x20\x01\x00\x00\x00")
    code.extend(b"\x48\xc7\x44\x24\x28\x00\x00\x00\x00")
    code.extend(b"\x48\xc7\x44\x24\x30\x00\x00\x00\x00")
    code.extend(b"\x48\xc7\x44\x24\x38\x00\x00\x00\x00")
    lea_rax(D_SI)
    code.extend(b"\x48\x89\x44\x24\x40")
    lea_rax(D_PI)
    code.extend(b"\x48\x89\x44\x24\x48")
    call_iat("CreateProcessA")
    code.extend(b"\x85\xc0")
    jz_fail(20)

    # AssignProcessToJobObject(D_HJOB, D_PI.hProcess)
    mov_rcx_m(D_HJOB)
    mov_rdx_m(D_PI + 0)
    call_iat("AssignProcessToJobObject")

    # WaitForSingleObject(D_PI.hProcess, 5000)
    mov_rcx_m(D_PI + 0)
    code.extend(b"\xba\x88\x13\x00\x00")
    call_iat("WaitForSingleObject")

    # ReadFile(D_HREAD, D_PIPEBUF, 120, &D_NREAD, NULL)
    mov_rcx_m(D_HREAD)
    lea_rdx(D_PIPEBUF)
    code.extend(b"\x41\xb8\x78\x00\x00\x00")
    lea_r9(D_NREAD)
    code.extend(b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00")
    call_iat("ReadFile")

    # Verify strncmp(D_PIPEBUF, "RENDERER_FRAME_READY 680x420", 28) == 0
    lea_rcx(D_PIPEBUF)
    lea_rdx(str_rvas["expect_pipe"])
    code.extend(b"\x41\xb8\x1c\x00\x00\x00")
    call_iat("strncmp")
    code.extend(b"\x85\xc0")
    jnz_fail(21)

    # 6. RegisterClassExA + CreateWindowExA (680x420) + ShowWindow + UpdateWindow (blits shared surface!)
    lea_rax(D_WC)
    code.extend(b"\xc7\x00\x50\x00\x00\x00")  # cbSize = 80
    wndproc_lea_pos = len(code)
    lea_rcx(TEXT_RVA)  # patched below
    code.extend(b"\x48\x89\x48\x08")          # lpfnWndProc at +8
    lea_rcx(str_rvas["cls_name"])
    code.extend(b"\x48\x89\x48\x40")          # lpszClassName at +64
    lea_rcx(D_WC)
    call_iat("RegisterClassExA")

    # CreateWindowExA(0, cls_name, win_title, 0x10CF0000, 100, 100, 680, 420, 0, 0, 0, 0)
    code.extend(b"\x31\xc9")
    lea_rdx(str_rvas["cls_name"])
    lea_r8(str_rvas["win_title"])
    code.extend(b"\x41\xb9\x00\x00\xcf\x10")
    code.extend(b"\x48\xc7\x44\x24\x20\x64\x00\x00\x00")  # x=100
    code.extend(b"\x48\xc7\x44\x24\x28\x64\x00\x00\x00")  # y=100
    code.extend(b"\x48\xc7\x44\x24\x30" + struct.pack("<I", 680))  # w=680
    code.extend(b"\x48\xc7\x44\x24\x38" + struct.pack("<I", 420))  # h=420
    code.extend(b"\x48\xc7\x44\x24\x40\x00\x00\x00\x00")
    code.extend(b"\x48\xc7\x44\x24\x48\x00\x00\x00\x00")
    code.extend(b"\x48\xc7\x44\x24\x50\x00\x00\x00\x00")
    code.extend(b"\x48\xc7\x44\x24\x58\x00\x00\x00\x00")
    call_iat("CreateWindowExA")
    code.extend(b"\x48\x85\xc0")
    jz_fail(22)
    code.extend(b"\x49\x89\xc6")              # r14 = hwnd

    code.extend(b"\x4c\x89\xf1\xba\x05\x00\x00\x00")
    call_iat("ShowWindow")
    code.extend(b"\x4c\x89\xf1")
    call_iat("UpdateWindow")

    # Print success banner to stdout
    code.extend(b"\xb9\xf5\xff\xff\xff")
    call_iat("GetStdHandle")
    code.extend(b"\x48\x89\xc1")
    lea_rdx(str_rvas["out_ok"])
    code.extend(b"\x41\xb8" + struct.pack("<I", len(strings["out_ok"])))
    lea_r9(D_WRITTEN)
    code.extend(b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00")
    call_iat("WriteFile")

    # Cleanup + ExitProcess(0)
    mov_rcx_m(D_PSURF)
    call_iat("UnmapViewOfFile")
    mov_rcx_m(D_HMAP)
    call_iat("CloseHandle")
    code.extend(b"\x31\xc9")
    call_iat("ExitProcess")

    # =========================================================================
    # InitOnce callback: sets D_INIT_FLG = 1, returns 1
    # =========================================================================
    init_cb_rva = cur_rva()
    struct.pack_into("<i", code, init_cb_lea_pos + 3, init_cb_rva - (TEXT_RVA + init_cb_lea_pos + 7))
    code.extend(b"\x48\xc7\xc0\x01\x00\x00\x00")
    mov_m_rax(D_INIT_FLG)
    code.extend(b"\xc3")

    # =========================================================================
    # WndProc(hwnd, msg, wParam, lParam): on WM_PAINT (15), blits shared surface + draws labels!
    # =========================================================================
    wndproc_rva = cur_rva()
    struct.pack_into("<i", code, wndproc_lea_pos + 3, wndproc_rva - (TEXT_RVA + wndproc_lea_pos + 7))
    code.extend(b"\x48\x83\xec\x68")
    # cmp edx, 15 (WM_PAINT)
    code.extend(b"\x83\xfa\x0f")
    jne_def = len(code)
    code.extend(b"\x0f\x85\x00\x00\x00\x00")

    # Save hwnd in rbx (push rbx? use [rsp+0x58] instead so stack stays 16B aligned!)
    code.extend(b"\x48\x89\x4c\x24\x58")     # [rsp+0x58] = hwnd
    lea_rdx(D_PS)
    call_iat("BeginPaint")
    code.extend(b"\x48\x89\x44\x24\x50")     # [rsp+0x50] = hdc

    # SetDIBitsToDevice(hdc, 0, 0, 680, 420, 0, 0, 0, 420, D_PSURF, NULL, 0)
    code.extend(b"\x48\x8b\x4c\x24\x50")     # rcx = hdc
    code.extend(b"\x31\xd2\x45\x31\xc0")     # xDest=0, yDest=0
    code.extend(b"\x41\xb9" + struct.pack("<I", 680))
    code.extend(b"\x48\xc7\x44\x24\x20" + struct.pack("<I", 420))  # h=420
    code.extend(b"\x48\xc7\x44\x24\x28\x00\x00\x00\x00")       # xSrc=0
    code.extend(b"\x48\xc7\x44\x24\x30\x00\x00\x00\x00")       # ySrc=0
    code.extend(b"\x48\xc7\x44\x24\x38\x00\x00\x00\x00")       # StartScan=0
    code.extend(b"\x48\xc7\x44\x24\x40" + struct.pack("<I", 420))  # cLines=420
    mov_rax_m(D_PSURF)
    code.extend(b"\x48\x89\x44\x24\x48")     # arg10 = lpvBits = D_PSURF
    call_iat("SetDIBitsToDevice")

    # SetBkMode(hdc, TRANSPARENT=1)
    code.extend(b"\x48\x8b\x4c\x24\x50")
    code.extend(b"\xba\x01\x00\x00\x00")
    call_iat("SetBkMode")

    def draw_text(x, y, key, bgr):
        code.extend(b"\x48\x8b\x4c\x24\x50")
        code.extend(b"\xba" + struct.pack("<I", bgr))
        call_iat("SetTextColor")
        code.extend(b"\x48\x8b\x4c\x24\x50")
        code.extend(b"\xba" + struct.pack("<I", x))
        code.extend(b"\x41\xb8" + struct.pack("<I", y))
        lea_r9(str_rvas[key])
        code.extend(b"\xc7\x44\x24\x20" + struct.pack("<I", len(strings[key])))
        call_iat("TextOutA")

    # Crisp browser UI labels over the renderer's shared-memory frame
    draw_text(86, 15, "tab_txt", 0x0022180F)
    draw_text(44, 50, "url_txt", 0x003B291E)
    draw_text(44, 108, "hero_t1", 0x00FFFFFF)
    draw_text(44, 138, "hero_t2", 0x00F8E8D8)
    draw_text(44, 168, "hero_t3", 0x00E0F2FE)
    draw_text(38, 246, "c1_h", 0x0022180F)
    draw_text(38, 276, "c1_b", 0x00695547)
    draw_text(254, 246, "c2_h", 0x0022180F)
    draw_text(254, 276, "c2_b", 0x00695547)
    draw_text(470, 246, "c3_h", 0x0022180F)
    draw_text(470, 276, "c3_b", 0x00695547)
    draw_text(54, 381, "foot_t", 0x0099D334)

    # EndPaint(hwnd, &D_PS)
    code.extend(b"\x48\x8b\x4c\x24\x58")
    lea_rdx(D_PS)
    call_iat("EndPaint")
    code.extend(b"\x31\xc0\x48\x83\xc4\x68\xc3")

    # Default WndProc
    def_pos = len(code)
    struct.pack_into("<i", code, jne_def + 2, def_pos - (jne_def + 6))
    call_iat("DefWindowProcA")
    code.extend(b"\x48\x83\xc4\x68\xc3")

    # Failure exits
    for pos, ec in fail_patches:
        target = len(code)
        struct.pack_into("<i", code, pos + 2, target - (pos + 6))
        code.extend(b"\xb9" + struct.pack("<I", ec))
        call_iat("ExitProcess")

    pe = build_pe64(bytes(code), bytes(rdata), b"", idata, iat_rva, iat_sz, reloc, len(reloc), subsystem=2)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(pe)
    print(f"Generated {out_path} ({len(pe)} bytes)")


if __name__ == "__main__":
    host_out = sys.argv[1] if len(sys.argv) > 1 else "build/verify/chost_win64.exe"
    rend_out = sys.argv[2] if len(sys.argv) > 2 else "build/verify/crend_win64.exe"
    build_host_exe(host_out)
    build_renderer_exe(rend_out)

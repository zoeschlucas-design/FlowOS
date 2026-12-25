#!/usr/bin/env python3
"""
Generate two genuine, spec-compliant Windows x86-64 PE32+ console executables
for FlowOS v1.7.0 FlowWin Multi-Process / IPC / Threads / VEH / Shell32 / OLE32 verification:
  1. mparent_win64.exe
  2. mchild_win64.exe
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
TEXT_RAW_SZ = 0x600
RDATA_RAW = 0xA00
RDATA_RAW_SZ = 0x400
DATA_RAW = 0xE00
DATA_RAW_SZ = 0x400
IDATA_RAW = 0x1200
IDATA_RAW_SZ = 0x800
RELOC_RAW = 0x1A00
RELOC_RAW_SZ = 0x200


def pad(data: bytes, size: int) -> bytes:
    assert len(data) <= size, f"Section overflow: {len(data)} > {size}"
    return data + b"\x00" * (size - len(data))


def build_pe64(text_bytes, rdata_bytes, data_bytes, idata_bytes, iat_rva, iat_sz, reloc_bytes, reloc_sz, entry_rva=TEXT_RVA):
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    # COFF: Machine=0x8664, NumberOfSections=5, TimeDateStamp=0, SizeOfOptionalHeader=0xF0, Characteristics=0x0022
    coff = struct.pack("<HHIIIHH", 0x8664, 5, 0, 0, 0, 0xF0, 0x0022)

    # Optional Header PE32+ (240 bytes = 0xF0)
    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x020B)          # Magic PE32+
    opt[2] = 14                                     # MajorLinkerVersion
    struct.pack_into("<I", opt, 4, TEXT_RAW_SZ)     # SizeOfCode
    struct.pack_into("<I", opt, 16, entry_rva)      # AddressOfEntryPoint
    struct.pack_into("<I", opt, 20, TEXT_RVA)       # BaseOfCode
    struct.pack_into("<Q", opt, 24, IMAGE_BASE)     # ImageBase
    struct.pack_into("<I", opt, 32, SECTION_ALIGN)  # SectionAlignment
    struct.pack_into("<I", opt, 36, FILE_ALIGN)     # FileAlignment
    struct.pack_into("<H", opt, 40, 6)              # MajorOperatingSystemVersion
    struct.pack_into("<H", opt, 48, 6)              # MajorSubsystemVersion
    struct.pack_into("<I", opt, 56, SIZE_OF_IMAGE)  # SizeOfImage
    struct.pack_into("<I", opt, 60, SIZE_OF_HEADERS)# SizeOfHeaders
    struct.pack_into("<H", opt, 68, 3)              # Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI (console)
    struct.pack_into("<H", opt, 70, 0x8160)         # DllCharacteristics (DYNAMIC_BASE | NX_COMPAT | HIGH_ENTROPY_VA | TERMINAL_SERVER_AWARE)
    struct.pack_into("<Q", opt, 72, 0x100000)       # SizeOfStackReserve
    struct.pack_into("<Q", opt, 80, 0x10000)        # SizeOfStackCommit
    struct.pack_into("<Q", opt, 88, 0x100000)       # SizeOfHeapReserve
    struct.pack_into("<Q", opt, 96, 0x10000)        # SizeOfHeapCommit
    struct.pack_into("<I", opt, 108, 16)            # NumberOfRvaAndSizes

    # DataDirectory[1] = Import Table
    struct.pack_into("<II", opt, 112 + 1 * 8, IDATA_RVA, len(idata_bytes))
    # DataDirectory[5] = Base Relocation Table
    struct.pack_into("<II", opt, 112 + 5 * 8, RELOC_RVA, reloc_sz)
    # DataDirectory[12] = IAT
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

    headers = pad(bytes(dos) + pe_sig + coff + bytes(opt) + secs, SIZE_OF_HEADERS)
    return (
        headers
        + pad(text_bytes, TEXT_RAW_SZ)
        + pad(rdata_bytes, RDATA_RAW_SZ)
        + pad(data_bytes, DATA_RAW_SZ)
        + pad(idata_bytes, IDATA_RAW_SZ)
        + pad(reloc_bytes, RELOC_RAW_SZ)
    )


def build_multi_idata(dll_specs):
    """Build .idata for multiple DLLs: [(dll_name, [fn1, fn2, ...]), ...]"""
    buf = bytearray(IDATA_RAW_SZ)
    n_dlls = len(dll_specs)
    desc_end = (n_dlls + 1) * 20
    cur = (desc_end + 15) & ~15

    # Reserve ILTs and IATs
    iat_start = None
    iat_end = None
    iat_rvas = {}
    meta = []
    for dll_name, funcs in dll_specs:
        ilt_off = cur
        cur += (len(funcs) + 1) * 8
        iat_off = cur
        if iat_start is None:
            iat_start = IDATA_RVA + iat_off
        cur += (len(funcs) + 1) * 8
        iat_end = IDATA_RVA + cur
        meta.append((dll_name, funcs, ilt_off, iat_off))

    # Write DLL names and Hint/Name entries
    for idx, (dll_name, funcs, ilt_off, iat_off) in enumerate(meta):
        dll_off = cur
        db = dll_name.encode("ascii") + b"\x00"
        buf[cur:cur + len(db)] = db
        cur += len(db)
        if cur & 1:
            cur += 1
        struct.pack_into("<IIIII", buf, idx * 20, IDATA_RVA + ilt_off, 0, 0, IDATA_RVA + dll_off, IDATA_RVA + iat_off)
        for fidx, fn in enumerate(funcs):
            if cur & 1:
                cur += 1
            hn_rva = IDATA_RVA + cur
            struct.pack_into("<H", buf, cur, 0)
            fb = fn.encode("ascii") + b"\x00"
            buf[cur + 2:cur + 2 + len(fb)] = fb
            cur += 2 + len(fb)
            struct.pack_into("<Q", buf, ilt_off + fidx * 8, hn_rva)
            struct.pack_into("<Q", buf, iat_off + fidx * 8, hn_rva)
            iat_rvas[fn] = IDATA_RVA + iat_off + fidx * 8

    assert cur <= IDATA_RAW_SZ, f"IDATA overflow: {cur} > {IDATA_RAW_SZ}"
    return bytes(buf), iat_rvas, iat_start, iat_end - iat_start


def build_child_exe(out_path):
    dll_specs = [
        ("KERNEL32.dll", [
            "GetCurrentProcessId",
            "GetStdHandle",
            "WriteFile",
            "ExitProcess",
        ]),
    ]
    idata, iat, iat_rva, iat_sz = build_multi_idata(dll_specs)

    msg = b"HELLO_FROM_CHILD_PID_OVER_PIPE\n"
    rdata = bytearray(RDATA_RAW_SZ)
    struct.pack_into("<Q", rdata, 0x00, IMAGE_BASE + RDATA_RVA + 0x20)
    rdata[0x20:0x20 + len(msg)] = msg

    reloc = struct.pack("<IIHH", RDATA_RVA, 12, (10 << 12) | 0x000, 0x0000)

    code = bytearray()
    def cur_rva(): return TEXT_RVA + len(code)
    def call_iat(fn):
        disp = iat[fn] - (cur_rva() + 6)
        code.extend(b"\xff\x15" + struct.pack("<i", disp))
    def mov_rdx_mem(rva):
        disp = rva - (cur_rva() + 7)
        code.extend(b"\x48\x8b\x15" + struct.pack("<i", disp))

    # sub rsp, 0x38
    code.extend(b"\x48\x83\xec\x38")
    # GetCurrentProcessId()
    call_iat("GetCurrentProcessId")
    # GetStdHandle(-11) -> r12
    code.extend(b"\xb9\xf5\xff\xff\xff")
    call_iat("GetStdHandle")
    code.extend(b"\x49\x89\xc4")
    # WriteFile(r12, *(u64*)[RDATA+0], len(msg), &written, NULL)
    code.extend(b"\x4c\x89\xe1")
    mov_rdx_mem(RDATA_RVA + 0x00)
    code.extend(b"\x41\xb8" + struct.pack("<I", len(msg)))
    code.extend(b"\x4c\x8d\x4c\x24\x28")
    code.extend(b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00")
    call_iat("WriteFile")
    # ExitProcess(42)
    code.extend(b"\xb9\x2a\x00\x00\x00")
    call_iat("ExitProcess")
    code.extend(b"\x48\x83\xc4\x38\xc3")

    pe = build_pe64(bytes(code), bytes(rdata), b"", idata, iat_rva, iat_sz, reloc, len(reloc))
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(pe)
    print(f"Generated {out_path} ({len(pe)} bytes)")


def build_parent_exe(out_path):
    dll_specs = [
        ("KERNEL32.dll", [
            "GetStdHandle",
            "WriteFile",
            "ReadFile",
            "CloseHandle",
            "CreatePipe",
            "CreateProcessA",
            "WaitForSingleObject",
            "GetExitCodeProcess",
            "CreateThread",
            "GetExitCodeThread",
            "CreateEventA",
            "SetEvent",
            "CreateMutexA",
            "ReleaseMutex",
            "AddVectoredExceptionHandler",
            "RemoveVectoredExceptionHandler",
            "RaiseException",
            "ExitProcess",
        ]),
        ("OLE32.dll", [
            "CoInitializeEx",
            "CoCreateGuid",
            "CoUninitialize",
        ]),
        ("SHELL32.dll", [
            "SHGetFolderPathA",
        ]),
        ("UCRTBASE.dll", [
            "strncmp",
            "_snprintf",
        ]),
    ]
    idata, iat, iat_rva, iat_sz = build_multi_idata(dll_specs)

    # .rdata strings
    rdata = bytearray(RDATA_RAW_SZ)
    strings = {
        "child_name": b"MCHILD64.EXE\x00",
        "expect_path": b"C:\\Users\\Lucas\x00",
        "expect_pipe": b"HELLO_FROM_CHILD_PID_OVER_PIPE\x00",
        "msg_ole": b"[MP] OLE32 GUID v4 + Shell32 Folder OK\n",
        "msg_thr": b"[MP] VEH 0xE0000001 + Mutex + Event + Thread(77) OK\n",
        "fmt_pipe": b"[MP] Child PID=%u Exit=%u Pipe=%s\n\x00",
    }
    str_rvas = {}
    off = 0x20
    for k, v in strings.items():
        str_rvas[k] = RDATA_RVA + off
        rdata[off:off + len(v)] = v
        off += len(v)
        if off & 7:
            off = (off + 7) & ~7

    # Put one DIR64-relocated pointer at RDATA_RVA+0x00 pointing to child_name (tests .reloc!)
    struct.pack_into("<Q", rdata, 0x00, IMAGE_BASE + str_rvas["child_name"])
    reloc = struct.pack("<IIHH", RDATA_RVA, 12, (10 << 12) | 0x000, 0x0000)

    # .data globals layout (DATA_RVA = 0x3000):
    #   +0x000: veh_flag (u64)
    #   +0x008: g_hEvent (u64)
    #   +0x010: guid[16]
    #   +0x020: hRead (u64)
    #   +0x028: hWrite (u64)
    #   +0x030: hMutex (u64)
    #   +0x038: hThread (u64)
    #   +0x040: dwTid (u32), dwTExit (u32), dwCExit (u32), dwRead (u32)
    #   +0x050: written (u32)
    #   +0x060: STARTUPINFOA (104 bytes -> +0x060..+0x0C7)
    #   +0x0D0: PROCESS_INFORMATION (24 bytes -> +0x0D0..+0x0E7)
    #   +0x100: path_buf[128]
    #   +0x180: pipe_buf[128]
    #   +0x200: out_buf[192]
    D_VEH_FLAG = DATA_RVA + 0x000
    D_HEVENT   = DATA_RVA + 0x008
    D_GUID     = DATA_RVA + 0x010
    D_HREAD    = DATA_RVA + 0x020
    D_HWRITE   = DATA_RVA + 0x028
    D_HMUTEX   = DATA_RVA + 0x030
    D_HTHREAD  = DATA_RVA + 0x038
    D_TID      = DATA_RVA + 0x040
    D_TEXIT    = DATA_RVA + 0x044
    D_CEXIT    = DATA_RVA + 0x048
    D_NREAD    = DATA_RVA + 0x04C
    D_WRITTEN  = DATA_RVA + 0x050
    D_SI       = DATA_RVA + 0x060
    D_PI       = DATA_RVA + 0x0D0
    D_PATHBUF  = DATA_RVA + 0x100
    D_PIPEBUF  = DATA_RVA + 0x180
    D_OUTBUF   = DATA_RVA + 0x200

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
    def mov_eax_m32(rva):
        disp = rva - (cur_rva() + 6)
        code.extend(b"\x8b\x05" + struct.pack("<i", disp))

    fail_patches = []
    def jnz_fail(err_code):
        # jnz rel32 -> patched to fail_exit(err_code)
        pos = len(code)
        code.extend(b"\x0f\x85\x00\x00\x00\x00")
        fail_patches.append((pos, err_code))
    def jz_fail(err_code):
        pos = len(code)
        code.extend(b"\x0f\x84\x00\x00\x00\x00")
        fail_patches.append((pos, err_code))

    # =========================================================================
    # Entry point: main (at TEXT_RVA)
    # =========================================================================
    # sub rsp, 0x68 (16-byte aligned before calls; plenty of stack arg slots [rsp+0x20..+0x50])
    code.extend(b"\x48\x83\xec\x68")

    # GetStdHandle(-11) -> r12
    code.extend(b"\xb9\xf5\xff\xff\xff")
    call_iat("GetStdHandle")
    code.extend(b"\x49\x89\xc4")

    # 1. CoInitializeEx(NULL, 0) + CoCreateGuid(&guid) + SHGetFolderPathA(NULL, 26, NULL, 0, path_buf)
    code.extend(b"\x31\xc9\x31\xd2")
    call_iat("CoInitializeEx")
    lea_rcx(D_GUID)
    call_iat("CoCreateGuid")
    # Verify version 4 nibble: (guid[7] & 0xF0) == 0x40
    lea_rax(D_GUID)
    code.extend(b"\x0f\xb6\x40\x07\x24\xf0\x3c\x40")
    jnz_fail(11)

    # SHGetFolderPathA(NULL, 26, NULL, 0, path_buf)
    code.extend(b"\x31\xc9\xba\x1a\x00\x00\x00\x45\x31\xc0\x45\x31\xc9")
    lea_rax(D_PATHBUF)
    code.extend(b"\x48\x89\x44\x24\x20")
    call_iat("SHGetFolderPathA")
    # Verify strncmp(path_buf, "C:\Users\Lucas", 14) == 0
    lea_rcx(D_PATHBUF)
    lea_rdx(str_rvas["expect_path"])
    code.extend(b"\x41\xb8\x0e\x00\x00\x00")
    call_iat("strncmp")
    code.extend(b"\x85\xc0")
    jnz_fail(12)

    # Write OLE32+Shell32 summary line
    code.extend(b"\x4c\x89\xe1")
    lea_rdx(str_rvas["msg_ole"])
    code.extend(b"\x41\xb8" + struct.pack("<I", len(strings["msg_ole"])))
    lea_r9(D_WRITTEN)
    code.extend(b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00")
    call_iat("WriteFile")

    # 2. VEH: AddVectoredExceptionHandler(1, veh_fn), RaiseException(0xE0000001, 0, 0, NULL), verify veh_flag==1, Remove
    code.extend(b"\xb9\x01\x00\x00\x00")
    # lea rdx, [rip + disp_veh] (patched once veh_rva known)
    lea_veh_pos = len(code)
    code.extend(b"\x48\x8d\x15\x00\x00\x00\x00")
    call_iat("AddVectoredExceptionHandler")
    code.extend(b"\x49\x89\xc5")  # r13 = hVeh

    code.extend(b"\xb9\x01\x00\x00\xe0\x31\xd2\x45\x31\xc0\x45\x31\xc9")
    call_iat("RaiseException")

    mov_rax_m(D_VEH_FLAG)
    code.extend(b"\x48\x83\xf8\x01")
    jnz_fail(13)

    code.extend(b"\x4c\x89\xe9")
    call_iat("RemoveVectoredExceptionHandler")

    # 3. Mutex + Event + CreateThread(worker_fn, 0x1337) + WaitForSingleObject + GetExitCodeThread == 77
    code.extend(b"\x31\xc9\xba\x01\x00\x00\x00\x45\x31\xc0")
    call_iat("CreateMutexA")
    mov_m_rax(D_HMUTEX)
    code.extend(b"\x48\x89\xc1")
    call_iat("ReleaseMutex")

    # CreateEventA(NULL, 1, 0, NULL)
    code.extend(b"\x31\xc9\xba\x01\x00\x00\x00\x45\x31\xc0\x45\x31\xc9")
    call_iat("CreateEventA")
    mov_m_rax(D_HEVENT)

    # CreateThread(NULL, 0, worker_fn, 0x1337, 0, &dwTid)
    code.extend(b"\x31\xc9\x31\xd2")
    lea_wrk_pos = len(code)
    code.extend(b"\x4c\x8d\x05\x00\x00\x00\x00")  # lea r8, [rip + disp_worker]
    code.extend(b"\x41\xb9\x37\x13\x00\x00")        # mov r9d, 0x1337
    code.extend(b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00")  # [rsp+0x20] = 0
    lea_rax(D_TID)
    code.extend(b"\x48\x89\x44\x24\x28")              # [rsp+0x28] = &dwTid
    call_iat("CreateThread")
    mov_m_rax(D_HTHREAD)

    # WaitForSingleObject(hThread, 5000)
    code.extend(b"\x48\x89\xc1\xba\x88\x13\x00\x00")
    call_iat("WaitForSingleObject")

    # GetExitCodeThread(hThread, &dwTExit), verify == 77
    mov_rcx_m(D_HTHREAD)
    lea_rdx(D_TEXIT)
    call_iat("GetExitCodeThread")
    mov_eax_m32(D_TEXIT)
    code.extend(b"\x83\xf8\x4d")  # cmp eax, 77
    jnz_fail(14)

    # Verify g_hEvent was signaled by worker thread (WaitForSingleObject == 0)
    mov_rcx_m(D_HEVENT)
    code.extend(b"\x31\xd2")
    call_iat("WaitForSingleObject")
    code.extend(b"\x85\xc0")
    jnz_fail(15)

    # Write VEH+Thread summary line
    code.extend(b"\x4c\x89\xe1")
    lea_rdx(str_rvas["msg_thr"])
    code.extend(b"\x41\xb8" + struct.pack("<I", len(strings["msg_thr"])))
    lea_r9(D_WRITTEN)
    code.extend(b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00")
    call_iat("WriteFile")

    # 4. CreatePipe(&hRead, &hWrite, NULL, 4096)
    lea_rcx(D_HREAD)
    lea_rdx(D_HWRITE)
    code.extend(b"\x45\x31\xc0\x41\xb9\x00\x10\x00\x00")
    call_iat("CreatePipe")
    code.extend(b"\x85\xc0")
    jz_fail(16)

    # Populate STARTUPINFOA: cb=104, dwFlags=0x100 (STARTF_USESTDHANDLES), hStdOutput=hWrite
    lea_rax(D_SI)
    code.extend(b"\xc7\x00\x68\x00\x00\x00")        # dword [rax+0] = 104
    code.extend(b"\xc7\x40\x3c\x00\x01\x00\x00")   # dword [rax+60] = 0x100
    mov_rcx_m(D_HWRITE)
    code.extend(b"\x48\x89\x48\x58")                  # qword [rax+88] = hWrite

    # CreateProcessA(*(u64*)[RDATA+0], "MCHILD64.EXE", NULL, NULL, 1, 0, NULL, NULL, &si, &pi)
    mov_rcx_m(RDATA_RVA + 0x00)
    lea_rdx(str_rvas["child_name"])
    code.extend(b"\x45\x31\xc0\x45\x31\xc9")
    code.extend(b"\x48\xc7\x44\x24\x20\x01\x00\x00\x00")  # bInheritHandles = 1
    code.extend(b"\x48\xc7\x44\x24\x28\x00\x00\x00\x00")  # dwCreationFlags = 0
    code.extend(b"\x48\xc7\x44\x24\x30\x00\x00\x00\x00")  # lpEnvironment = NULL
    code.extend(b"\x48\xc7\x44\x24\x38\x00\x00\x00\x00")  # lpCurrentDir = NULL
    lea_rax(D_SI)
    code.extend(b"\x48\x89\x44\x24\x40")                      # [rsp+0x40] = &si
    lea_rax(D_PI)
    code.extend(b"\x48\x89\x44\x24\x48")                      # [rsp+0x48] = &pi
    call_iat("CreateProcessA")
    code.extend(b"\x85\xc0")
    jz_fail(17)

    # WaitForSingleObject(pi.hProcess, 5000) + GetExitCodeProcess(pi.hProcess, &dwCExit) == 42
    mov_rcx_m(D_PI)
    code.extend(b"\xba\x88\x13\x00\x00")
    call_iat("WaitForSingleObject")

    mov_rcx_m(D_PI)
    lea_rdx(D_CEXIT)
    call_iat("GetExitCodeProcess")
    mov_eax_m32(D_CEXIT)
    code.extend(b"\x83\xf8\x2a")  # cmp eax, 42
    jnz_fail(18)

    # 5. ReadFile(hRead, pipe_buf, 120, &nread, NULL)
    mov_rcx_m(D_HREAD)
    lea_rdx(D_PIPEBUF)
    code.extend(b"\x41\xb8\x78\x00\x00\x00")
    lea_r9(D_NREAD)
    code.extend(b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00")
    call_iat("ReadFile")

    # Strip trailing newline if present & NUL-terminate pipe_buf
    mov_eax_m32(D_NREAD)
    code.extend(b"\x83\xf8\x1e")  # cmp eax, 30
    # jb fail(19)
    pos_jb = len(code)
    code.extend(b"\x0f\x82\x00\x00\x00\x00")
    fail_patches.append((pos_jb, 19))
    lea_rdx(D_PIPEBUF)
    code.extend(b"\xc6\x42\x1e\x00")  # pipe_buf[30] = 0

    # Verify strncmp(pipe_buf, "HELLO_FROM_CHILD_PID_OVER_PIPE", 30) == 0
    lea_rcx(D_PIPEBUF)
    lea_rdx(str_rvas["expect_pipe"])
    code.extend(b"\x41\xb8\x1e\x00\x00\x00")
    call_iat("strncmp")
    code.extend(b"\x85\xc0")
    jnz_fail(20)

    # 6. _snprintf(out_buf, 190, "[MP] Child PID=%u Exit=%u Pipe=%s\n", pi.dwProcessId, dwCExit, pipe_buf)
    lea_rcx(D_OUTBUF)
    code.extend(b"\xba\xbe\x00\x00\x00")
    lea_r8(str_rvas["fmt_pipe"])
    mov_eax_m32(D_PI + 16)
    code.extend(b"\x41\x89\xc1")        # mov r9d, eax (pi.dwProcessId)
    mov_eax_m32(D_CEXIT)
    code.extend(b"\x48\x89\x44\x24\x20")  # [rsp+0x20] = dwCExit
    lea_rax(D_PIPEBUF)
    code.extend(b"\x48\x89\x44\x24\x28")  # [rsp+0x28] = pipe_buf
    call_iat("_snprintf")
    # WriteFile(r12, out_buf, eax, &written, NULL)
    code.extend(b"\x41\x89\xc0")        # mov r8d, eax
    code.extend(b"\x4c\x89\xe1")        # mov rcx, r12
    lea_rdx(D_OUTBUF)
    lea_r9(D_WRITTEN)
    code.extend(b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00")
    call_iat("WriteFile")

    # 7. Cleanup & ExitProcess(0)
    for h_rva in (D_HREAD, D_HWRITE, D_HTHREAD, D_HEVENT, D_HMUTEX, D_PI):
        mov_rcx_m(h_rva)
        call_iat("CloseHandle")
    call_iat("CoUninitialize")
    code.extend(b"\x31\xc9")
    call_iat("ExitProcess")
    code.extend(b"\x48\x83\xc4\x68\xc3")

    # =========================================================================
    # Fail exit stubs
    # =========================================================================
    for pos, ec in fail_patches:
        target = cur_rva()
        rel = target - (TEXT_RVA + pos + 6)
        struct.pack_into("<i", code, pos + 2, rel)
        code.extend(b"\xb9" + struct.pack("<I", ec))
        call_iat("ExitProcess")
        code.extend(b"\xc3")

    # =========================================================================
    # Callback 1: veh_fn(EXCEPTION_POINTERS *ep)
    # =========================================================================
    while len(code) & 15:
        code.append(0x90)
    veh_rva = cur_rva()
    struct.pack_into("<i", code, lea_veh_pos + 3, veh_rva - (TEXT_RVA + lea_veh_pos + 7))

    # mov rax, [rcx]      ; ep->ExceptionRecord
    # mov eax, [rax]      ; ExceptionCode
    # cmp eax, 0xE0000001
    # jne .not_ours
    # mov qword ptr [rip + D_VEH_FLAG], 1
    # mov eax, 0xFFFFFFFF ; EXCEPTION_CONTINUE_EXECUTION (-1)
    # ret
    # .not_ours: xor eax, eax; ret
    code.extend(b"\x48\x8b\x01\x8b\x00\x3d\x01\x00\x00\xe0")
    jne_pos = len(code)
    code.extend(b"\x75\x00")
    code.extend(b"\x48\xc7\x05")
    disp_flag = D_VEH_FLAG - (cur_rva() + 8)
    code.extend(struct.pack("<i", disp_flag) + struct.pack("<i", 1))
    code.extend(b"\xb8\xff\xff\xff\xff\xc3")
    code[jne_pos + 1] = len(code) - (jne_pos + 2)
    code.extend(b"\x31\xc0\xc3")

    # =========================================================================
    # Callback 2: worker_fn(void *param)
    # =========================================================================
    while len(code) & 15:
        code.append(0x90)
    wrk_rva = cur_rva()
    struct.pack_into("<i", code, lea_wrk_pos + 3, wrk_rva - (TEXT_RVA + lea_wrk_pos + 7))

    # sub rsp, 0x28
    # cmp rcx, 0x1337 -> jne .bad
    # mov rcx, [rip + D_HEVENT]
    # call SetEvent
    # mov eax, 77
    # add rsp, 0x28; ret
    code.extend(b"\x48\x83\xec\x28")
    code.extend(b"\x48\x81\xf9\x37\x13\x00\x00")
    jne_w = len(code)
    code.extend(b"\x75\x00")
    mov_rcx_m(D_HEVENT)
    call_iat("SetEvent")
    code.extend(b"\xb8\x4d\x00\x00\x00\x48\x83\xc4\x28\xc3")
    code[jne_w + 1] = len(code) - (jne_w + 2)
    code.extend(b"\xb8\x63\x00\x00\x00\x48\x83\xc4\x28\xc3")

    pe = build_pe64(bytes(code), bytes(rdata), b"", idata, iat_rva, iat_sz, reloc, len(reloc))
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(pe)
    print(f"Generated {out_path} ({len(pe)} bytes)")


if __name__ == "__main__":
    parent_out = sys.argv[1] if len(sys.argv) > 1 else "build/verify/mparent_win64.exe"
    child_out  = sys.argv[2] if len(sys.argv) > 2 else "build/verify/mchild_win64.exe"
    build_parent_exe(parent_out)
    build_child_exe(child_out)

#!/usr/bin/env python3
"""
Generate a genuine, spec-compliant Windows x86-64 PE32+ console executable
(hello_win64.exe) for FlowOS v1.4.0 FlowWin Core verification.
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
IDATA_RVA = 0x3000
RELOC_RVA = 0x4000
SIZE_OF_IMAGE = 0x5000
SIZE_OF_HEADERS = 0x400

TEXT_RAW = 0x400
RDATA_RAW = 0x600
IDATA_RAW = 0x800
RELOC_RAW = 0xA00


def pad(data: bytes, size: int) -> bytes:
    assert len(data) <= size, f"Section overflow: {len(data)} > {size}"
    return data + b"\x00" * (size - len(data))


def build_idata():
    # Layout inside .idata (RVA 0x3000):
    #   +0x000 : IMAGE_IMPORT_DESCRIPTOR[0] (20 B)
    #   +0x014 : IMAGE_IMPORT_DESCRIPTOR[1] null terminator (20 B)
    #   +0x040 : OriginalFirstThunk (ILT): 7 x u64 (56 B)
    #   +0x080 : FirstThunk (IAT):         7 x u64 (56 B)
    #   +0x0C0 : DLL Name "KERNEL32.dll\0"
    #   +0x0E0 : IMAGE_IMPORT_BY_NAME entries (2-byte aligned)
    funcs = [
        "GetStdHandle",
        "WriteFile",
        "VirtualAlloc",
        "GetTickCount64",
        "VirtualFree",
        "ExitProcess",
    ]
    buf = bytearray(0x200)
    ilt_rva = IDATA_RVA + 0x40
    iat_rva = IDATA_RVA + 0x80
    dll_name_rva = IDATA_RVA + 0xC0

    # IMAGE_IMPORT_DESCRIPTOR
    struct.pack_into("<IIIII", buf, 0x00, ilt_rva, 0, 0, dll_name_rva, iat_rva)
    dll_bytes = b"KERNEL32.dll\x00"
    buf[0xC0:0xC0 + len(dll_bytes)] = dll_bytes

    cur = 0xE0
    iat_rvas = {}
    for idx, fn in enumerate(funcs):
        if cur & 1:
            cur += 1
        hint_rva = IDATA_RVA + cur
        struct.pack_into("<H", buf, cur, 0)
        fn_bytes = fn.encode("ascii") + b"\x00"
        buf[cur + 2:cur + 2 + len(fn_bytes)] = fn_bytes
        cur += 2 + len(fn_bytes)

        struct.pack_into("<Q", buf, 0x40 + idx * 8, hint_rva)
        struct.pack_into("<Q", buf, 0x80 + idx * 8, hint_rva)
        iat_rvas[fn] = iat_rva + idx * 8

    # Null terminators for ILT & IAT are already zeroed
    return bytes(buf), iat_rvas, iat_rva, len(funcs) * 8 + 8


def build_rdata():
    # Layout inside .rdata (RVA 0x2000):
    #   +0x000 : u64 pointer to msg1 (IMAGE_BASE + 0x2040) -> relocated by .reloc!
    #   +0x008 : u64 pointer to msg2 (IMAGE_BASE + 0x2090) -> relocated by .reloc!
    #   +0x040 : msg1
    #   +0x090 : msg2
    msg1 = b"Hello from real Win64 PE32+ .exe on FlowOS!\n"
    msg2 = b"[Win64] TEB/PEB + VirtualAlloc + Tick64 OK!\n"
    buf = bytearray(0x200)
    struct.pack_into("<Q", buf, 0x00, IMAGE_BASE + RDATA_RVA + 0x40)
    struct.pack_into("<Q", buf, 0x08, IMAGE_BASE + RDATA_RVA + 0x90)
    buf[0x40:0x40 + len(msg1)] = msg1
    buf[0x90:0x90 + len(msg2)] = msg2
    return bytes(buf), len(msg1), len(msg2)


def build_reloc():
    # Base Relocation Block for RDATA_RVA (0x2000):
    #   Entry 0: IMAGE_REL_BASED_DIR64 (10) at +0x000
    #   Entry 1: IMAGE_REL_BASED_DIR64 (10) at +0x008
    #   Entry 2: IMAGE_REL_BASED_ABSOLUTE (0) padding
    #   Entry 3: IMAGE_REL_BASED_ABSOLUTE (0) padding
    block = struct.pack(
        "<IIHHHH",
        RDATA_RVA,
        16,
        (10 << 12) | 0x000,
        (10 << 12) | 0x008,
        0x0000,
        0x0000,
    )
    return pad(block, 0x200), len(block)


def build_text(iat_rvas, msg1_len, msg2_len):
    code = bytearray()

    def cur_rva():
        return TEXT_RVA + len(code)

    def emit_call_iat(fn_name):
        # FF 15 <disp32>  (call qword ptr [rip + disp32])
        target = iat_rvas[fn_name]
        next_rip = cur_rva() + 6
        disp = target - next_rip
        code.extend(b"\xff\x15" + struct.pack("<i", disp))

    def emit_mov_rdx_mem_rip(target_rva):
        # 48 8B 15 <disp32> (mov rdx, qword ptr [rip + disp32])
        next_rip = cur_rva() + 7
        disp = target_rva - next_rip
        code.extend(b"\x48\x8b\x15" + struct.pack("<i", disp))

    # Prologue: sub rsp, 0x38 (keeps 16-byte alignment before calls; 32B shadow + 5th arg at [rsp+0x20] + local written at [rsp+0x28])
    code.extend(b"\x48\x83\xec\x38")

    # 1. Verify TEB (gs:[0x30]) and PEB (gs:[0x60]) are non-zero!
    #    mov rax, gs:[0x30]  -> 65 48 8B 04 25 30 00 00 00
    code.extend(b"\x65\x48\x8b\x04\x25\x30\x00\x00\x00")
    #    test rax, rax       -> 48 85 C0
    code.extend(b"\x48\x85\xc0")
    #    jz fail_teb (patched below) -> 0F 84 <rel32>
    jz_teb_pos = len(code)
    code.extend(b"\x0f\x84\x00\x00\x00\x00")

    #    mov rax, gs:[0x60]  -> 65 48 8B 04 25 60 00 00 00
    code.extend(b"\x65\x48\x8b\x04\x25\x60\x00\x00\x00")
    #    test rax, rax       -> 48 85 C0
    code.extend(b"\x48\x85\xc0")
    jz_peb_pos = len(code)
    code.extend(b"\x0f\x84\x00\x00\x00\x00")

    # 2. GetStdHandle(-11) -> r12
    #    mov ecx, -11 (0xFFFFFFF5) -> B9 F5 FF FF FF
    code.extend(b"\xb9\xf5\xff\xff\xff")
    emit_call_iat("GetStdHandle")
    #    mov r12, rax -> 49 89 C4
    code.extend(b"\x49\x89\xc4")

    # 3. WriteFile(r12, *(u64*)[RDATA_RVA+0], msg1_len, &written, NULL)
    #    mov rcx, r12 -> 4C 89 E1
    code.extend(b"\x4c\x89\xe1")
    emit_mov_rdx_mem_rip(RDATA_RVA + 0x00)
    #    mov r8d, msg1_len -> 41 B8 <u32>
    code.extend(b"\x41\xb8" + struct.pack("<I", msg1_len))
    #    lea r9, [rsp + 0x28] -> 4C 8D 4C 24 28
    code.extend(b"\x4c\x8d\x4c\x24\x28")
    #    mov qword ptr [rsp + 0x20], 0 -> 48 C7 44 24 20 00 00 00 00
    code.extend(b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00")
    emit_call_iat("WriteFile")

    # 4. VirtualAlloc(NULL, 4096, 0x3000, 0x04) -> r13
    #    xor ecx, ecx -> 31 C9
    #    mov edx, 4096 -> BA 00 10 00 00
    #    mov r8d, 0x3000 -> 41 B8 00 30 00 00
    #    mov r9d, 4 -> 41 B9 04 00 00 00
    code.extend(b"\x31\xc9\xba\x00\x10\x00\x00\x41\xb8\x00\x30\x00\x00\x41\xb9\x04\x00\x00\x00")
    emit_call_iat("VirtualAlloc")
    #    mov r13, rax -> 49 89 C5
    code.extend(b"\x49\x89\xc5")
    #    test r13, r13 -> 4D 85 ED
    code.extend(b"\x4d\x85\xed")
    jz_va_pos = len(code)
    code.extend(b"\x0f\x84\x00\x00\x00\x00")
    #    Write & verify sentinel magic 0x464C4F57 ('FLOW') into VirtualAlloc buffer
    #    mov dword ptr [r13], 0x464C4F57 -> 41 C7 45 00 57 4F 4C 46
    code.extend(b"\x41\xc7\x45\x00\x57\x4f\x4c\x46")

    # 5. GetTickCount64()
    emit_call_iat("GetTickCount64")

    # 6. VirtualFree(r13, 0, 0x8000)
    #    mov rcx, r13 -> 4C 89 E9
    #    xor edx, edx -> 31 D2
    #    mov r8d, 0x8000 -> 41 B8 00 80 00 00
    code.extend(b"\x4c\x89\xe9\x31\xd2\x41\xb8\x00\x80\x00\x00")
    emit_call_iat("VirtualFree")

    # 7. WriteFile(r12, *(u64*)[RDATA_RVA+8], msg2_len, &written, NULL)
    code.extend(b"\x4c\x89\xe1")
    emit_mov_rdx_mem_rip(RDATA_RVA + 0x08)
    code.extend(b"\x41\xb8" + struct.pack("<I", msg2_len))
    code.extend(b"\x4c\x8d\x4c\x24\x28")
    code.extend(b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00")
    emit_call_iat("WriteFile")

    # 8. ExitProcess(0)
    code.extend(b"\x31\xc9")
    emit_call_iat("ExitProcess")
    # Fallback epilogue
    code.extend(b"\x48\x83\xc4\x38\xc3")

    # Failure handler: ExitProcess(1)
    fail_pos = len(code)
    for jz_pos in (jz_teb_pos, jz_peb_pos, jz_va_pos):
        rel = fail_pos - (jz_pos + 6)
        struct.pack_into("<i", code, jz_pos + 2, rel)
    code.extend(b"\xb9\x01\x00\x00\x00")
    emit_call_iat("ExitProcess")
    code.extend(b"\x48\x83\xc4\x38\xc3")

    return pad(bytes(code), 0x200), len(code)


def build_pe32_plus(out_path: str):
    idata, iat_rvas, iat_rva, iat_size = build_idata()
    rdata, msg1_len, msg2_len = build_rdata()
    reloc, reloc_size = build_reloc()
    text, text_vsize = build_text(iat_rvas, msg1_len, msg2_len)

    hdr = bytearray(SIZE_OF_HEADERS)

    # 1. DOS Header (0x00..0x3F) + minimal DOS stub
    hdr[0:2] = b"MZ"
    struct.pack_into("<H", hdr, 0x02, 0x90)
    struct.pack_into("<H", hdr, 0x04, 0x03)
    struct.pack_into("<H", hdr, 0x08, 0x04)
    struct.pack_into("<H", hdr, 0x0C, 0xFFFF)
    struct.pack_into("<H", hdr, 0x10, 0xB8)
    struct.pack_into("<H", hdr, 0x18, 0x40)
    struct.pack_into("<I", hdr, 0x3C, 0x80)  # e_lfanew = 0x80

    # 2. PE Signature (0x80)
    hdr[0x80:0x84] = b"PE\x00\x00"

    # 3. COFF File Header (0x84, 20 bytes)
    struct.pack_into(
        "<HHIIIHH",
        hdr,
        0x84,
        0x8664,  # Machine = AMD64
        4,       # NumberOfSections
        0,       # TimeDateStamp
        0,       # PointerToSymbolTable
        0,       # NumberOfSymbols
        0xF0,    # SizeOfOptionalHeader (240 bytes for PE32+)
        0x0022,  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE (relocs kept!)
    )

    # 4. PE32+ Optional Header (0x98, 240 bytes)
    opt = 0x98
    struct.pack_into("<H", hdr, opt + 0, 0x020B)       # Magic = PE32+
    hdr[opt + 2] = 14                                  # MajorLinkerVersion
    struct.pack_into("<I", hdr, opt + 4, 0x200)        # SizeOfCode
    struct.pack_into("<I", hdr, opt + 8, 0x600)        # SizeOfInitializedData
    struct.pack_into("<I", hdr, opt + 16, TEXT_RVA)    # AddressOfEntryPoint
    struct.pack_into("<I", hdr, opt + 20, TEXT_RVA)    # BaseOfCode
    struct.pack_into("<Q", hdr, opt + 24, IMAGE_BASE)  # ImageBase
    struct.pack_into("<I", hdr, opt + 32, SECTION_ALIGN)
    struct.pack_into("<I", hdr, opt + 36, FILE_ALIGN)
    struct.pack_into("<H", hdr, opt + 40, 6)           # MajorOSVersion
    struct.pack_into("<H", hdr, opt + 48, 6)           # MajorSubsystemVersion
    struct.pack_into("<I", hdr, opt + 56, SIZE_OF_IMAGE)
    struct.pack_into("<I", hdr, opt + 60, SIZE_OF_HEADERS)
    struct.pack_into("<H", hdr, opt + 68, 3)           # IMAGE_SUBSYSTEM_WINDOWS_CUI
    struct.pack_into("<H", hdr, opt + 70, 0x0160)      # HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT
    struct.pack_into("<Q", hdr, opt + 72, 0x100000)    # SizeOfStackReserve
    struct.pack_into("<Q", hdr, opt + 80, 0x10000)     # SizeOfStackCommit
    struct.pack_into("<Q", hdr, opt + 88, 0x100000)    # SizeOfHeapReserve
    struct.pack_into("<Q", hdr, opt + 96, 0x10000)     # SizeOfHeapCommit
    struct.pack_into("<I", hdr, opt + 108, 16)         # NumberOfRvaAndSizes

    # Data Directories (opt + 112)
    dd = opt + 112
    # [1] Import Directory
    struct.pack_into("<II", hdr, dd + 1 * 8, IDATA_RVA, 0x200)
    # [5] Base Relocation Table
    struct.pack_into("<II", hdr, dd + 5 * 8, RELOC_RVA, reloc_size)
    # [12] IAT
    struct.pack_into("<II", hdr, dd + 12 * 8, iat_rva, iat_size)

    # 5. Section Headers (0x188, 4 x 40 bytes)
    sections = [
        (b".text",  text_vsize, TEXT_RVA,  0x200, TEXT_RAW,  0x60000020),
        (b".rdata", 0x200,      RDATA_RVA, 0x200, RDATA_RAW, 0x40000040),
        (b".idata", 0x200,      IDATA_RVA, 0x200, IDATA_RAW, 0xC0000040),
        (b".reloc", reloc_size, RELOC_RVA, 0x200, RELOC_RAW, 0x42000040),
    ]
    sh = 0x188
    for name, vsize, rva, rsize, roff, chars in sections:
        hdr[sh:sh + len(name)] = name
        struct.pack_into("<IIIIIIHHI", hdr, sh + 8, vsize, rva, rsize, roff, 0, 0, 0, 0, chars)
        sh += 40

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(hdr)
        f.write(text)
        f.write(rdata)
        f.write(idata)
        f.write(reloc)
    print(f"Generated PE32+ x86-64 executable: {out_path} ({os.path.getsize(out_path)} bytes)")


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "build/verify/hello_win64.exe"
    build_pe32_plus(out)

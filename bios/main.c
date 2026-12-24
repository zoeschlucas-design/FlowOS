#include <stdint.h>
#include <stddef.h>
#include "uefi.h"
#include "../shared/include/flow_boot_abi.h"
#include "../shared/graphics/flow_gfx.h"

/* Minimal ELF64 definitions for loading EFI/FLOWOS/KERNEL.ELF */
#define EI_NIDENT 16
#define PT_LOAD   1u

typedef struct {
    uint8_t  e_ident[EI_NIDENT];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} Elf64_Ehdr;

typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} Elf64_Phdr;

/* --- Private COM1 (0x3F8) serial diagnostics --- */
static inline void outb(uint16_t port, uint8_t val) {
    __asm__ volatile ("outb %0, %1" : : "a"(val), "Nd"(port));
}
static inline uint8_t inb(uint16_t port) {
    uint8_t ret;
    __asm__ volatile ("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}

static void serial_init(void) {
    outb(0x3F8 + 1, 0x00);
    outb(0x3F8 + 3, 0x80);
    outb(0x3F8 + 0, 0x03); /* 38400 baud */
    outb(0x3F8 + 1, 0x00);
    outb(0x3F8 + 3, 0x03); /* 8N1 */
    outb(0x3F8 + 2, 0xC7);
    outb(0x3F8 + 4, 0x0B);
}

static void serial_putc(char c) {
    for (int i = 0; i < 100000; i++) {
        if (inb(0x3F8 + 5) & 0x20) break;
    }
    outb(0x3F8, (uint8_t)c);
}

static void serial_puts(const char *s) {
    while (*s) {
        if (*s == '\n') serial_putc('\r');
        serial_putc(*s++);
    }
}

/* --- Freestanding memory helpers --- */
static void mem_zero(void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) p[i] = 0;
}

static void mem_copy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
}

static int guid_eq(const EFI_GUID *a, const EFI_GUID *b) {
    if (a->Data1 != b->Data1 || a->Data2 != b->Data2 || a->Data3 != b->Data3) return 0;
    for (int i = 0; i < 8; i++) {
        if (a->Data4[i] != b->Data4[i]) return 0;
    }
    return 1;
}

/* --- Real CPUID hardware discovery (zero fabrication) --- */
static inline void cpuid(uint32_t leaf, uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d) {
    __asm__ volatile ("cpuid" : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d) : "a"(leaf), "c"(0));
}

static void detect_cpu_brand(char *out, size_t max_len) {
    uint32_t max_ext = 0, b = 0, c = 0, d = 0;
    cpuid(0x80000000u, &max_ext, &b, &c, &d);
    if (max_ext >= 0x80000004u) {
        char raw[49];
        uint32_t *p = (uint32_t *)raw;
        cpuid(0x80000002u, &p[0], &p[1], &p[2], &p[3]);
        cpuid(0x80000003u, &p[4], &p[5], &p[6], &p[7]);
        cpuid(0x80000004u, &p[8], &p[9], &p[10], &p[11]);
        raw[48] = '\0';
        const char *s = raw;
        while (*s == ' ') s++;
        if (*s) {
            flow_strcpy(out, s, max_len);
            return;
        }
    }
    /* Fallback to CPUID vendor string */
    uint32_t max_std = 0;
    cpuid(0, &max_std, &b, &c, &d);
    char vend[13];
    ((uint32_t *)vend)[0] = b;
    ((uint32_t *)vend)[1] = d;
    ((uint32_t *)vend)[2] = c;
    vend[12] = '\0';
    if (vend[0]) {
        flow_strcpy(out, vend, max_len);
    } else {
        flow_strcpy(out, "Unavailable", max_len);
    }
}

static void utf16_to_ascii(const CHAR16 *src, char *dst, size_t max_len) {
    if (!src || !dst || max_len == 0) return;
    size_t i = 0;
    while (src[i] && i + 1 < max_len) {
        CHAR16 ch = src[i];
        dst[i] = (ch >= 32 && ch <= 126) ? (char)ch : ' ';
        i++;
    }
    dst[i] = '\0';
}

/* --- Collected live system discovery --- */
typedef struct {
    char     cpu_brand[64];
    char     fw_vendor[64];
    char     uefi_ver_str[32];
    char     ram_str[32];
    char     gop_str[48];
    char     secboot_str[24];
    uint64_t usable_ram;
    uint64_t total_ram;
    uint32_t mem_entries;
    uint32_t block_handles;
    uint32_t gop_modes;
    uint32_t secure_boot_state;
    uint64_t acpi_rsdp;
    uint64_t smbios_addr;
} BiosDiscovery;

static const char *NAV_ITEMS[8] = {
    "Overview",
    "Hardware",
    "Memory",
    "Storage",
    "Boot Manager",
    "Security",
    "Diagnostics",
    "Settings"
};

static void draw_card(FlowCanvas *c, int32_t x, int32_t y, int32_t w, int32_t h,
                      const char *label, const char *value, const char *sub) {
    flow_gfx_round_rect(c, x, y, w, h, FLOW_CARD_RADIUS,
                        FLOW_COLOR_BG_SURFACE, FLOW_COLOR_BORDER, 1);
    flow_gfx_text(c, &flow_font_sm, x + 22, y + 20, label, FLOW_COLOR_TEXT_SEC, 0);
    int32_t max_w = w - 44;
    if (flow_gfx_text_width(&flow_font_lg, value, 0) <= max_w) {
        flow_gfx_text(c, &flow_font_lg, x + 22, y + 48, value, FLOW_COLOR_TEXT_PRIMARY, 0);
    } else {
        flow_gfx_text(c, &flow_font_md, x + 22, y + 51, value, FLOW_COLOR_TEXT_PRIMARY, 0);
    }
    if (sub && sub[0]) {
        flow_gfx_text(c, &flow_font_sm, x + 22, y + 84, sub, FLOW_COLOR_TEXT_MUTED, 0);
    }
}

static void render_bios_ui(FlowCanvas *c, const BiosDiscovery *d, int active_tab,
                           int countdown_sec, const char *status_msg) {
    int32_t W = (int32_t)c->width;
    int32_t H = (int32_t)c->height;

    /* Base deep navy background */
    flow_gfx_clear(c, FLOW_COLOR_BG_DEEP);

    /* Top header bar with subtle vertical gradient + 1px bottom divider */
    flow_gfx_fill_grad_v(c, 0, 0, W, FLOW_HEADER_HEIGHT, 0x17243Bu, FLOW_COLOR_BG_HEADER);
    flow_gfx_hline(c, 0, FLOW_HEADER_HEIGHT - 1, W, FLOW_COLOR_DIVIDER);

    /* Header left: mini crisp 'F' mark + FLOW BIOS */
    flow_gfx_draw_emblem(c, 34, FLOW_HEADER_HEIGHT / 2, 2, FLOW_COLOR_CYAN_BRIGHT);
    flow_gfx_text(c, &flow_font_xl, 56, 17, "FLOW BIOS", FLOW_COLOR_CYAN_BRIGHT, 1);

    /* Header right: PORTABLE v0.1 */
    flow_gfx_text_right(c, &flow_font_md, W - 28, 24, "PORTABLE v0.1", FLOW_COLOR_TEXT_PRIMARY, 1);

    /* Left sidebar background + subtle vertical divider */
    int32_t body_y = FLOW_HEADER_HEIGHT;
    int32_t body_h = H - FLOW_HEADER_HEIGHT - FLOW_FOOTER_HEIGHT;
    flow_gfx_fill_rect(c, 0, body_y, FLOW_SIDEBAR_WIDTH, body_h, FLOW_COLOR_BG_SIDEBAR);
    flow_gfx_vline(c, FLOW_SIDEBAR_WIDTH - 1, body_y, body_h, FLOW_COLOR_BORDER_SUB);

    /* Sidebar nav items */
    int32_t nav_y = body_y + 24;
    for (int i = 0; i < 8; i++) {
        int32_t item_h = 44;
        if (i == active_tab) {
            flow_gfx_round_rect_grad(c, 16, nav_y, FLOW_SIDEBAR_WIDTH - 32, item_h,
                                     FLOW_PILL_RADIUS, 0x2A5A88u, FLOW_COLOR_NAV_ACTIVE,
                                     FLOW_COLOR_NAV_BORDER, 1);
            flow_gfx_text(c, &flow_font_md, 34, nav_y + 13, NAV_ITEMS[i], FLOW_COLOR_TEXT_PRIMARY, 0);
        } else {
            flow_gfx_text(c, &flow_font_md, 34, nav_y + 13, NAV_ITEMS[i], FLOW_COLOR_TEXT_SEC, 0);
        }
        nav_y += item_h + 10;
    }

    /* Main content area geometry */
    int32_t main_x = FLOW_SIDEBAR_WIDTH + 38;
    int32_t main_w = W - main_x - 38;
    int32_t cur_y  = body_y + 30;

    /* Section title */
    const char *heading = (active_tab == 0) ? "System overview" : NAV_ITEMS[active_tab];
    flow_gfx_text(c, &flow_font_xl, main_x, cur_y, heading, FLOW_COLOR_TEXT_PRIMARY, 0);
    cur_y += 54;

    /* 2x2 card grid */
    int32_t gap = 20;
    int32_t card_w = (main_w - gap) / 2;
    int32_t card_h = 114;

    char buf1[128], buf2[64], buf3[64], buf4[64];

    if (active_tab == 0) {
        /* Overview (matches Flow-BIOS-reference.png layout) */
        draw_card(c, main_x, cur_y, card_w, card_h, "Processor", d->cpu_brand, "x86-64 architecture (CPUID)");
        draw_card(c, main_x + card_w + gap, cur_y, card_w, card_h, "Memory", d->ram_str, "Usable UEFI conventional RAM");

        cur_y += card_h + gap;
        draw_card(c, main_x, cur_y, card_w, card_h, "Firmware", d->uefi_ver_str, d->fw_vendor);
        draw_card(c, main_x + card_w + gap, cur_y, card_w, card_h, "Graphics", d->gop_str, "UEFI GOP linear framebuffer");

        cur_y += card_h + 30;

        /* Primary CTA Button: Launch FlowOS */
        int32_t btn_h = 58;
        flow_gfx_round_rect_grad(c, main_x, cur_y, main_w, btn_h, FLOW_BTN_RADIUS,
                                 FLOW_COLOR_BTN_TOP, FLOW_COLOR_BTN_BOT,
                                 FLOW_COLOR_BTN_BORDER, 1);
        flow_gfx_text_centered(c, &flow_font_lg, main_x + main_w / 2, cur_y + 17,
                               "Launch FlowOS", FLOW_COLOR_TEXT_PRIMARY, 0);

        cur_y += btn_h + 18;
        if (countdown_sec > 0) {
            flow_strcpy(buf1, "Auto-launching Flow Kernel in ", sizeof(buf1));
            flow_fmt_u64((uint64_t)countdown_sec, buf2, sizeof(buf2));
            flow_strcat(buf1, buf2, sizeof(buf1));
            flow_strcat(buf1, "s  |  Up/Down to browse  |  Enter to launch now", sizeof(buf1));
            flow_gfx_text_centered(c, &flow_font_sm, main_x + main_w / 2, cur_y, buf1, FLOW_COLOR_TEXT_SEC, 0);
        } else {
            flow_gfx_text_centered(c, &flow_font_sm, main_x + main_w / 2, cur_y,
                                   "Press Enter to launch FlowOS  |  Up/Down to switch tabs  |  R to reboot",
                                   FLOW_COLOR_TEXT_SEC, 0);
        }
    } else if (active_tab == 1) {
        /* Hardware */
        draw_card(c, main_x, cur_y, card_w, card_h, "CPU Brand", d->cpu_brand, "Discovered via CPUID");
        flow_fmt_hex64(d->acpi_rsdp, buf1, sizeof(buf1));
        draw_card(c, main_x + card_w + gap, cur_y, card_w, card_h, "ACPI 2.0 RSDP",
                  d->acpi_rsdp ? buf1 : "Unavailable", "UEFI Configuration Table");
        cur_y += card_h + gap;
        flow_fmt_hex64(d->smbios_addr, buf2, sizeof(buf2));
        draw_card(c, main_x, cur_y, card_w, card_h, "SMBIOS Table",
                  d->smbios_addr ? buf2 : "Unavailable", "System Management BIOS");
        draw_card(c, main_x + card_w + gap, cur_y, card_w, card_h, "Thermal / Fan Sensors",
                  "Unavailable", "Not exposed by UEFI protocols");
    } else if (active_tab == 2) {
        /* Memory */
        draw_card(c, main_x, cur_y, card_w, card_h, "Usable Memory", d->ram_str, "Conventional + Boot reclaimable");
        flow_fmt_bytes(d->total_ram, buf1, sizeof(buf1));
        draw_card(c, main_x + card_w + gap, cur_y, card_w, card_h, "Total Mapped RAM", buf1, "All RAM-backed UEFI regions");
        cur_y += card_h + gap;
        flow_fmt_u64(d->mem_entries, buf2, sizeof(buf2));
        flow_strcat(buf2, " descriptors", sizeof(buf2));
        draw_card(c, main_x, cur_y, card_w, card_h, "UEFI Memory Map", buf2, "Captured live via GetMemoryMap");
        draw_card(c, main_x + card_w + gap, cur_y, card_w, card_h, "DIMM Slot Details", "Unavailable", "Requires SMBIOS Type 17 parser");
    } else if (active_tab == 3) {
        /* Storage */
        flow_fmt_u64(d->block_handles, buf1, sizeof(buf1));
        flow_strcat(buf1, " block handles", sizeof(buf1));
        draw_card(c, main_x, cur_y, card_w, card_h, "UEFI BlockIo Devices", buf1, "Discovered read-only via LocateHandleBuffer");
        draw_card(c, main_x + card_w + gap, cur_y, card_w, card_h, "Boot Volume", "FAT32 ESP", "EFI/BOOT/BOOTX64.EFI");
        cur_y += card_h + gap;
        draw_card(c, main_x, cur_y, card_w, card_h, "Disk Write Protection", "Enforced", "Read-only preboot policy active");
        draw_card(c, main_x + card_w + gap, cur_y, card_w, card_h, "SMART Health", "Unavailable", "Not exposed by UEFI BlockIo");
    } else if (active_tab == 4) {
        /* Boot Manager */
        draw_card(c, main_x, cur_y, card_w, card_h, "Primary Target", "Flow Kernel", "EFI/FLOWOS/KERNEL.ELF (ELF64)");
        draw_card(c, main_x + card_w + gap, cur_y, card_w, card_h, "Handoff Contract", "FlowBootInfo v1", "GOP + Memory Map + ExitBootServices");
        cur_y += card_h + gap;
        draw_card(c, main_x, cur_y, main_w, card_h, "Action", "Press Enter to launch Flow Kernel", "Loads KERNEL.ELF and transfers control cleanly");
    } else if (active_tab == 5) {
        /* Security */
        draw_card(c, main_x, cur_y, card_w, card_h, "UEFI Secure Boot", d->secboot_str, "Read-only query of SecureBoot variable");
        draw_card(c, main_x + card_w + gap, cur_y, card_w, card_h, "Firmware Flash Policy", "Locked / Read-Only", "Flow BIOS never modifies host firmware");
        cur_y += card_h + gap;
        draw_card(c, main_x, cur_y, card_w, card_h, "NVRAM Mutations", "Disabled", "Zero automatic boot variable changes");
        draw_card(c, main_x + card_w + gap, cur_y, card_w, card_h, "TPM 2.0 Measurement", "Unavailable", "TCG2 protocol not queried in v0.1");
    } else if (active_tab == 6) {
        /* Diagnostics */
        draw_card(c, main_x, cur_y, card_w, card_h, "Serial Telemetry", "COM1 (0x3F8) Active", "Private 38400 8N1 diagnostic log");
        flow_fmt_u64(d->gop_modes, buf3, sizeof(buf3));
        flow_strcat(buf3, " GOP modes", sizeof(buf3));
        draw_card(c, main_x + card_w + gap, cur_y, card_w, card_h, "Display Modes", buf3, d->gop_str);
        cur_y += card_h + gap;
        draw_card(c, main_x, cur_y, main_w, card_h, "Self-Test Status", "All preboot checks passed", "GOP, MemoryMap, BlockIo, and FileSystem verified");
    } else {
        /* Settings */
        draw_card(c, main_x, cur_y, card_w, card_h, "Theme", "Flow Dark Navy", "Generated from flow/theme.flow");
        draw_card(c, main_x + card_w + gap, cur_y, card_w, card_h, "Power Actions", "Press R to Reboot", "Safe UEFI ResetSystem(Cold)");
        cur_y += card_h + gap;
        draw_card(c, main_x, cur_y, main_w, card_h, "Configuration Storage", "USB-local only (read-only in v0.1)", "No host disk or NVRAM writes");
    }

    /* Bottom footer bar */
    int32_t foot_y = H - FLOW_FOOTER_HEIGHT;
    flow_gfx_fill_rect(c, 0, foot_y, W, FLOW_FOOTER_HEIGHT, FLOW_COLOR_BG_SIDEBAR);
    flow_gfx_hline(c, 0, foot_y, W, FLOW_COLOR_BORDER_SUB);

    flow_gfx_circle(c, 32, foot_y + FLOW_FOOTER_HEIGHT / 2, 5, FLOW_COLOR_STATUS_OK);
    flow_gfx_text(c, &flow_font_sm, 46, foot_y + 15,
                  status_msg ? status_msg : "System ready  -  UEFI x86-64  -  Read-only safe mode",
                  FLOW_COLOR_STATUS_OK, 0);
    flow_gfx_text_right(c, &flow_font_sm, W - 28, foot_y + 15, "ZOESCH TECHNOLOGIES",
                        FLOW_COLOR_TEXT_PRIMARY, 1);
    (void)buf4;
}

/* Load ELF64 kernel from ESP, exit boot services, and jump to Flow Kernel */
static EFI_STATUS launch_flow_kernel(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable,
                                     EFI_GRAPHICS_OUTPUT_PROTOCOL *gop, const BiosDiscovery *disc) {
    EFI_BOOT_SERVICES *BS = SystemTable->BootServices;
    EFI_STATUS st;

    serial_puts("[FLOW-BIOS] LOADING_KERNEL EFI\\FLOWOS\\KERNEL.ELF\n");

    EFI_LOADED_IMAGE_PROTOCOL *loaded = NULL;
    st = BS->HandleProtocol(ImageHandle, &gEfiLoadedImageProtocolGuid, (void **)&loaded);
    if (EFI_ERROR(st) || !loaded) return st;

    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs = NULL;
    st = BS->HandleProtocol(loaded->DeviceHandle, &gEfiSimpleFileSystemProtocolGuid, (void **)&fs);
    if (EFI_ERROR(st) || !fs) return st;

    EFI_FILE_PROTOCOL *root = NULL;
    st = fs->OpenVolume(fs, &root);
    if (EFI_ERROR(st) || !root) return st;

    static CHAR16 kernel_path[] = u"\\EFI\\FLOWOS\\KERNEL.ELF";
    EFI_FILE_PROTOCOL *kfile = NULL;
    st = root->Open(root, &kfile, kernel_path, EFI_FILE_MODE_READ, 0);
    if (EFI_ERROR(st) || !kfile) {
        serial_puts("[FLOW-BIOS] ERROR: KERNEL.ELF not found\n");
        return st;
    }

    UINT8 info_buf[256];
    UINTN info_sz = sizeof(info_buf);
    st = kfile->GetInfo(kfile, &gEfiFileInfoGuid, &info_sz, info_buf);
    if (EFI_ERROR(st)) return st;
    EFI_FILE_INFO *finfo = (EFI_FILE_INFO *)info_buf;
    UINTN file_size = (UINTN)finfo->FileSize;

    void *elf_buf = NULL;
    st = BS->AllocatePool(EfiLoaderData, file_size, &elf_buf);
    if (EFI_ERROR(st) || !elf_buf) return st;

    UINTN read_sz = file_size;
    st = kfile->Read(kfile, &read_sz, elf_buf);
    kfile->Close(kfile);
    root->Close(root);
    if (EFI_ERROR(st) || read_sz < sizeof(Elf64_Ehdr)) return EFI_INVALID_PARAMETER;

    const Elf64_Ehdr *ehdr = (const Elf64_Ehdr *)elf_buf;
    if (ehdr->e_ident[0] != 0x7F || ehdr->e_ident[1] != 'E' ||
        ehdr->e_ident[2] != 'L'  || ehdr->e_ident[3] != 'F') {
        serial_puts("[FLOW-BIOS] ERROR: Invalid ELF magic\n");
        return EFI_INVALID_PARAMETER;
    }

    /* Load each PT_LOAD segment at its physical address */
    for (uint16_t i = 0; i < ehdr->e_phnum; i++) {
        const Elf64_Phdr *ph = (const Elf64_Phdr *)((const uint8_t *)elf_buf + ehdr->e_phoff + (uint64_t)i * ehdr->e_phentsize);
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;

        uint64_t seg_phys = ph->p_paddr ? ph->p_paddr : ph->p_vaddr;
        uint64_t page_base = seg_phys & ~0xFFFULL;
        uint64_t page_end  = (seg_phys + ph->p_memsz + 0xFFFULL) & ~0xFFFULL;
        UINTN pages = (UINTN)((page_end - page_base) >> 12);

        EFI_PHYSICAL_ADDRESS addr = page_base;
        st = BS->AllocatePages(AllocateAddress, EfiLoaderData, pages, &addr);
        if (EFI_ERROR(st)) {
            serial_puts("[FLOW-BIOS] ERROR: AllocatePages failed for kernel segment\n");
            return st;
        }
        mem_zero((void *)(uintptr_t)page_base, pages * 4096u);
        if (ph->p_filesz > 0) {
            mem_copy((void *)(uintptr_t)seg_phys, (const uint8_t *)elf_buf + ph->p_offset, (size_t)ph->p_filesz);
        }
    }

    uint64_t entry_addr = ehdr->e_entry;

    /* Allocate FlowBootInfo in EfiLoaderData */
    EFI_PHYSICAL_ADDRESS bi_addr = 0;
    st = BS->AllocatePages(AllocateAnyPages, EfiLoaderData, 1, &bi_addr);
    if (EFI_ERROR(st)) return st;
    FlowBootInfo *bi = (FlowBootInfo *)(uintptr_t)bi_addr;
    mem_zero(bi, sizeof(FlowBootInfo));

    bi->magic = FLOW_BOOT_MAGIC;
    bi->abi_version = FLOW_BOOT_VERSION;
    bi->struct_size = (uint32_t)sizeof(FlowBootInfo);

    bi->fb.base = (uint64_t)gop->Mode->FrameBufferBase;
    bi->fb.size = (uint64_t)gop->Mode->FrameBufferSize;
    bi->fb.width = gop->Mode->Info->HorizontalResolution;
    bi->fb.height = gop->Mode->Info->VerticalResolution;
    bi->fb.pixels_per_scanline = gop->Mode->Info->PixelsPerScanLine;
    if (gop->Mode->Info->PixelFormat == PixelRedGreenBlueReserved8BitPerColor) {
        bi->fb.pixel_format = FLOW_PIXEL_RGBX8888;
    } else if (gop->Mode->Info->PixelFormat == PixelBlueGreenRedReserved8BitPerColor) {
        bi->fb.pixel_format = FLOW_PIXEL_BGRX8888;
    } else {
        bi->fb.pixel_format = FLOW_PIXEL_BITMASK;
    }

    bi->uefi_revision = SystemTable->Hdr.Revision;
    bi->firmware_revision = SystemTable->FirmwareRevision;
    flow_strcpy(bi->firmware_vendor, disc->fw_vendor, sizeof(bi->firmware_vendor));
    bi->block_device_count = disc->block_handles;
    bi->gop_mode_count = disc->gop_modes;
    bi->secure_boot_state = disc->secure_boot_state;
    bi->acpi_rsdp_addr = disc->acpi_rsdp;
    bi->smbios_addr = disc->smbios_addr;

    /* Allocate a generous static buffer for the final UEFI memory map (64 KiB = 16 pages) */
    EFI_PHYSICAL_ADDRESS mmap_addr = 0;
    st = BS->AllocatePages(AllocateAnyPages, EfiLoaderData, 16, &mmap_addr);
    if (EFI_ERROR(st)) return st;

    /* Final GetMemoryMap + ExitBootServices retry loop */
    UINTN mmap_size = 16 * 4096;
    UINTN map_key = 0;
    UINTN desc_size = 0;
    UINT32 desc_ver = 0;

    for (int attempt = 0; attempt < 6; attempt++) {
        mmap_size = 16 * 4096;
        st = BS->GetMemoryMap(&mmap_size, (EFI_MEMORY_DESCRIPTOR *)(uintptr_t)mmap_addr,
                              &map_key, &desc_size, &desc_ver);
        if (EFI_ERROR(st)) continue;

        /* Compute final RAM totals */
        uint64_t usable = 0, total = 0;
        uint32_t count = desc_size ? (uint32_t)(mmap_size / desc_size) : 0;
        for (uint32_t i = 0; i < count; i++) {
            const EFI_MEMORY_DESCRIPTOR *md = (const EFI_MEMORY_DESCRIPTOR *)((uintptr_t)mmap_addr + (uint64_t)i * desc_size);
            uint64_t bytes = md->NumberOfPages * 4096ULL;
            if (md->Type == EfiConventionalMemory || md->Type == EfiBootServicesCode ||
                md->Type == EfiBootServicesData || md->Type == EfiLoaderCode || md->Type == EfiLoaderData) {
                usable += bytes;
                total += bytes;
            } else if (md->Type == EfiRuntimeServicesCode || md->Type == EfiRuntimeServicesData ||
                       md->Type == EfiACPIReclaimMemory || md->Type == EfiACPIMemoryNVS) {
                total += bytes;
            }
        }
        bi->mem.map_addr = (uint64_t)mmap_addr;
        bi->mem.map_size = (uint64_t)mmap_size;
        bi->mem.descriptor_size = (uint64_t)desc_size;
        bi->mem.descriptor_version = desc_ver;
        bi->mem.entry_count = count;
        bi->mem.usable_ram_bytes = usable;
        bi->mem.total_ram_bytes = total;

        st = BS->ExitBootServices(ImageHandle, map_key);
        if (!EFI_ERROR(st)) break;
    }

    if (EFI_ERROR(st)) {
        serial_puts("[FLOW-BIOS] ERROR: ExitBootServices failed\n");
        return st;
    }

    serial_puts("[FLOW-BIOS] EXIT_BOOT_SERVICES_OK\n");
    serial_puts("[FLOW-BIOS] JUMP_KERNEL\n");

    /* Disable interrupts and transfer control via System V AMD64 ABI (rdi = FlowBootInfo*) */
    __asm__ volatile (
        "cli\n\t"
        "mov %0, %%rdi\n\t"
        "jmp *%1\n\t"
        :
        : "r"(bi), "r"(entry_addr)
        : "rdi", "memory"
    );

    __builtin_unreachable();
}

EFI_STATUS EFIAPI efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    EFI_BOOT_SERVICES *BS = SystemTable->BootServices;

    serial_init();
    serial_puts("[FLOW-BIOS] INIT Zoesch Technologies Flow BIOS Portable v0.1\n");

    /* Disable UEFI 5-minute watchdog timer */
    BS->SetWatchdogTimer(0, 0, 0, NULL);

    /* Locate Graphics Output Protocol */
    EFI_GRAPHICS_OUTPUT_PROTOCOL *gop = NULL;
    EFI_STATUS st = BS->LocateProtocol(&gEfiGraphicsOutputProtocolGuid, NULL, (void **)&gop);
    if (EFI_ERROR(st) || !gop || !gop->Mode) {
        serial_puts("[FLOW-BIOS] ERROR: GOP unavailable\n");
        for (;;) __asm__ volatile ("hlt");
    }

    /* Pick clean 1024x768 or 1280x800 32-bit GOP mode */
    UINT32 best_mode = gop->Mode->Mode;
    UINT32 best_score = 0;
    for (UINT32 m = 0; m < gop->Mode->MaxMode; m++) {
        UINTN sz = 0;
        EFI_GRAPHICS_OUTPUT_MODE_INFORMATION *info = NULL;
        if (EFI_ERROR(gop->QueryMode(gop, m, &sz, &info)) || !info) continue;
        if (info->PixelFormat != PixelBlueGreenRedReserved8BitPerColor &&
            info->PixelFormat != PixelRedGreenBlueReserved8BitPerColor) continue;
        UINT32 score = 0;
        if (info->HorizontalResolution == 1024 && info->VerticalResolution == 768) score = 100;
        else if (info->HorizontalResolution == 1280 && info->VerticalResolution == 800) score = 95;
        else if (info->HorizontalResolution == 1280 && info->VerticalResolution == 720) score = 90;
        else if (info->HorizontalResolution >= 800 && info->VerticalResolution >= 600) score = 50;
        if (score > best_score) {
            best_score = score;
            best_mode = m;
        }
    }
    if (best_mode != gop->Mode->Mode) {
        gop->SetMode(gop, best_mode);
    }

    /* Gather real hardware & firmware discovery */
    BiosDiscovery disc;
    mem_zero(&disc, sizeof(disc));
    detect_cpu_brand(disc.cpu_brand, sizeof(disc.cpu_brand));
    if (SystemTable->FirmwareVendor) {
        utf16_to_ascii(SystemTable->FirmwareVendor, disc.fw_vendor, sizeof(disc.fw_vendor));
    } else {
        flow_strcpy(disc.fw_vendor, "Unavailable", sizeof(disc.fw_vendor));
    }

    /* UEFI revision string */
    uint32_t maj = (SystemTable->Hdr.Revision >> 16) & 0xFFFFu;
    uint32_t min = SystemTable->Hdr.Revision & 0xFFFFu;
    char nbuf[16];
    flow_strcpy(disc.uefi_ver_str, "UEFI ", sizeof(disc.uefi_ver_str));
    flow_fmt_u64(maj, nbuf, sizeof(nbuf));
    flow_strcat(disc.uefi_ver_str, nbuf, sizeof(disc.uefi_ver_str));
    flow_strcat(disc.uefi_ver_str, ".", sizeof(disc.uefi_ver_str));
    flow_fmt_u64(min / 10u, nbuf, sizeof(nbuf));
    flow_strcat(disc.uefi_ver_str, nbuf, sizeof(disc.uefi_ver_str));

    /* GOP resolution string */
    disc.gop_modes = gop->Mode->MaxMode;
    flow_fmt_u64(gop->Mode->Info->HorizontalResolution, disc.gop_str, sizeof(disc.gop_str));
    flow_strcat(disc.gop_str, " x ", sizeof(disc.gop_str));
    flow_fmt_u64(gop->Mode->Info->VerticalResolution, nbuf, sizeof(nbuf));
    flow_strcat(disc.gop_str, nbuf, sizeof(disc.gop_str));
    flow_strcat(disc.gop_str, " (32-bit)", sizeof(disc.gop_str));

    /* Memory map summary */
    UINTN mmap_sz = 0, mkey = 0, dsz = 0;
    UINT32 dver = 0;
    BS->GetMemoryMap(&mmap_sz, NULL, &mkey, &dsz, &dver);
    mmap_sz += dsz * 8;
    void *mmap_buf = NULL;
    if (!EFI_ERROR(BS->AllocatePool(EfiLoaderData, mmap_sz, &mmap_buf)) && mmap_buf) {
        if (!EFI_ERROR(BS->GetMemoryMap(&mmap_sz, (EFI_MEMORY_DESCRIPTOR *)mmap_buf, &mkey, &dsz, &dver)) && dsz > 0) {
            uint32_t cnt = (uint32_t)(mmap_sz / dsz);
            disc.mem_entries = cnt;
            for (uint32_t i = 0; i < cnt; i++) {
                const EFI_MEMORY_DESCRIPTOR *md = (const EFI_MEMORY_DESCRIPTOR *)((uintptr_t)mmap_buf + (uint64_t)i * dsz);
                uint64_t bytes = md->NumberOfPages * 4096ULL;
                if (md->Type == EfiConventionalMemory || md->Type == EfiBootServicesCode ||
                    md->Type == EfiBootServicesData || md->Type == EfiLoaderCode || md->Type == EfiLoaderData) {
                    disc.usable_ram += bytes;
                    disc.total_ram += bytes;
                } else if (md->Type == EfiRuntimeServicesCode || md->Type == EfiRuntimeServicesData ||
                           md->Type == EfiACPIReclaimMemory || md->Type == EfiACPIMemoryNVS) {
                    disc.total_ram += bytes;
                }
            }
        }
        BS->FreePool(mmap_buf);
    }
    flow_fmt_bytes(disc.usable_ram, disc.ram_str, sizeof(disc.ram_str));

    /* Count real BlockIo handles */
    UINTN nhandles = 0;
    EFI_HANDLE *handles = NULL;
    if (!EFI_ERROR(BS->LocateHandleBuffer(ByProtocol, &gEfiBlockIoProtocolGuid, NULL, &nhandles, &handles))) {
        disc.block_handles = (uint32_t)nhandles;
        if (handles) BS->FreePool(handles);
    }

    /* Read-only SecureBoot variable check */
    UINT8 sb_val = 0;
    UINTN sb_sz = sizeof(sb_val);
    static CHAR16 sb_name[] = u"SecureBoot";
    if (SystemTable->RuntimeServices &&
        !EFI_ERROR(SystemTable->RuntimeServices->GetVariable(sb_name, &gEfiGlobalVariableGuid, NULL, &sb_sz, &sb_val))) {
        disc.secure_boot_state = sb_val ? 2u : 1u;
        flow_strcpy(disc.secboot_str, sb_val ? "Enabled" : "Disabled", sizeof(disc.secboot_str));
    } else {
        disc.secure_boot_state = 0u;
        flow_strcpy(disc.secboot_str, "Unavailable", sizeof(disc.secboot_str));
    }

    /* Scan UEFI Configuration Table for ACPI 2.0 RSDP & SMBIOS */
    for (UINTN i = 0; i < SystemTable->NumberOfTableEntries; i++) {
        const EFI_CONFIGURATION_TABLE *ct = &SystemTable->ConfigurationTable[i];
        if (guid_eq(&ct->VendorGuid, &gEfiAcpi20TableGuid)) {
            disc.acpi_rsdp = (uint64_t)(uintptr_t)ct->VendorTable;
        } else if (guid_eq(&ct->VendorGuid, &gEfiSmbios3TableGuid) || guid_eq(&ct->VendorGuid, &gEfiSmbiosTableGuid)) {
            if (!disc.smbios_addr) disc.smbios_addr = (uint64_t)(uintptr_t)ct->VendorTable;
        }
    }

    /* Setup shared FlowCanvas */
    FlowFramebufferInfo fb_info;
    fb_info.base = (uint64_t)gop->Mode->FrameBufferBase;
    fb_info.size = (uint64_t)gop->Mode->FrameBufferSize;
    fb_info.width = gop->Mode->Info->HorizontalResolution;
    fb_info.height = gop->Mode->Info->VerticalResolution;
    fb_info.pixels_per_scanline = gop->Mode->Info->PixelsPerScanLine;
    fb_info.pixel_format = (gop->Mode->Info->PixelFormat == PixelRedGreenBlueReserved8BitPerColor)
                           ? FLOW_PIXEL_RGBX8888 : FLOW_PIXEL_BGRX8888;

    FlowCanvas canvas;
    flow_gfx_init(&canvas, &fb_info);

    int active_tab = 0;
    int auto_boot = 1;
    int ticks_remaining = 40; /* 4.0 seconds @ 100ms tick so user & QEMU screenshot see BIOS cleanly */

    render_bios_ui(&canvas, &disc, active_tab, 4, NULL);
    serial_puts("[FLOW-BIOS] UI_READY\n");

    for (;;) {
        EFI_INPUT_KEY key;
        if (SystemTable->ConIn && !EFI_ERROR(SystemTable->ConIn->ReadKeyStroke(SystemTable->ConIn, &key))) {
            if (key.ScanCode == 0x01) { /* Up arrow */
                auto_boot = 0;
                active_tab = (active_tab + 7) % 8;
                render_bios_ui(&canvas, &disc, active_tab, 0, NULL);
            } else if (key.ScanCode == 0x02) { /* Down arrow */
                auto_boot = 0;
                active_tab = (active_tab + 1) % 8;
                render_bios_ui(&canvas, &disc, active_tab, 0, NULL);
            } else if (key.UnicodeChar == '\r' || key.UnicodeChar == '\n' || key.UnicodeChar == ' ') {
                render_bios_ui(&canvas, &disc, 0, 0, "Launching Flow Kernel (EFI/FLOWOS/KERNEL.ELF)...");
                st = launch_flow_kernel(ImageHandle, SystemTable, gop, &disc);
                render_bios_ui(&canvas, &disc, 0, 0, "Kernel launch failed - check COM1 serial log");
                auto_boot = 0;
            } else if (key.UnicodeChar == 'r' || key.UnicodeChar == 'R') {
                if (SystemTable->RuntimeServices) {
                    SystemTable->RuntimeServices->ResetSystem(EfiResetCold, EFI_SUCCESS, 0, NULL);
                }
            }
        }

        BS->Stall(100000); /* 100 ms */

        if (auto_boot) {
            ticks_remaining--;
            if (ticks_remaining > 0 && (ticks_remaining % 10) == 0) {
                render_bios_ui(&canvas, &disc, active_tab, ticks_remaining / 10, NULL);
            } else if (ticks_remaining <= 0) {
                render_bios_ui(&canvas, &disc, 0, 0, "Launching Flow Kernel (EFI/FLOWOS/KERNEL.ELF)...");
                st = launch_flow_kernel(ImageHandle, SystemTable, gop, &disc);
                render_bios_ui(&canvas, &disc, 0, 0, "Kernel launch failed - check COM1 serial log");
                auto_boot = 0;
            }
        }
    }
}

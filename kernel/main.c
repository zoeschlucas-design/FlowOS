#include <stdint.h>
#include <stddef.h>
#include "../shared/include/flow_boot_abi.h"
#include "../shared/graphics/flow_gfx.h"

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
    outb(0x3F8 + 0, 0x03);
    outb(0x3F8 + 1, 0x00);
    outb(0x3F8 + 3, 0x03);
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

static inline void cpuid(uint32_t leaf, uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d) {
    __asm__ volatile ("cpuid" : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d) : "a"(leaf), "c"(0));
}

static void kernel_detect_cpu(char *out, size_t max_len) {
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
    flow_strcpy(out, "x86-64 CPU", max_len);
}

static void kernel_panic(FlowCanvas *c, const char *reason) {
    serial_puts("[FLOW-KERNEL] PANIC: ");
    serial_puts(reason);
    serial_puts("\n");

    if (c && c->pixels) {
        int32_t W = (int32_t)c->width;
        int32_t H = (int32_t)c->height;
        flow_gfx_clear(c, FLOW_COLOR_BG_DEEP);

        int32_t card_w = 560;
        int32_t card_h = 220;
        int32_t cx = (W - card_w) / 2;
        int32_t cy = (H - card_h) / 2;

        flow_gfx_round_rect(c, cx, cy, card_w, card_h, FLOW_CARD_RADIUS,
                            FLOW_COLOR_BG_SURFACE, FLOW_COLOR_STATUS_ERR, 1);
        flow_gfx_circle(c, cx + 32, cy + 38, 7, FLOW_COLOR_STATUS_ERR);
        flow_gfx_text(c, &flow_font_lg, cx + 52, cy + 25, "Flow Kernel Panic", FLOW_COLOR_STATUS_ERR, 0);
        flow_gfx_hline(c, cx + 24, cy + 64, card_w - 48, FLOW_COLOR_BORDER);
        flow_gfx_text(c, &flow_font_md, cx + 24, cy + 88, reason, FLOW_COLOR_TEXT_PRIMARY, 0);
        flow_gfx_text(c, &flow_font_sm, cx + 24, cy + 168,
                      "System halted safely. Private diagnostic trace written to COM1.",
                      FLOW_COLOR_TEXT_SEC, 0);
    }

    for (;;) {
        __asm__ volatile ("cli; hlt");
    }
}

static void draw_status_row(FlowCanvas *c, int32_t x, int32_t y, int32_t w,
                            const char *label, const char *detail, const char *badge) {
    flow_gfx_text(c, &flow_font_md, x, y, label, FLOW_COLOR_TEXT_PRIMARY, 0);
    if (detail && detail[0]) {
        flow_gfx_text(c, &flow_font_sm, x + 190, y + 2, detail, FLOW_COLOR_TEXT_SEC, 0);
    }
    int32_t right_x = x + w;
    int32_t bw = flow_gfx_text_width(&flow_font_sm, badge, 0);
    flow_gfx_circle(c, right_x - bw - 14, y + 9, 5, FLOW_COLOR_STATUS_OK);
    flow_gfx_text_right(c, &flow_font_sm, right_x, y + 2, badge, FLOW_COLOR_STATUS_OK, 0);
}

static void render_kernel_splash(FlowCanvas *c, const FlowBootInfo *bi, const char *cpu_brand,
                                 int32_t progress_pct, const char *status_text) {
    int32_t W = (int32_t)c->width;
    int32_t H = (int32_t)c->height;
    int32_t cx = W / 2;

    flow_gfx_clear(c, FLOW_COLOR_BG_DEEP);

    /* Soft radial cyan atmosphere behind the brand emblem */
    flow_gfx_radial_glow(c, cx, 130, 175, FLOW_COLOR_CYAN_BRIGHT, 28);

    /* Geometric Flow 'F' brand emblem */
    flow_gfx_draw_emblem(c, cx, 118, 5, FLOW_COLOR_CYAN_BRIGHT);

    /* Wide-tracked FLOW wordmark + KERNEL subtitle (matches Flow-Kernel-boot-reference.png) */
    flow_gfx_text_centered(c, &flow_font_xl, cx, 180, "FLOW", FLOW_COLOR_TEXT_PRIMARY, 14);
    flow_gfx_text_centered(c, &flow_font_md, cx, 224, "KERNEL", FLOW_COLOR_CYAN_SOFT, 8);

    /* Sleek rounded progress bar */
    int32_t bar_w = 360;
    int32_t bar_h = 10;
    flow_gfx_progress_bar(c, cx - bar_w / 2, 268, bar_w, bar_h,
                          progress_pct, FLOW_COLOR_TRACK, FLOW_COLOR_CYAN_BRIGHT);

    /* Live status subtitle */
    flow_gfx_text_centered(c, &flow_font_md, cx, 294, status_text, FLOW_COLOR_TEXT_SEC, 0);

    /* Clean System Overview / Readiness Card (inspired by Flow-Kernel-desktop-reference.png) */
    int32_t card_w = 620;
    int32_t card_h = 250;
    int32_t card_x = cx - card_w / 2;
    int32_t card_y = 352;

    flow_gfx_round_rect(c, card_x, card_y, card_w, card_h, FLOW_CARD_RADIUS,
                        FLOW_COLOR_BG_SURFACE, FLOW_COLOR_BORDER, 1);

    /* Card titlebar strip */
    flow_gfx_round_rect(c, card_x + 1, card_y + 1, card_w - 2, 44, FLOW_CARD_RADIUS - 1,
                        FLOW_COLOR_BG_SURFACE2, 0, 0);
    flow_gfx_fill_rect(c, card_x + 1, card_y + 30, card_w - 2, 14, FLOW_COLOR_BG_SURFACE2);
    flow_gfx_hline(c, card_x + 1, card_y + 44, card_w - 2, FLOW_COLOR_BORDER);
    flow_gfx_text(c, &flow_font_sm, card_x + 22, card_y + 14, "Flow Kernel Subsystem Verification", FLOW_COLOR_TEXT_PRIMARY, 0);
    flow_gfx_text_right(c, &flow_font_sm, card_x + card_w - 22, card_y + 14, "Post-ExitBootServices", FLOW_COLOR_CYAN_SOFT, 0);

    char ram_buf[64], gop_buf[64], nbuf[24];
    flow_fmt_bytes(bi->mem.usable_ram_bytes, ram_buf, sizeof(ram_buf));
    flow_strcat(ram_buf, " (", sizeof(ram_buf));
    flow_fmt_u64(bi->mem.entry_count, nbuf, sizeof(nbuf));
    flow_strcat(ram_buf, nbuf, sizeof(ram_buf));
    flow_strcat(ram_buf, " regions)", sizeof(ram_buf));

    flow_fmt_u64(bi->fb.width, gop_buf, sizeof(gop_buf));
    flow_strcat(gop_buf, " x ", sizeof(gop_buf));
    flow_fmt_u64(bi->fb.height, nbuf, sizeof(nbuf));
    flow_strcat(gop_buf, nbuf, sizeof(gop_buf));
    flow_strcat(gop_buf, " GOP", sizeof(gop_buf));

    int32_t rx = card_x + 24;
    int32_t rw = card_w - 48;
    int32_t ry = card_y + 62;

    draw_status_row(c, rx, ry,       rw, "UEFI Handoff",    "FlowBootInfo ABI v1", "Ready");
    draw_status_row(c, rx, ry + 38,  rw, "Memory Map",      ram_buf,               "Ready");
    draw_status_row(c, rx, ry + 76,  rw, "Graphics",        gop_buf,               "Ready");
    draw_status_row(c, rx, ry + 114, rw, "Processor",       cpu_brand,             "Ready");
    draw_status_row(c, rx, ry + 152, rw, "Serial COM1",     "0x3F8 38400 8N1",     "Ready");

    /* Bottom footer bar */
    flow_gfx_text_centered(c, &flow_font_sm, cx, H - 44,
                           "ZOESCH TECHNOLOGIES   -   FLOWOS v0.1   -   FREESTANDING X86-64 KERNEL",
                           FLOW_COLOR_TEXT_MUTED, 1);
}

void kernel_main(const FlowBootInfo *bi) {
    serial_init();
    serial_puts("[FLOW-KERNEL] BOOT_START Zoesch Technologies Flow Kernel v0.1\n");

    if (!bi || bi->magic != FLOW_BOOT_MAGIC || bi->abi_version != FLOW_BOOT_VERSION) {
        kernel_panic(NULL, "Invalid FlowBootInfo handoff magic or ABI version");
    }

    FlowCanvas canvas;
    flow_gfx_init(&canvas, &bi->fb);

    if (!canvas.pixels || canvas.width == 0 || canvas.height == 0) {
        kernel_panic(NULL, "Inherited GOP framebuffer is null or zero-sized");
    }

    char cpu_brand[64];
    kernel_detect_cpu(cpu_brand, sizeof(cpu_brand));

    char buf[64];
    serial_puts("[FLOW-KERNEL] ABI_VERIFIED FlowBootInfo v1\n");
    serial_puts("[FLOW-KERNEL] CPU=");
    serial_puts(cpu_brand);
    serial_puts("\n");

    serial_puts("[FLOW-KERNEL] GOP=");
    flow_fmt_u64(bi->fb.width, buf, sizeof(buf));
    serial_puts(buf);
    serial_puts("x");
    flow_fmt_u64(bi->fb.height, buf, sizeof(buf));
    serial_puts(buf);
    serial_puts("\n");

    serial_puts("[FLOW-KERNEL] USABLE_RAM=");
    flow_fmt_bytes(bi->mem.usable_ram_bytes, buf, sizeof(buf));
    serial_puts(buf);
    serial_puts("\n");

    /* Render graphical boot splash */
    render_kernel_splash(&canvas, bi, cpu_brand, 100, "Kernel initialized  -  Graphical environment ready");
    serial_puts("[FLOW-KERNEL] SPLASH_RENDERED\n");
    serial_puts("[FLOW-KERNEL] READY_SAFE_HALT\n");

    /* Milestone 1 safe halt */
    for (;;) {
        __asm__ volatile ("cli; hlt");
    }
}

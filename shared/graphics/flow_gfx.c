#include "flow_gfx.h"

static inline uint32_t pack_pixel(uint32_t fmt, uint8_t r, uint8_t g, uint8_t b) {
    if (fmt == FLOW_PIXEL_RGBX8888) {
        return ((uint32_t)b << 16) | ((uint32_t)g << 8) | (uint32_t)r;
    }
    /* Default: BGRX8888 (standard UEFI GOP on x86-64 / OVMF) */
    return ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b;
}

static inline void unpack_pixel(uint32_t fmt, uint32_t px, uint8_t *r, uint8_t *g, uint8_t *b) {
    if (fmt == FLOW_PIXEL_RGBX8888) {
        *r = (uint8_t)(px & 0xFFu);
        *g = (uint8_t)((px >> 8) & 0xFFu);
        *b = (uint8_t)((px >> 16) & 0xFFu);
    } else {
        *b = (uint8_t)(px & 0xFFu);
        *g = (uint8_t)((px >> 8) & 0xFFu);
        *r = (uint8_t)((px >> 16) & 0xFFu);
    }
}

static inline uint32_t lerp_rgb(uint32_t a, uint32_t b, int32_t num, int32_t den) {
    if (den <= 0) return a;
    if (num <= 0) return a;
    if (num >= den) return b;
    uint32_t ar = (a >> 16) & 0xFFu, ag = (a >> 8) & 0xFFu, ab = a & 0xFFu;
    uint32_t br = (b >> 16) & 0xFFu, bg = (b >> 8) & 0xFFu, bb = b & 0xFFu;
    uint32_t r = (uint32_t)((int32_t)ar + ((int32_t)br - (int32_t)ar) * num / den);
    uint32_t g = (uint32_t)((int32_t)ag + ((int32_t)bg - (int32_t)ag) * num / den);
    uint32_t bl = (uint32_t)((int32_t)ab + ((int32_t)bb - (int32_t)ab) * num / den);
    return (r << 16) | (g << 8) | bl;
}

void flow_gfx_init(FlowCanvas *c, const FlowFramebufferInfo *fb) {
    c->pixels = (uint32_t *)(uintptr_t)fb->base;
    c->width = fb->width;
    c->height = fb->height;
    c->pitch = fb->pixels_per_scanline ? fb->pixels_per_scanline : fb->width;
    c->pixel_format = fb->pixel_format;
}

void flow_gfx_put_px(FlowCanvas *c, int32_t x, int32_t y, uint32_t rgb) {
    if (x < 0 || y < 0 || (uint32_t)x >= c->width || (uint32_t)y >= c->height) return;
    uint8_t r = (uint8_t)((rgb >> 16) & 0xFFu);
    uint8_t g = (uint8_t)((rgb >> 8) & 0xFFu);
    uint8_t b = (uint8_t)(rgb & 0xFFu);
    c->pixels[(uint32_t)y * c->pitch + (uint32_t)x] = pack_pixel(c->pixel_format, r, g, b);
}

void flow_gfx_blend_px(FlowCanvas *c, int32_t x, int32_t y, uint32_t rgb, uint8_t alpha) {
    if (alpha == 0) return;
    if (x < 0 || y < 0 || (uint32_t)x >= c->width || (uint32_t)y >= c->height) return;
    if (alpha == 255) {
        flow_gfx_put_px(c, x, y, rgb);
        return;
    }
    uint32_t idx = (uint32_t)y * c->pitch + (uint32_t)x;
    uint8_t dr, dg, db;
    unpack_pixel(c->pixel_format, c->pixels[idx], &dr, &dg, &db);
    uint8_t sr = (uint8_t)((rgb >> 16) & 0xFFu);
    uint8_t sg = (uint8_t)((rgb >> 8) & 0xFFu);
    uint8_t sb = (uint8_t)(rgb & 0xFFu);
    uint32_t a = alpha;
    uint32_t inv = 255u - a;
    uint8_t or_ = (uint8_t)((sr * a + dr * inv + 127u) / 255u);
    uint8_t og_ = (uint8_t)((sg * a + dg * inv + 127u) / 255u);
    uint8_t ob_ = (uint8_t)((sb * a + db * inv + 127u) / 255u);
    c->pixels[idx] = pack_pixel(c->pixel_format, or_, og_, ob_);
}

void flow_gfx_clear(FlowCanvas *c, uint32_t rgb) {
    uint8_t r = (uint8_t)((rgb >> 16) & 0xFFu);
    uint8_t g = (uint8_t)((rgb >> 8) & 0xFFu);
    uint8_t b = (uint8_t)(rgb & 0xFFu);
    uint32_t px = pack_pixel(c->pixel_format, r, g, b);
    for (uint32_t y = 0; y < c->height; y++) {
        uint32_t *row = c->pixels + y * c->pitch;
        for (uint32_t x = 0; x < c->width; x++) {
            row[x] = px;
        }
    }
}

void flow_gfx_fill_rect(FlowCanvas *c, int32_t x, int32_t y, int32_t w, int32_t h, uint32_t rgb) {
    if (w <= 0 || h <= 0) return;
    int32_t x0 = x < 0 ? 0 : x;
    int32_t y0 = y < 0 ? 0 : y;
    int32_t x1 = x + w;
    int32_t y1 = y + h;
    if (x1 > (int32_t)c->width) x1 = (int32_t)c->width;
    if (y1 > (int32_t)c->height) y1 = (int32_t)c->height;
    if (x0 >= x1 || y0 >= y1) return;

    uint8_t r = (uint8_t)((rgb >> 16) & 0xFFu);
    uint8_t g = (uint8_t)((rgb >> 8) & 0xFFu);
    uint8_t b = (uint8_t)(rgb & 0xFFu);
    uint32_t px = pack_pixel(c->pixel_format, r, g, b);
    for (int32_t py = y0; py < y1; py++) {
        uint32_t *row = c->pixels + (uint32_t)py * c->pitch;
        for (int32_t px_i = x0; px_i < x1; px_i++) {
            row[px_i] = px;
        }
    }
}

void flow_gfx_fill_grad_v(FlowCanvas *c, int32_t x, int32_t y, int32_t w, int32_t h, uint32_t top_rgb, uint32_t bot_rgb) {
    if (w <= 0 || h <= 0) return;
    for (int32_t dy = 0; dy < h; dy++) {
        uint32_t col = lerp_rgb(top_rgb, bot_rgb, dy, h > 1 ? h - 1 : 1);
        flow_gfx_fill_rect(c, x, y + dy, w, 1, col);
    }
}

void flow_gfx_hline(FlowCanvas *c, int32_t x, int32_t y, int32_t w, uint32_t rgb) {
    flow_gfx_fill_rect(c, x, y, w, 1, rgb);
}

void flow_gfx_vline(FlowCanvas *c, int32_t x, int32_t y, int32_t h, uint32_t rgb) {
    flow_gfx_fill_rect(c, x, y, 1, h, rgb);
}

/* Supersampled 4x4 anti-aliased rounded rectangle with optional vertical gradient and 1px border */
void flow_gfx_round_rect_grad(FlowCanvas *c, int32_t x, int32_t y, int32_t w, int32_t h,
                              int32_t radius, uint32_t top_rgb, uint32_t bot_rgb,
                              uint32_t border_rgb, int has_border) {
    if (w <= 0 || h <= 0) return;
    if (radius < 0) radius = 0;
    if (radius * 2 > w) radius = w / 2;
    if (radius * 2 > h) radius = h / 2;

    int32_t r4 = radius * 4;
    int32_t r_out_sq = r4 * r4;
    int32_t r_in = radius > 1 ? (radius - 1) * 4 : 0;
    int32_t r_in_sq = r_in * r_in;

    for (int32_t dy = 0; dy < h; dy++) {
        int32_t py = y + dy;
        if (py < 0 || (uint32_t)py >= c->height) continue;
        uint32_t fill_rgb = (top_rgb == bot_rgb) ? top_rgb : lerp_rgb(top_rgb, bot_rgb, dy, h > 1 ? h - 1 : 1);

        int in_vert_mid = (dy >= radius && dy < h - radius);
        if (in_vert_mid) {
            /* Fast path for middle scanlines */
            if (has_border) {
                flow_gfx_put_px(c, x, py, border_rgb);
                if (w > 2) flow_gfx_fill_rect(c, x + 1, py, w - 2, 1, fill_rgb);
                if (w > 1) flow_gfx_put_px(c, x + w - 1, py, border_rgb);
            } else {
                flow_gfx_fill_rect(c, x, py, w, 1, fill_rgb);
            }
            continue;
        }

        for (int32_t dx = 0; dx < w; dx++) {
            int32_t px = x + dx;
            if (px < 0 || (uint32_t)px >= c->width) continue;

            /* Fast path for non-corner horizontal band */
            if (dx >= radius && dx < w - radius) {
                if (has_border && (dy == 0 || dy == h - 1)) {
                    flow_gfx_put_px(c, px, py, border_rgb);
                } else {
                    flow_gfx_put_px(c, px, py, fill_rgb);
                }
                continue;
            }

            /* Corner pixel: 4x4 supersampling */
            int32_t cx4 = (dx < radius) ? (radius * 4) : ((w - radius) * 4);
            int32_t cy4 = (dy < radius) ? (radius * 4) : ((h - radius) * 4);

            int outer_hits = 0;
            int inner_hits = 0;
            for (int sy = 0; sy < 4; sy++) {
                int32_t qy = dy * 4 + sy + 0; /* subpixel sample */
                int32_t dist_y = qy - cy4;
                if (dy >= radius) dist_y = (dy * 4 + sy + 1) - cy4;
                for (int sx = 0; sx < 4; sx++) {
                    int32_t qx = dx * 4 + sx + 0;
                    if (dx >= radius) qx = dx * 4 + sx + 1;
                    int32_t dist_x = qx - cx4;
                    int32_t d2 = dist_x * dist_x + dist_y * dist_y;
                    if (d2 <= r_out_sq) {
                        outer_hits++;
                        if (!has_border || d2 <= r_in_sq) inner_hits++;
                    }
                }
            }
            if (outer_hits == 0) continue;
            if (!has_border) {
                flow_gfx_blend_px(c, px, py, fill_rgb, (uint8_t)(outer_hits * 255 / 16));
            } else {
                int border_hits = outer_hits - inner_hits;
                if (inner_hits > 0) {
                    flow_gfx_blend_px(c, px, py, fill_rgb, (uint8_t)(inner_hits * 255 / 16));
                }
                if (border_hits > 0) {
                    flow_gfx_blend_px(c, px, py, border_rgb, (uint8_t)(border_hits * 255 / 16));
                }
            }
        }
    }
}

void flow_gfx_round_rect(FlowCanvas *c, int32_t x, int32_t y, int32_t w, int32_t h,
                         int32_t radius, uint32_t fill_rgb, uint32_t border_rgb, int has_border) {
    flow_gfx_round_rect_grad(c, x, y, w, h, radius, fill_rgb, fill_rgb, border_rgb, has_border);
}

void flow_gfx_circle(FlowCanvas *c, int32_t cx, int32_t cy, int32_t radius, uint32_t rgb) {
    if (radius <= 0) return;
    int32_t r4 = radius * 4;
    int32_t r2 = r4 * r4;
    for (int32_t dy = -radius - 1; dy <= radius + 1; dy++) {
        for (int32_t dx = -radius - 1; dx <= radius + 1; dx++) {
            int hits = 0;
            for (int sy = 0; sy < 4; sy++) {
                int32_t qy = dy * 4 + sy - 2;
                for (int sx = 0; sx < 4; sx++) {
                    int32_t qx = dx * 4 + sx - 2;
                    if (qx * qx + qy * qy <= r2) hits++;
                }
            }
            if (hits > 0) {
                flow_gfx_blend_px(c, cx + dx, cy + dy, rgb, (uint8_t)(hits * 255 / 16));
            }
        }
    }
}

void flow_gfx_radial_glow(FlowCanvas *c, int32_t cx, int32_t cy, int32_t radius, uint32_t rgb, uint8_t max_alpha) {
    if (radius <= 0 || max_alpha == 0) return;
    int64_t r2 = (int64_t)radius * (int64_t)radius;
    int32_t y0 = cy - radius; if (y0 < 0) y0 = 0;
    int32_t y1 = cy + radius; if (y1 > (int32_t)c->height) y1 = (int32_t)c->height;
    int32_t x0 = cx - radius; if (x0 < 0) x0 = 0;
    int32_t x1 = cx + radius; if (x1 > (int32_t)c->width) x1 = (int32_t)c->width;
    for (int32_t y = y0; y < y1; y++) {
        int64_t dy = y - cy;
        for (int32_t x = x0; x < x1; x++) {
            int64_t dx = x - cx;
            int64_t d2 = dx * dx + dy * dy;
            if (d2 >= r2) continue;
            /* Smooth quadratic falloff */
            int64_t num = r2 - d2;
            uint32_t a = (uint32_t)((num * num / r2) * max_alpha / r2);
            if (a > 0) flow_gfx_blend_px(c, x, y, rgb, (uint8_t)a);
        }
    }
}

void flow_gfx_progress_bar(FlowCanvas *c, int32_t x, int32_t y, int32_t w, int32_t h,
                           int32_t pct, uint32_t track_rgb, uint32_t fill_rgb) {
    int32_t r = h / 2;
    flow_gfx_round_rect(c, x, y, w, h, r, track_rgb, 0, 0);
    if (pct < 0) pct = 0;
    if (pct > 100) pct = 100;
    int32_t fw = (w * pct) / 100;
    if (fw >= h) {
        flow_gfx_round_rect(c, x, y, fw, h, r, fill_rgb, 0, 0);
    } else if (fw > 0) {
        flow_gfx_round_rect(c, x, y, h, h, r, fill_rgb, 0, 0);
    }
}

/* Crisp modern geometric 'F' emblem (matches Flow-Kernel-boot-reference.png) */
void flow_gfx_draw_emblem(FlowCanvas *c, int32_t cx, int32_t cy, int32_t scale, uint32_t rgb) {
    /* Total height ~ 14*scale, width ~ 10*scale, stroke ~ 2*scale */
    int32_t h = 14 * scale;
    int32_t w = 9 * scale;
    int32_t st = 2 * scale;
    int32_t x0 = cx - w / 2;
    int32_t y0 = cy - h / 2;
    int32_t r  = scale > 2 ? scale / 2 : 1;

    /* Vertical stem */
    flow_gfx_round_rect(c, x0, y0, st, h, r, rgb, 0, 0);
    /* Top horizontal bar */
    flow_gfx_round_rect(c, x0, y0, w, st, r, rgb, 0, 0);
    /* Middle horizontal bar */
    flow_gfx_round_rect(c, x0, y0 + (h * 44) / 100, (w * 78) / 100, st, r, rgb, 0, 0);
}

int32_t flow_gfx_text_width(const FlowFont *font, const char *text, int32_t tracking) {
    if (!font || !text) return 0;
    int32_t w = 0;
    int count = 0;
    while (*text) {
        unsigned char ch = (unsigned char)*text++;
        if (ch < 32 || ch > 126) ch = '?';
        w += font->glyphs[ch - 32].advance;
        count++;
    }
    if (count > 1 && tracking != 0) {
        w += (count - 1) * tracking;
    }
    return w;
}

void flow_gfx_text(FlowCanvas *c, const FlowFont *font, int32_t x, int32_t y,
                   const char *text, uint32_t rgb, int32_t tracking) {
    if (!font || !text) return;
    int32_t pen_x = x;
    while (*text) {
        unsigned char ch = (unsigned char)*text++;
        if (ch < 32 || ch > 126) ch = '?';
        const FlowGlyph *g = &font->glyphs[ch - 32];
        if (g->w > 0 && g->h > 0) {
            const uint8_t *bm = font->bitmap + g->offset;
            int32_t gx = pen_x + g->x_off;
            int32_t gy = y + g->y_off;
            for (uint8_t row = 0; row < g->h; row++) {
                for (uint8_t col = 0; col < g->w; col++) {
                    uint8_t a = bm[(uint32_t)row * g->w + col];
                    if (a > 0) {
                        flow_gfx_blend_px(c, gx + col, gy + row, rgb, a);
                    }
                }
            }
        }
        pen_x += g->advance + tracking;
    }
}

void flow_gfx_text_centered(FlowCanvas *c, const FlowFont *font, int32_t cx, int32_t y,
                            const char *text, uint32_t rgb, int32_t tracking) {
    int32_t w = flow_gfx_text_width(font, text, tracking);
    flow_gfx_text(c, font, cx - w / 2, y, text, rgb, tracking);
}

void flow_gfx_text_right(FlowCanvas *c, const FlowFont *font, int32_t right_x, int32_t y,
                         const char *text, uint32_t rgb, int32_t tracking) {
    int32_t w = flow_gfx_text_width(font, text, tracking);
    flow_gfx_text(c, font, right_x - w, y, text, rgb, tracking);
}

size_t flow_strlen(const char *s) {
    size_t n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

void flow_strcpy(char *dst, const char *src, size_t max_len) {
    if (!dst || max_len == 0) return;
    size_t i = 0;
    if (src) {
        while (src[i] && i + 1 < max_len) {
            dst[i] = src[i];
            i++;
        }
    }
    dst[i] = '\0';
}

void flow_strcat(char *dst, const char *src, size_t max_len) {
    if (!dst || !src || max_len == 0) return;
    size_t cur = flow_strlen(dst);
    size_t i = 0;
    while (src[i] && cur + i + 1 < max_len) {
        dst[cur + i] = src[i];
        i++;
    }
    dst[cur + i] = '\0';
}

void flow_fmt_u64(uint64_t val, char *buf, size_t max_len) {
    if (!buf || max_len == 0) return;
    char tmp[24];
    int n = 0;
    if (val == 0) {
        tmp[n++] = '0';
    } else {
        while (val > 0 && n < 23) {
            tmp[n++] = (char)('0' + (val % 10u));
            val /= 10u;
        }
    }
    size_t out = 0;
    while (n > 0 && out + 1 < max_len) {
        buf[out++] = tmp[--n];
    }
    buf[out] = '\0';
}

void flow_fmt_hex64(uint64_t val, char *buf, size_t max_len) {
    static const char hex[] = "0123456789ABCDEF";
    if (!buf || max_len < 3) {
        if (buf && max_len > 0) buf[0] = '\0';
        return;
    }
    buf[0] = '0';
    buf[1] = 'x';
    size_t pos = 2;
    int started = 0;
    for (int shift = 60; shift >= 0 && pos + 1 < max_len; shift -= 4) {
        uint8_t nib = (uint8_t)((val >> shift) & 0xFu);
        if (nib != 0 || started || shift == 0) {
            started = 1;
            buf[pos++] = hex[nib];
        }
    }
    buf[pos] = '\0';
}

void flow_fmt_bytes(uint64_t bytes, char *buf, size_t max_len) {
    if (!buf || max_len == 0) return;
    if (bytes == 0) {
        flow_strcpy(buf, "Unavailable", max_len);
        return;
    }
    char num[24];
    if (bytes >= (1024ULL * 1024ULL * 1024ULL)) {
        uint64_t gib10 = (bytes * 10ULL) / (1024ULL * 1024ULL * 1024ULL);
        uint64_t whole = gib10 / 10ULL;
        uint64_t frac  = gib10 % 10ULL;
        flow_fmt_u64(whole, buf, max_len);
        if (frac > 0) {
            flow_strcat(buf, ".", max_len);
            flow_fmt_u64(frac, num, sizeof(num));
            flow_strcat(buf, num, max_len);
        }
        flow_strcat(buf, " GB RAM", max_len);
    } else {
        uint64_t mib = bytes / (1024ULL * 1024ULL);
        flow_fmt_u64(mib, buf, max_len);
        flow_strcat(buf, " MB RAM", max_len);
    }
}

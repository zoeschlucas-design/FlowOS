#ifndef FLOW_GFX_H
#define FLOW_GFX_H

#include <stdint.h>
#include <stddef.h>
#include "../include/flow_boot_abi.h"
#include "../include/flow_theme_gen.h"
#include "flow_font_data.h"

typedef struct {
    uint32_t *pixels;
    uint32_t  width;
    uint32_t  height;
    uint32_t  pitch;        /* pixels per scanline */
    uint32_t  pixel_format; /* FlowPixelFormat */
} FlowCanvas;

/* Initialize canvas from FlowFramebufferInfo */
void flow_gfx_init(FlowCanvas *c, const FlowFramebufferInfo *fb);

/* Basic primitives */
void flow_gfx_clear(FlowCanvas *c, uint32_t rgb);
void flow_gfx_put_px(FlowCanvas *c, int32_t x, int32_t y, uint32_t rgb);
void flow_gfx_blend_px(FlowCanvas *c, int32_t x, int32_t y, uint32_t rgb, uint8_t alpha);
void flow_gfx_fill_rect(FlowCanvas *c, int32_t x, int32_t y, int32_t w, int32_t h, uint32_t rgb);
void flow_gfx_fill_grad_v(FlowCanvas *c, int32_t x, int32_t y, int32_t w, int32_t h, uint32_t top_rgb, uint32_t bot_rgb);
void flow_gfx_hline(FlowCanvas *c, int32_t x, int32_t y, int32_t w, uint32_t rgb);
void flow_gfx_vline(FlowCanvas *c, int32_t x, int32_t y, int32_t h, uint32_t rgb);

/* Anti-aliased modern UI shapes */
void flow_gfx_round_rect(FlowCanvas *c, int32_t x, int32_t y, int32_t w, int32_t h,
                         int32_t radius, uint32_t fill_rgb, uint32_t border_rgb, int has_border);
void flow_gfx_round_rect_grad(FlowCanvas *c, int32_t x, int32_t y, int32_t w, int32_t h,
                              int32_t radius, uint32_t top_rgb, uint32_t bot_rgb,
                              uint32_t border_rgb, int has_border);
void flow_gfx_circle(FlowCanvas *c, int32_t cx, int32_t cy, int32_t radius, uint32_t rgb);
void flow_gfx_radial_glow(FlowCanvas *c, int32_t cx, int32_t cy, int32_t radius, uint32_t rgb, uint8_t max_alpha);

/* Progress bar pill */
void flow_gfx_progress_bar(FlowCanvas *c, int32_t x, int32_t y, int32_t w, int32_t h,
                           int32_t pct, uint32_t track_rgb, uint32_t fill_rgb);

/* Geometric Flow 'F' brand emblem */
void flow_gfx_draw_emblem(FlowCanvas *c, int32_t cx, int32_t cy, int32_t scale, uint32_t rgb);

/* Anti-aliased proportional typography */
int32_t flow_gfx_text_width(const FlowFont *font, const char *text, int32_t tracking);
void flow_gfx_text(FlowCanvas *c, const FlowFont *font, int32_t x, int32_t y,
                   const char *text, uint32_t rgb, int32_t tracking);
void flow_gfx_text_centered(FlowCanvas *c, const FlowFont *font, int32_t cx, int32_t y,
                            const char *text, uint32_t rgb, int32_t tracking);
void flow_gfx_text_right(FlowCanvas *c, const FlowFont *font, int32_t right_x, int32_t y,
                         const char *text, uint32_t rgb, int32_t tracking);

/* Freestanding string & formatting utilities */
size_t flow_strlen(const char *s);
void   flow_strcpy(char *dst, const char *src, size_t max_len);
void   flow_strcat(char *dst, const char *src, size_t max_len);
void   flow_fmt_u64(uint64_t val, char *buf, size_t max_len);
void   flow_fmt_hex64(uint64_t val, char *buf, size_t max_len);
void   flow_fmt_bytes(uint64_t bytes, char *buf, size_t max_len);

#endif /* FLOW_GFX_H */

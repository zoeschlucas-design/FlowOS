#!/usr/bin/env python3
from PIL import Image, ImageDraw, ImageFont

FACES = [
    (0, "/usr/share/fonts/truetype/sand-box/custom/Pretendard/Pretendard-Medium.otf", 15),
    (1, "/usr/share/fonts/truetype/sand-box/custom/Pretendard/Pretendard-SemiBold.otf", 26),
]

OUT_PATH = "/workspace/flowos/shared/flow_font.flow"

lines = []
lines.append("# Pure-Flow Smooth Anti-Aliased Proportional Sans-Serif Font (Pretendard Medium 15px + SemiBold 26px)")
lines.append("# 100% Pure Flow — 4-bit smooth alpha (16 anti-aliasing levels).")
lines.append("")
lines.append("Define flow font unpack chunk with dst as whole number and off as whole number and s as text")
lines.append("    Set n to length of s")
lines.append("    Set i to 1")
lines.append("    While i is at most n")
lines.append("        Set chb to byte i of s")
lines.append("        Set nib to chb minus 48")
lines.append("        Run mem write u8 with (dst plus off plus i minus 1), (nib multiplied by 17)")
lines.append("        Increase i by 1")
lines.append("    End while")
lines.append("End definition")
lines.append("")
lines.append("Define flow font put glyph with dst as whole number and goff as whole number and po as whole number and wh as whole number and xya as whole number")
lines.append("    Set g to dst plus goff")
lines.append("    Run mem write u32 with (g plus 0), po")
lines.append("    Run mem write u32 with (g plus 4), wh")
lines.append("    Run mem write u64 with (g plus 8), xya")
lines.append("End definition")
lines.append("")

pixel_chars = []
cur_off = 3072
glyph_calls = []

for face_id, font_path, size in FACES:
    font = ImageFont.truetype(font_path, size)
    ascent, descent = font.getmetrics()
    for code in range(32, 127):
        idx = code - 32
        goff = face_id * 1520 + idx * 16
        ch = chr(code)
        adv = max(1, int(round(font.getlength(ch))))
        if code == 32:
            xya = 128 | (0 << 16) | (adv << 32)
            glyph_calls.append((goff, cur_off, 0, xya))
            continue
        cw = max(size * 2, 48)
        ch_h = max(size * 2, 48)
        base_x = 8
        base_y = ascent + 2
        img = Image.new("L", (cw, ch_h), 0)
        draw = ImageDraw.Draw(img)
        draw.text((base_x, base_y), ch, fill=255, font=font, anchor="ls")
        bbox = img.getbbox()
        if not bbox:
            xya = 128 | (0 << 16) | (adv << 32)
            glyph_calls.append((goff, cur_off, 0, xya))
            continue
        x0, y0, x1, y1 = bbox
        gw = x1 - x0
        gh = y1 - y0
        xo = (x0 - base_x) + 128
        yo = max(0, y0 - 2)
        po = cur_off
        px = img.load()
        for yy in range(y0, y1):
            for xx in range(x0, x1):
                nib = (px[xx, yy] + 8) // 17
                if nib > 15:
                    nib = 15
                pixel_chars.append(chr(48 + nib))
        cur_off += gw * gh
        wh = gw | (gh << 16)
        xya = xo | (yo << 16) | (adv << 32)
        glyph_calls.append((goff, po, wh, xya))

all_pixels = "".join(pixel_chars)
chunk_size = 2048

lines.append("Define flow font init with dst as whole number")
lines.append("    Run pqc memzero with dst, 3072")
off = 3072
for i in range(0, len(all_pixels), chunk_size):
    chunk = all_pixels[i:i + chunk_size]
    lines.append(f'    Run flow font unpack chunk with dst, {off}, "{chunk}"')
    off += len(chunk)

for (goff, po, wh, xya) in glyph_calls:
    lines.append(f"    Run flow font put glyph with dst, {goff}, {po}, {wh}, {xya}")

lines.append("End definition")
lines.append("")

with open(OUT_PATH, "w") as f:
    f.write("\n".join(lines))

print(f"Generated {OUT_PATH}: alpha_bytes={len(all_pixels)}, total_bytes={cur_off}, lines={len(lines)}")

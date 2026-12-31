#!/usr/bin/env python3
"""Generate ANGLER branding artwork from vector primitives.

Produces:
  assets/boot_screen_source.png      1086x1448 anti-aliased master (white on black)
  assets/boot_screen_240x320.png     1-bit 240x320 touch splash preview
  assets/boot_screen.xbm             XBM copy of the 240x320 splash
  AWOKxDAG/boot_screen_data.h        PROGMEM header (set bit = black pixel,
                                     matching the Touch drawXBitmap path)
  AWOKxDAG/assets/*                  mirror of the assets/ copies
  AWOKxDAG/mini_boot_screen_data.h   via scripts/gen_mini_boot.py
  website/public/brand/logo.jpg      white tile with black emblem
  website/public/brand/favicon-{16,32,48}.png
  website/public/brand/apple-touch-icon.png

Run from the repository root:
  python3 scripts/gen_brand_art.py
"""
import subprocess
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
S = 4.525  # design (240x320) -> master (1086x1448) scale
W, H = 1086, 1448

FONT_BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
FONT_MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"


def sc(x):
    return int(round(x * S))


def centered_text(draw, text, y, font, fill=255):
    box = draw.textbbox((0, 0), text, font=font)
    tw = box[2] - box[0]
    th = box[3] - box[1]
    draw.text(((W - tw) // 2 - box[0], y - box[1]), text, font=font, fill=fill)
    return tw, th


def draw_emblem(draw, origin_x, origin_y, design_cx, design_cy, color=255, bg=0):
    """Draw ring + anglerfish in design coordinates offset to pixel origin."""
    dx = sc(design_cx) - origin_x
    dy = sc(design_cy) - origin_y

    def pt(x, y):
        return (dx + sc(x - design_cx), dy + sc(y - design_cy))

    def poly(points, fill):
        draw.polygon([pt(*p) for p in points], fill=fill)

    def circle(cx, cy, r, fill):
        px, py = pt(cx, cy)
        rr = sc(r)
        draw.ellipse([px - rr, py - rr, px + rr, py + rr], fill=fill)

    def line(points, width, fill):
        draw.line([pt(*p) for p in points], fill=fill, width=sc(width), joint="curve")

    # Outer ring + inner hairline.
    r_out, r_in = 79.0, 75.0
    cxp, cyp = pt(120, 200)
    draw.ellipse([cxp - sc(r_out), cyp - sc(r_out), cxp + sc(r_out), cyp + sc(r_out)],
                 outline=color, width=sc(4.0))
    draw.ellipse([cxp - sc(r_in), cyp - sc(r_in), cxp + sc(r_in), cyp + sc(r_in)],
                 outline=color, width=sc(1.2))

    # Tail fin.
    poly([(155, 206), (185, 180), (178, 206), (185, 232)], color)
    # Dorsal fin.
    poly([(107, 176), (133, 172), (143, 186)], color)
    # Pectoral fin (black notch inside body).
    poly([(127, 214), (147, 226), (127, 228)], bg)
    # Body.
    bx, by = pt(121, 206)
    draw.ellipse([bx - sc(45), by - sc(35), bx + sc(45), by + sc(35)], fill=color)
    # Re-draw pectoral fin over body.
    poly([(127, 212), (147, 224), (127, 228)], bg)

    # Open mouth wedge (black) facing left.
    poly([(91, 192), (129, 201), (131, 219), (97, 229), (59, 212)], bg)
    # Teeth: upper jaw pointing down, lower jaw pointing up.
    for i in range(4):
        x0 = 93 + i * 8.5
        poly([(x0, 195 + i * 2.0), (x0 + 5.5, 196 + i * 2.0),
              (x0 + 2.3, 205 + i * 2.0)], color)
    for i in range(4):
        x0 = 95 + i * 8.5
        poly([(x0, 227 - i * 1.8), (x0 + 5.5, 226 - i * 1.8),
              (x0 + 2.4, 217 - i * 1.8)], color)
    # Eye.
    circle(135, 188, 6.2, bg)
    circle(136.6, 186.4, 2.0, color)

    # Lure stalk from forehead up-left to glowing bulb.
    line([(126, 177), (117, 162), (103, 152), (94, 145)], 3.8, color)
    circle(92, 141, 9.4, color)
    # Tiny bioluminescent specks around the bulb.
    for sx, sy, sr in [(77, 128, 1.6), (106, 126, 1.3), (79, 151, 1.4), (110, 143, 1.1)]:
        circle(sx, sy, sr, color)


def build_master(path: Path, compact: bool = False):
    img = Image.new("L", (W, H), 0)
    draw = ImageDraw.Draw(img)

    # Wordmark sized to fit 208 design px.
    size = 120
    while size > 20:
        font = ImageFont.truetype(FONT_BOLD, size)
        box = draw.textbbox((0, 0), "ANGLER", font=font)
        if box[2] - box[0] <= sc(206):
            break
        size -= 2
    centered_text(draw, "ANGLER", sc(34 if not compact else 28), font)

    if not compact:
        mono = ImageFont.truetype(FONT_MONO, sc(10.5))
        centered_text(draw, "DUAL-BAND WIFI / BLE", sc(92), mono)
        # Flanking hairlines around the tagline.
        tw = draw.textbbox((0, 0), "DUAL-BAND WIFI / BLE", font=mono)[2]
        lane_y = sc(98)
        draw.line([(sc(16), lane_y), ((W - tw) // 2 - sc(8), lane_y)], fill=255, width=sc(1.0))
        draw.line([((W + tw) // 2 + sc(8), lane_y), (W - sc(16), lane_y)], fill=255, width=sc(1.0))

    if compact:
        # Mini-only: drop micro text that turns to noise at 96x128 and make the
        # emblem a little larger.
        draw_emblem_compact(draw)
    else:
        draw_emblem(draw, 0, 0, 120, 200)
        foot = ImageFont.truetype(FONT_MONO, sc(9.5))
        centered_text(draw, "ESP32-C5  v2.0.0", sc(297), foot)

    path.parent.mkdir(parents=True, exist_ok=True)
    img.save(path)
    return img


def draw_emblem_compact(draw):
    # Same emblem scaled ~1.08 around (120, 200), without small specks.
    scale = 1.08

    def pt(x, y):
        return (sc(120 + (x - 120) * scale), sc(200 + (y - 200) * scale))

    def poly(points, fill):
        draw.polygon([pt(*p) for p in points], fill=fill)

    def circle(cx, cy, r, fill):
        px, py = pt(cx, cy)
        rr = sc(r * scale)
        draw.ellipse([px - rr, py - rr, px + rr, py + rr], fill=fill)

    cxp, cyp = pt(120, 200)
    draw.ellipse([cxp - sc(79 * scale), cyp - sc(79 * scale),
                  cxp + sc(79 * scale), cyp + sc(79 * scale)],
                 outline=255, width=sc(4.0))
    poly([(152, 206), (181, 180), (174, 206), (181, 232)], 255)
    poly([(104, 176), (129, 172), (139, 186)], 255)
    bx, by = pt(119, 206)
    draw.ellipse([bx - sc(45 * scale), by - sc(35 * scale),
                  bx + sc(45 * scale), by + sc(35 * scale)], fill=255)
    poly([(124, 212), (144, 224), (124, 228)], 0)
    poly([(89, 192), (127, 201), (129, 219), (95, 229), (57, 212)], 0)
    for i in range(4):
        x0 = 91 + i * 8.5
        poly([(x0, 195 + i * 2.0), (x0 + 5.5, 196 + i * 2.0),
              (x0 + 2.3, 205 + i * 2.0)], 255)
    for i in range(4):
        x0 = 93 + i * 8.5
        poly([(x0, 227 - i * 1.8), (x0 + 5.5, 226 - i * 1.8),
              (x0 + 2.4, 217 - i * 1.8)], 255)
    circle(133, 188, 6.2, 0)
    draw.line([pt(124, 177), pt(115, 162), pt(101, 152), pt(92, 145)],
              fill=255, width=sc(3.8 * scale), joint="curve")
    circle(90, 141, 9.4, 255)


def build_touch_bitmap(master: Image.Image, png_path: Path, xbm_path: Path, header_path: Path):
    small = master.resize((240, 320), Image.LANCZOS)
    bits = small.point(lambda p: 255 if p >= 128 else 0, mode="1")
    bits.save(png_path)

    # Header: set bit = black pixel (pixel value 0), LSB-first per byte.
    src = bits.convert("L")
    px = src.load()
    data = bytearray()
    for y in range(320):
        for b in range(30):
            byte = 0
            for bit in range(8):
                x = b * 8 + bit
                if x < 240 and px[x, y] == 0:
                    byte |= 1 << bit
            data.append(byte)

    lines = [
        "#pragma once",
        "",
        "#include <Arduino.h>",
        "",
        "constexpr int kBootScreenWidth = 240;",
        "constexpr int kBootScreenHeight = 320;",
        "const uint8_t kBootScreenBitmap[] PROGMEM = {",
    ]
    for i in range(0, len(data), 12):
        lines.append("  " + ", ".join(f"0x{v:02X}" for v in data[i:i + 12]) + ",")
    lines.append("  };")
    header_path.write_text("\n".join(lines) + "\n")

    # XBM text (XBM bit set = foreground white pixel, MSB-first).
    x_px = bits.convert("L").load()
    xb = bytearray()
    for y in range(320):
        for b in range(30):
            byte = 0
            for bit in range(8):
                x = b * 8 + bit
                if x < 240 and x_px[x, y]:
                    byte |= 1 << (7 - bit)
            xb.append(byte)
    xbm = ["#define boot_screen_width 240", "#define boot_screen_height 320",
           "static unsigned char boot_screen_bits[] = {"]
    for i in range(0, len(xb), 12):
        xbm.append("  " + ", ".join(f"0x{v:02X}" for v in xb[i:i + 12]) + ",")
    xbm.append("};")
    xbm_path.write_text("\n".join(xbm) + "\n")
    return bits


def build_brand_images(master: Image.Image):
    # Crop emblem region in master coordinates (design box 26..214 x 114..286).
    crop = master.crop((sc(26), sc(114), sc(214), sc(286)))
    tile = Image.new("L", (800, 800), 255)
    # Fit emblem into 720x720 on white, invert to black-on-white.
    scale = min(720 / crop.width, 720 / crop.height)
    resized = crop.resize((int(crop.width * scale), int(crop.height * scale)), Image.LANCZOS)
    inv = resized.point(lambda p: 255 - p)
    tile.paste(inv, ((800 - resized.width) // 2, (800 - resized.height) // 2))
    out_dir = ROOT / "website" / "public" / "brand"
    out_dir.mkdir(parents=True, exist_ok=True)
    tile.convert("RGB").save(out_dir / "logo.jpg", quality=90)
    for name, size in [("favicon-16.png", 16), ("favicon-32.png", 32),
                       ("favicon-48.png", 48), ("apple-touch-icon.png", 180)]:
        tile.resize((size, size), Image.LANCZOS).save(out_dir / name)


def main():
    master_path = ROOT / "assets" / "boot_screen_source.png"
    master = build_master(master_path)
    bits = build_touch_bitmap(
        master,
        ROOT / "assets" / "boot_screen_240x320.png",
        ROOT / "assets" / "boot_screen.xbm",
        ROOT / "AWOKxDAG" / "boot_screen_data.h",
    )
    # Mirror assets into AWOKxDAG/assets.
    awok_assets = ROOT / "AWOKxDAG" / "assets"
    awok_assets.mkdir(parents=True, exist_ok=True)
    for name in ("boot_screen_source.png", "boot_screen_240x320.png", "boot_screen.xbm"):
        (awok_assets / name).write_bytes((ROOT / "assets" / name).read_bytes())

    # Mini splash header/preview from a compact variant without micro text.
    mini_src = ROOT / "assets" / "boot_screen_source_mini.png"
    build_master(mini_src, compact=True)
    subprocess.run([sys.executable, str(ROOT / "scripts" / "gen_mini_boot.py"),
                    "--src", str(mini_src),
                    "--out", str(ROOT / "AWOKxDAG" / "mini_boot_screen_data.h")],
                   check=True)

    build_brand_images(master)
    print("wrote ANGLER brand art")


if __name__ == "__main__":
    main()

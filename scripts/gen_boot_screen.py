#!/usr/bin/env python3
"""Generate the 240x240 colour Touch boot splash from assets/boot_screen_source.png.

The source is an RGBA master (the wolf-skull "0l1v3rTW15t" logotype). It is
composited over black, resized to 240x240 with LANCZOS, and written as:

  assets/boot_screen_240x240.png    resized RGB preview (black background)
  AWOKxDAG/boot_screen_data.h       PROGMEM uint16_t RGB565 bitmap
  AWOKxDAG/assets/                  mirror of the source + preview

The firmware centres the 240x240 bitmap vertically on the 240x320 Touch panel
and on the larger Pancake panel.

Run from the repository root:
  python3 scripts/gen_boot_screen.py
"""
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "assets" / "boot_screen_source.png"
SIZE = 240


def load_rgb() -> Image.Image:
    im = Image.open(SRC)
    if im.mode == "RGBA":
        bg = Image.new("RGB", im.size, (0, 0, 0))
        bg.paste(im, mask=im.split()[3])
        return bg
    return im.convert("RGB")


def rgb565(r: int, g: int, b: int) -> int:
    return ((r & 0xF8) << 8) | ((g & 0xFC) << 3) | (b >> 3)


def main() -> None:
    rgb = load_rgb().resize((SIZE, SIZE), Image.LANCZOS)
    out_png = ROOT / "assets" / "boot_screen_240x240.png"
    rgb.save(out_png)

    pixels = list(rgb.getdata())
    words = [rgb565(r, g, b) for (r, g, b) in pixels]
    lines = [
        "#pragma once",
        "",
        "#include <Arduino.h>",
        "",
        f"constexpr int kBootScreenWidth = {SIZE};",
        f"constexpr int kBootScreenHeight = {SIZE};",
        "const uint16_t kBootScreenBitmap[] PROGMEM = {",
    ]
    for i in range(0, len(words), 12):
        lines.append("  " + ", ".join(f"0x{v:04X}" for v in words[i:i + 12]) + ",")
    lines.append("};")
    (ROOT / "AWOKxDAG" / "boot_screen_data.h").write_text("\n".join(lines) + "\n")

    mirror = ROOT / "AWOKxDAG" / "assets"
    mirror.mkdir(parents=True, exist_ok=True)
    (mirror / "boot_screen_source.png").write_bytes(SRC.read_bytes())
    (mirror / "boot_screen_240x240.png").write_bytes(out_png.read_bytes())
    print(f"wrote {out_png} and AWOKxDAG/boot_screen_data.h ({len(words)} pixels)")


if __name__ == "__main__":
    main()

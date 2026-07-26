"""Regenerate cyberlens.png/.ico/.icns from cyberlens.svg.

Run after editing the SVG:

    python packaging/icon/generate.py

Requires `cairosvg` and `Pillow` (not runtime dependencies of CyberLens
itself — install with `pip install cairosvg pillow` if missing).
"""

from __future__ import annotations

from pathlib import Path

import cairosvg
from PIL import Image

HERE = Path(__file__).parent
SVG = HERE / "cyberlens.svg"

ICO_SIZES = [16, 24, 32, 48, 64, 128, 256]
ICNS_SIZES = [32, 64, 128, 256, 512, 1024]


def render(size: int) -> Image.Image:
    png_bytes = cairosvg.svg2png(url=str(SVG), output_width=size, output_height=size)
    from io import BytesIO

    return Image.open(BytesIO(png_bytes)).convert("RGBA")


def main() -> None:
    all_sizes = sorted(set(ICO_SIZES) | set(ICNS_SIZES) | {512})
    images = {size: render(size) for size in all_sizes}

    images[512].save(HERE / "cyberlens.png")

    ico_images = [images[s] for s in ICO_SIZES]
    ico_images[-1].save(
        HERE / "cyberlens.ico",
        sizes=[(s, s) for s in ICO_SIZES],
        append_images=ico_images[:-1],
    )

    icns_images = [images[s] for s in ICNS_SIZES]
    icns_images[-1].save(HERE / "cyberlens.icns", append_images=icns_images[:-1])

    print(f"Wrote {HERE}/cyberlens.png, .ico, .icns")


if __name__ == "__main__":
    main()

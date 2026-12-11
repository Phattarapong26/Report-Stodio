"""Header badge + code-block window dots, drawn as PNG (no external assets needed)."""
import os
from PIL import Image, ImageDraw, ImageFont

S = 4  # px per pt
LIB_BOLD = "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"


def badge(outdir, colors=None, wh=(70.6, 26.3), text="TLP : AMBER"):
    colors = colors or {"band": "000000", "text": "FFC000", "body": "555555", "dots": ["BBBBBB", "FFC000", "BBBBBB"]}
    w, h = int(wh[0] * S), int(wh[1] * S)
    band_h = int(12 * S)
    img = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, w, band_h], fill=tuple(bytes.fromhex(colors["band"])) + (255,))
    f = ImageFont.truetype(LIB_BOLD, int(9 * S * 0.98))
    bb = d.textbbox((0, 0), text, font=f)
    d.text(((w - (bb[2] - bb[0])) / 2 - bb[0], (band_h - (bb[3] - bb[1])) / 2 - bb[1]),
           text, font=f, fill=tuple(bytes.fromhex(colors["text"])) + (255,))
    top = band_h + 1.5 * S
    d.rectangle([14.3 * S, top, 57.0 * S, h], fill=tuple(bytes.fromhex(colors["body"])) + (255,))
    for i, x in enumerate((18.0, 30.8, 43.6)):
        col = colors["dots"][min(i, len(colors["dots"]) - 1)]
        d.rectangle([x * S, top + 1.5 * S, (x + 9.8) * S, h - 1.6 * S],
                    fill=tuple(bytes.fromhex(col)) + (255,))
    p = os.path.join(outdir, "badge.png")
    img.save(p)
    return p


def dots(outdir, colors=None, wh=(31.5, 7.5)):
    colors = colors or ["FF5E57", "FFBD2E", "28CA42"]
    w, h = int(wh[0] * S), int(wh[1] * S)
    img = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    for i, x in enumerate((0, 12, 24)):
        col = colors[min(i, len(colors) - 1)]
        d.rectangle([x * S, 0, (x + 7.5) * S - 1, h - 1], fill=tuple(bytes.fromhex(col)) + (255,))
    p = os.path.join(outdir, "dots.png")
    img.save(p)
    return p


if __name__ == "__main__":
    import sys
    o = sys.argv[1] if len(sys.argv) > 1 else "."
    print(badge(o), dots(o))

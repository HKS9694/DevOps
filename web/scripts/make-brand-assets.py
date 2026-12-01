"""One-off: cuts the EsyShapes logo out of the screenshot the owner sent and writes transparent PNGs into src/assets/brand/.
Usage: python3 scripts/make-brand-assets.py /path/to/logo-screenshot.png
Replace the output files with the real SVG/PNG when the original arrives; no code change is needed for same-named files."""
import sys
from collections import deque
from pathlib import Path

import numpy as np
from PIL import Image

SRC = Path(sys.argv[1])
OUT = Path(__file__).resolve().parent.parent / "src" / "assets" / "brand"
OUT.mkdir(parents=True, exist_ok=True)
im = Image.open(SRC).convert("RGB")
a = np.asarray(im).astype(float)


def unmatte(rgb: np.ndarray, inside_keep: np.ndarray | None = None) -> Image.Image:
    """Turns 'colour on white' into colour with transparency (so edges stay smooth on any background)."""
    mn = rgb.min(axis=2)
    alpha = np.clip((255 - mn) / 255.0, 0, 1)
    alpha_safe = np.where(alpha < 1e-3, 1, alpha)
    true = np.clip((rgb - 255 * (1 - alpha[..., None])) / alpha_safe[..., None], 0, 255)
    if inside_keep is not None:                       # white that is part of the artwork (the cloud) stays opaque white
        alpha = np.where(inside_keep, 1.0, alpha)
        true = np.where(inside_keep[..., None], 255, true)
    out = np.dstack([true, alpha * 255]).astype(np.uint8)
    return Image.fromarray(out, "RGBA")


def outside_white(rgb: np.ndarray) -> np.ndarray:
    """White pixels connected to the border of the crop: the background, not the cloud."""
    h, w, _ = rgb.shape
    near = (rgb.min(axis=2) > 240)
    seen = np.zeros((h, w), bool)
    q = deque((y, x) for y in range(h) for x in (0, w - 1) if near[y, x]) 
    q.extend((y, x) for x in range(w) for y in (0, h - 1) if near[y, x])
    for y, x in q:
        seen[y, x] = True
    while q:
        y, x = q.popleft()
        for dy, dx in ((1, 0), (-1, 0), (0, 1), (0, -1)):
            ny, nx = y + dy, x + dx
            if 0 <= ny < h and 0 <= nx < w and near[ny, nx] and not seen[ny, nx]:
                seen[ny, nx] = True
                q.append((ny, nx))
    return seen


def crop(box):
    return a[box[1]:box[3] + 1, box[0]:box[2] + 1]


def save(name, rgb, keep_cloud):
    keep = None
    if keep_cloud:
        out = outside_white(rgb)
        keep = ~out & (rgb.min(axis=2) > 240)          # enclosed white = cloud
    img = unmatte(rgb, keep)
    bbox = img.getchannel("A").point(lambda v: 255 if v > 8 else 0).getbbox()
    img = img.crop(bbox)
    img.save(OUT / name, optimize=True)
    return img.size


pad = 6
full = (126 - pad, 108 - pad, 789 + pad, 255 + pad)
mark = (126 - pad, 108 - pad, 251 + pad, 255 + pad)
print("logo-full.png", save("logo-full.png", crop(full), True))
print("logo-mark.png", save("logo-mark.png", crop(mark), True))
# favicon / app icon: the mark centred on a square with a little room
m = Image.open(OUT / "logo-mark.png")
for size, name in ((256, "icon.png"), (180, "apple-icon.png")):
    canvas = Image.new("RGBA", (size, size), (255, 255, 255, 0 if name == "icon.png" else 255))
    scale = (size * 0.86) / max(m.size)
    r = m.resize((round(m.width * scale), round(m.height * scale)), Image.LANCZOS)
    canvas.alpha_composite(r, ((size - r.width) // 2, (size - r.height) // 2))
    canvas.save(OUT / name, optimize=True)
print("done")

"""Shrinks the captured product screens (e2e/.tmp/shots) into src/assets/screens: PNG, 1280 wide, palette-reduced."""
from pathlib import Path

from PIL import Image

root = Path(__file__).resolve().parent.parent
src, out = root / "e2e" / ".tmp" / "shots", root / "src" / "assets" / "screens"
out.mkdir(parents=True, exist_ok=True)
for f in sorted(src.glob("*.png")):
    im = Image.open(f).convert("RGB")
    im = im.quantize(colors=96, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
    im.save(out / f.name, optimize=True)
    print(f.name, im.size, (out / f.name).stat().st_size // 1024, "KB")

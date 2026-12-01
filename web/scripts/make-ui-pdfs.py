"""Builds one PDF per product from the page screenshots in web/e2e/.tmp/pdf (see e2e/capture-pdf.spec.ts).
Run: python3 web/scripts/make-ui-pdfs.py  -> docs/ui-pdf/{EsyShapes-website,EsyIT-Manage,EsySecure-Watch}-UI.pdf"""
import re
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont
ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "web/e2e/.tmp/pdf"
OUT = ROOT / "docs/ui-pdf"
OUT.mkdir(parents=True, exist_ok=True)
FONT = next((f for f in ["/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/dejavu/DejaVuSans.ttf"] if Path(f).exists()), None)
def font(n): return ImageFont.truetype(FONT, n) if FONT else ImageFont.load_default()
SETS = [("shapes", "EsyShapes-website-UI", "EsyShapes: company website", "Every public page: home, both products, how to use, services, contact, login, privacy, terms."),
        ("esyit", "EsyIT-Manage-UI", "EsyIT Manage: dashboard pages", "Tickets, ticket detail, approvals, quality report, settings."),
        ("secure", "EsySecure-Watch-UI", "EsySecure Watch: dashboard pages", "Overview, leaked passwords, Cloud Watchdog, readiness, Shadow AI Guard, API Key Watch, Backup Restore Verifier, AI Agent Firewall.")]
W = 1280
def cover(title, sub, n):
    im = Image.new("RGB", (W, 800), "#0f3d2e"); d = ImageDraw.Draw(im)
    d.text((80, 300), title, font=font(46), fill="white"); d.text((80, 380), sub, font=font(22), fill="#cfe9dc")
    d.text((80, 700), f"{n} pages. Screenshots of the product with demo data only. Not a guarantee or certification.", font=font(18), fill="#9fc9b4")
    return im
for key, fname, title, sub in SETS:
    files = sorted((SRC / key).glob("*.png"))
    if not files: print("no shots for", key); continue
    pages = [cover(title, sub, len(files))]
    for f in files:
        im = Image.open(f).convert("RGB")
        label = re.sub(r"^\d+-", "", f.stem).replace("-", " ").capitalize()
        bar = Image.new("RGB", (im.width, 56), "#f1f5f3"); ImageDraw.Draw(bar).text((24, 14), label, font=font(24), fill="#0f3d2e")
        canvas = Image.new("RGB", (im.width, im.height + 56), "white"); canvas.paste(bar, (0, 0)); canvas.paste(im, (0, 56))
        pages.append(canvas)
    pages[0].save(OUT / f"{fname}.pdf", save_all=True, append_images=pages[1:], resolution=110)
    print(fname, len(pages), "pages")

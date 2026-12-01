"""PDF 'ransomware readiness' report from the same view the API returns. Pure function; every text is escaped for reportlab."""
import io

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.compliance.report import t

DISCLAIMER = ("Advisory report from automated read-only checks. It is not a guarantee that data can be recovered, not a certification, "
              "and the recovery time is a rough estimate unless marked measured.")
YES = {True: "Yes", False: "No"}


def hours(seconds: int | None) -> str:
    if seconds is None:
        return "not available"
    h = seconds / 3600
    return f"about {h:.1f} hours" if h >= 1 else f"about {max(1, round(seconds / 60))} minutes"


def build_pdf(view: dict, company: str, generated: str) -> bytes:
    ss = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=ss["BodyText"], fontSize=9, leading=12)
    small = ParagraphStyle("small", parent=body, fontSize=8, leading=10)
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontSize=20)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=14, spaceBefore=10)
    buf = io.BytesIO()

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.drawString(15 * mm, 8 * mm, "EsySecure Watch · Advisory. Not a guarantee or a certification.")
        canvas.drawRightString(A4[0] - 15 * mm, 8 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm, bottomMargin=16 * mm,
                            title="Ransomware readiness report", author="", pageCompression=0)
    r = view["readiness"]
    rec = r["recovery"]
    pct = "no critical resources found" if r["percent"] is None else f"{r['percent']}%"
    s: list = [Paragraph("Ransomware readiness report", h1), Paragraph(f"Prepared for {t(company)} · generated {t(generated)}", body), Spacer(1, 6),
               Paragraph(t(DISCLAIMER), body), Paragraph("Summary", h2),
               Paragraph(f"<b>{t(pct)}</b> of critical resources pass every check ({r['critical_ok']} of {r['critical_total']}).", body),
               Paragraph(f"Estimated time to recover the slowest critical resource, with a 30-minute allowance: <b>{t(hours(rec['seconds']))}</b> "
                         f"({'measured by test restores' if rec['basis'] == 'measured' else 'rough estimate, not measured'}).", body)]
    if view.get("unreadable"):
        s.append(Paragraph("Some services could not be read on the last run (" + t(", ".join(view["unreadable"])) + "); results for them are unchanged from before.", body))
    s.append(Paragraph("Critical resources", h2))
    rows = [["Resource", "Type", "Last good backup", "Protected", "Other region", "Result"]]
    for x in view["resources"]:
        if not x["critical"]:
            continue
        rows.append([Paragraph(t(x["name"]), small), x["type"], t(x["last_ok"] or "none"), YES[x["immutable"]], YES[x["cross_region"]],
                     Paragraph("OK" if not x["checks"] else t("; ".join(c["code"].replace("_", " ") for c in x["checks"])), small)])
    tbl = Table(rows, colWidths=[50 * mm, 15 * mm, 35 * mm, 20 * mm, 22 * mm, 38 * mm], repeatRows=1)
    tbl.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e5e7eb")), ("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
                             ("FONTSIZE", (0, 0), (-1, -1), 8), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    s.append(tbl)
    s.append(Paragraph("Gaps and what to do", h2))
    gaps = [(x, c) for x in view["resources"] if x["critical"] for c in x["checks"]]
    if not gaps:
        s.append(Paragraph("Our checks found no gaps. That means they found nothing to report, not that nothing can go wrong.", body))
    for x, c in gaps:
        s.append(Paragraph(f"<b>{t(c['title'])}</b> ({t(c['severity'])}). {t(c['why'])} <i>What to do:</i> {t(c['fix'])}", body))
        s.append(Spacer(1, 3))
    doc.build(s, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()

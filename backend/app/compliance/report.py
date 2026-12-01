"""PDF readiness report from the assessment view (the same dict the API returns). Pure function.

Every piece of text that came from a person or from content is escaped before it reaches reportlab's
mini-markup, so a note such as "<img src=file:///etc/passwd>" prints as text and cannot pull in files or
change the layout. The built-in PDF fonts only cover Latin-1; other scripts are replaced with "?" (a
bundled Unicode font is a known follow-up). Evidence is listed by file name only, never its contents."""
import io
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

ANSWER = {"yes": "Yes", "partly": "Partly", "no": "No", "na": "Not applicable"}
STATE = {"no": "No", "partly": "Partly", "unanswered": "Not answered"}


def t(value) -> str:
    """Escaped, Latin-1-safe text for a Paragraph."""
    return escape(str("" if value is None else value).encode("latin-1", "replace").decode("latin-1"))


def build_pdf(view: dict, company: str, generated: str) -> bytes:
    ss = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=ss["BodyText"], fontSize=9, leading=12)
    small = ParagraphStyle("small", parent=body, fontSize=8, leading=10, textColor=colors.HexColor("#444444"))
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontSize=20)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=14, spaceBefore=10)
    h3 = ParagraphStyle("h3", parent=ss["Heading3"], fontSize=11, spaceBefore=8)
    buf = io.BytesIO()

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#555555"))
        canvas.drawString(15 * mm, 8 * mm, "EsySecure Watch · Readiness guidance, not legal advice and not a certification.")
        canvas.drawRightString(A4[0] - 15 * mm, 8 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm, bottomMargin=16 * mm,
                            title="Readiness report", author="", pageCompression=0)
    s: list = [Paragraph("Readiness report", h1), Paragraph(f"Prepared for {t(company)}", body),
               Paragraph(f"Generated {t(generated)} · content version {t(view['pack_version'])} · assessment #{view['id']}", small),
               Spacer(1, 6), Paragraph(t(view["disclaimer"]), body)]
    if view.get("outdated"):
        s.append(Paragraph("<b>Note:</b> the questionnaire content has been updated since this assessment was started; "
                           "answers to changed questions are not counted until reviewed.", body))
    o = view["overall"]
    s += [Paragraph("Overall readiness score (advisory)", h2),
          Paragraph(f"<b>{o['percent']}%</b> · {o['answered']} answered, {o['unanswered']} not answered, {o['not_applicable']} not applicable", body)]
    rows = [["Framework", "Region", "Score", "Answered", "Not answered"]]
    for f in view["frameworks_info"]:
        sc = f["score"]
        rows.append([Paragraph(t(f["name"]), small), Paragraph(t(f["region"]), small), f"{sc['percent']}%", str(sc["answered"]), str(sc["unanswered"])])
    tbl = Table(rows, colWidths=[75 * mm, 35 * mm, 20 * mm, 25 * mm, 25 * mm], repeatRows=1)
    tbl.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e5e7eb")), ("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
                             ("FONTSIZE", (0, 0), (-1, -1), 8), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    s += [Spacer(1, 4), tbl]
    s.append(Paragraph("Readiness by area", h2))
    area = [["Area", "Score", "Answered", "Not answered"]] + [[Paragraph(t(d["title"]), small), f"{d['score']['percent']}%", str(d["score"]["answered"]), str(d["score"]["unanswered"])] for d in view["domains"]]
    at = Table(area, colWidths=[75 * mm, 25 * mm, 30 * mm, 30 * mm], repeatRows=1)
    at.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e5e7eb")), ("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
                            ("FONTSIZE", (0, 0), (-1, -1), 8), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    s.append(at)
    unreviewed = [f for f in view["frameworks_info"] if f["review_needed"]]
    if unreviewed:
        s.append(Paragraph("<b>Legal review:</b> the content for " + ", ".join(t(f["name"]) for f in unreviewed) +
                           " has not been reviewed by a lawyer, and its legal references are unverified placeholders. "
                           "Have it checked in each relevant country before relying on it.", body))

    s.append(Paragraph("Priority gaps", h2))
    if not view["gaps"]:
        s.append(Paragraph("No gaps: every applicable control is answered Yes or marked not applicable.", body))
    else:
        g = [["Control", "Status", "Frameworks", "What to do"]]
        for x in view["gaps"][:60]:
            g.append([Paragraph(t(x["title"]), small), STATE[x["state"]], Paragraph(t(", ".join(x["frameworks"])), small), Paragraph(t(x["how"]), small)])
        gt = Table(g, colWidths=[50 * mm, 22 * mm, 28 * mm, 80 * mm], repeatRows=1)
        gt.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e5e7eb")), ("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
                                ("FONTSIZE", (0, 0), (-1, -1), 8), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        s.append(gt)
        if len(view["gaps"]) > 60:
            s.append(Paragraph(f"{len(view['gaps']) - 60} more gaps are listed in the application.", small))

    for f in view["frameworks_info"]:
        s += [PageBreak(), Paragraph(t(f["name"]), h2),
              Paragraph(f"{t(f['region'])} · {t(f['version'])} · score <b>{f['score']['percent']}%</b>", body)]
        params = {k: v for k, v in f["parameters"].items() if v is not None}
        if params:
            s.append(Paragraph("Parameters noted in this framework's content (verify with counsel): " +
                               "; ".join(f"{t(k.replace('_', ' '))}: {t(v)}" for k, v in params.items()), small))
        for d in view["domains"]:
            mine = [c for c in d["controls"] if any(x["id"] == f["id"] for x in c["frameworks"])]
            if not mine:
                continue
            s.append(Paragraph(t(d["title"]), h3))
            for c in mine:
                a = c["answer"]
                ref = next((x["ref"] for x in c["frameworks"] if x["id"] == f["id"]), "")
                state = "Needs review (question changed)" if c["needs_review"] else (ANSWER[a["value"]] if a else "Not answered")
                lines = [f"<b>{t(c['title'])}</b> · {state}" + (" · <i>legal review needed</i>" if c["review_needed"] else "")]
                if ref:
                    lines.append(f"Reference (unverified): {t(ref)}")
                if a and a["source"] == "auto":
                    lines.append(f"Suggested automatically: {t(a['source_detail'])}")
                if a and a["notes"]:
                    lines.append(f"Notes: {t(a['notes'])}")
                if c["evidence"]:
                    lines.append("Evidence files: " + ", ".join(t(e["name"]) for e in c["evidence"]))
                s.append(Paragraph("<br/>".join(lines), body))
                s.append(Spacer(1, 3))
    doc.build(s, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()

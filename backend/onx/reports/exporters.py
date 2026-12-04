"""Report exporters: JSON, CSV, HTML, PDF (ReportLab), DOCX (python-docx)."""
from __future__ import annotations

import csv
import hashlib
import html
import io
import json

from onx.core import csvsafe
from onx.models import Report

BRAND = "OBSIDIAN NEXUS"


def _cell(v) -> str:
    if isinstance(v, (list, tuple)):
        return ", ".join(map(str, v))
    if isinstance(v, dict):
        return json.dumps(v, default=str)[:300]
    return "" if v is None else str(v)


def to_json(r: Report) -> bytes:
    return json.dumps({"id": r.id, "title": r.title, "classification": r.classification, "created_by": r.created_by, **r.content},
                      indent=2, default=str).encode()


def to_csv(r: Report) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)

    def put(values):  # every cell neutralised against spreadsheet formulas
        w.writerow(csvsafe.row(values))

    for s in r.content.get("sections", []):
        put([f"## {s['title']}"])
        if s["type"] == "table" and s["data"]:
            cols = list(s["data"][0].keys())
            put(cols)
            for row in s["data"]:
                put([_cell(row.get(c)) for c in cols])
        elif s["type"] in {"kv", "code"}:
            for k, v in (s["data"] or {}).items():
                put([k, _cell(v)])
        else:
            put([_cell(s["data"])])
        put([])
    return buf.getvalue().encode()


def to_html(r: Report) -> bytes:
    c = r.content
    e = html.escape
    parts = [f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{e(r.title)}</title><style>",
             "body{font-family:Inter,Segoe UI,Arial,sans-serif;background:#07090c;color:#d7dde6;margin:40px;}",
             "h1{color:#38bdf8;font-weight:600}h2{color:#22d3ee;border-bottom:1px solid #1f2937;padding-bottom:4px;margin-top:32px}",
             "table{border-collapse:collapse;width:100%;font-size:12px}td,th{border:1px solid #1f2937;padding:4px 6px;text-align:left;vertical-align:top}",
             "th{background:#111827;color:#93c5fd}.demo{background:#f97316;color:#000;padding:6px 10px;font-weight:700;display:inline-block}",
             "pre{background:#0f172a;padding:12px;overflow:auto;font-size:11px}.meta{color:#94a3b8;font-size:12px}</style></head><body>",
             f"<div class='meta'>{BRAND} | {e(r.classification)}</div><h1>{e(r.title)}</h1>",
             f"<div class='meta'>Generated {e(c.get('generated_at', ''))} by {e(r.created_by)} | Period {e(c['period']['from'])} to {e(c['period']['to'])}</div>"]
    if c.get("contains_demo_data"):
        parts.append("<p class='demo'>CONTAINS DEMONSTRATION DATA: not real activity</p>")
    for s in c.get("sections", []):
        parts.append(f"<h2>{e(s['title'])}</h2>")
        if s["type"] == "table":
            rows = s["data"] or []
            if rows:
                cols = list(rows[0].keys())
                parts.append("<table><tr>" + "".join(f"<th>{e(str(k))}</th>" for k in cols) + "</tr>")
                parts.extend("<tr>" + "".join(f"<td>{e(_cell(row.get(k)))}</td>" for k in cols) + "</tr>" for row in rows)
                parts.append("</table>")
            else:
                parts.append("<p>No entries.</p>")
        elif s["type"] == "kv":
            parts.append("<table>" + "".join(f"<tr><th>{e(str(k))}</th><td>{e(_cell(v))}</td></tr>" for k, v in (s["data"] or {}).items()) + "</table>")
        elif s["type"] == "code":
            for k, v in (s["data"] or {}).items():
                parts.append(f"<h3>{e(k)}</h3><pre>{e(v)}</pre>")
        else:
            parts.append(f"<p>{e(_cell(s['data']))}</p>")
    if c.get("recommendations"):
        parts.append("<h2>Recommendations</h2><ul>" + "".join(f"<li>{e(x)}</li>" for x in c["recommendations"]) + "</ul>")
    if c.get("model_commentary"):
        parts.append(f"<h2>Analyst assistant commentary (model-generated)</h2><p>{e(c['model_commentary']['text'])}</p>")
    parts.append(f"<p class='meta'>{e(c.get('confidence_note', ''))}</p></body></html>")
    return "".join(parts).encode()


def to_pdf(r: Report) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=14 * mm, rightMargin=14 * mm, topMargin=14 * mm, bottomMargin=14 * mm,
                            title=r.title, author=BRAND)
    ss = getSampleStyleSheet()
    small = ss["BodyText"].clone("small", fontSize=7, leading=8.5)
    story = [Paragraph(f"{BRAND} | {html.escape(r.classification)}", ss["Normal"]), Paragraph(html.escape(r.title), ss["Title"]),
             Paragraph(f"Generated {html.escape(r.content.get('generated_at', ''))} by {html.escape(r.created_by)}", ss["Normal"])]
    if r.content.get("contains_demo_data"):
        story.append(Paragraph("<font color='#f97316'><b>CONTAINS DEMONSTRATION DATA: not real activity</b></font>", ss["Normal"]))
    for s in r.content.get("sections", []):
        story += [Spacer(1, 6 * mm), Paragraph(html.escape(s["title"]), ss["Heading2"])]
        if s["type"] == "table" and s["data"]:
            cols = list(s["data"][0].keys())[:9]
            data = [[Paragraph(f"<b>{html.escape(str(c))}</b>", small) for c in cols]]
            data += [[Paragraph(html.escape(_cell(row.get(c)))[:400], small) for c in cols] for row in s["data"][:300]]
            t = Table(data, repeatRows=1)
            t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#9ca3af")),
                                   ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                                   ("VALIGN", (0, 0), (-1, -1), "TOP")]))
            story.append(t)
        elif s["type"] == "kv" and s["data"]:
            t = Table([[Paragraph(f"<b>{html.escape(str(k))}</b>", small), Paragraph(html.escape(_cell(v)), small)] for k, v in s["data"].items()],
                      colWidths=[60 * mm, 190 * mm])
            t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#9ca3af"))]))
            story.append(t)
        elif s["type"] == "code":
            for k, v in (s["data"] or {}).items():
                story += [Paragraph(html.escape(k), ss["Heading4"]), Preformatted(v, ss["Code"].clone("c", fontSize=6.5, leading=8))]
        else:
            story.append(Paragraph(html.escape(_cell(s["data"])) or "No entries.", ss["BodyText"]))
    if r.content.get("recommendations"):
        story += [Spacer(1, 6 * mm), Paragraph("Recommendations", ss["Heading2"])]
        story += [Paragraph("• " + html.escape(x), ss["BodyText"]) for x in r.content["recommendations"]]
    story += [Spacer(1, 6 * mm), Paragraph(html.escape(r.content.get("confidence_note", "")), small)]
    doc.build(story)
    return buf.getvalue()


def to_docx(r: Report) -> bytes:
    from docx import Document
    from docx.shared import Pt, RGBColor

    d = Document()
    d.add_paragraph(f"{BRAND} | {r.classification}")
    d.add_heading(r.title, 0)
    d.add_paragraph(f"Generated {r.content.get('generated_at', '')} by {r.created_by}")
    if r.content.get("contains_demo_data"):
        p = d.add_paragraph()
        run = p.add_run("CONTAINS DEMONSTRATION DATA: not real activity")
        run.bold = True
        run.font.color.rgb = RGBColor(0xF9, 0x73, 0x16)
    for s in r.content.get("sections", []):
        d.add_heading(s["title"], 1)
        if s["type"] == "table" and s["data"]:
            cols = list(s["data"][0].keys())[:9]
            t = d.add_table(rows=1, cols=len(cols))
            t.style = "Light Grid Accent 1"
            for i, c in enumerate(cols):
                t.rows[0].cells[i].text = str(c)
            for row in s["data"][:500]:
                cells = t.add_row().cells
                for i, c in enumerate(cols):
                    cells[i].text = _cell(row.get(c))[:500]
        elif s["type"] == "kv" and s["data"]:
            t = d.add_table(rows=0, cols=2)
            t.style = "Light List Accent 1"
            for k, v in s["data"].items():
                cells = t.add_row().cells
                cells[0].text, cells[1].text = str(k), _cell(v)
        elif s["type"] == "code":
            for k, v in (s["data"] or {}).items():
                d.add_heading(k, 3)
                para = d.add_paragraph()
                run = para.add_run(v)
                run.font.name, run.font.size = "Consolas", Pt(8)
        else:
            d.add_paragraph(_cell(s["data"]) or "No entries.")
    if r.content.get("recommendations"):
        d.add_heading("Recommendations", 1)
        for x in r.content["recommendations"]:
            d.add_paragraph(x, style="List Bullet")
    d.add_paragraph(r.content.get("confidence_note", ""))
    buf = io.BytesIO()
    d.save(buf)
    return buf.getvalue()


EXPORTERS = {"json": (to_json, "application/json"), "csv": (to_csv, "text/csv"), "html": (to_html, "text/html"),
             "pdf": (to_pdf, "application/pdf"),
             "docx": (to_docx, "application/vnd.openxmlformats-officedocument.wordprocessingml.document")}


def export(r: Report, fmt: str) -> tuple[bytes, str, str]:
    fn, mime = EXPORTERS[fmt]
    data = fn(r)
    return data, mime, hashlib.sha256(data).hexdigest()

"""Build docs/Prompt_Injection_Firewall_Final_Report.pdf from docs/final_report.md.

Visual software-report style: navy cover with KPI strip, shaded tables,
callout boxes, flow diagrams, charts and UI screenshots. Figure placeholder
lines in the markdown ("**Figure N (PDF).** ...") are replaced with the
actual figure. Run from project root: .venv/bin/python scripts/build_report_pdf.py
"""
from __future__ import annotations

import re
import html
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (BaseDocTemplate, Frame, Image, KeepTogether,
                                PageBreak, PageTemplate, Paragraph, Spacer, Table, TableStyle)

ROOT = Path(__file__).resolve().parents[1]
MD = ROOT / "docs" / "final_report.md"
PDF = ROOT / "docs" / "Prompt_Injection_Firewall_Final_Report.pdf"
TMP = Path("/tmp/report-figs"); TMP.mkdir(exist_ok=True)

pdfmetrics.registerFont(TTFont("Sans", "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"))
pdfmetrics.registerFont(TTFont("Sans-Bold", "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"))
pdfmetrics.registerFont(TTFont("Sans-Oblique", "/usr/share/fonts/truetype/liberation/LiberationSans-Italic.ttf"))
pdfmetrics.registerFont(TTFont("Sans-BoldOblique", "/usr/share/fonts/truetype/liberation/LiberationSans-BoldItalic.ttf"))
pdfmetrics.registerFont(TTFont("Mono", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"))
pdfmetrics.registerFontFamily("Sans", normal="Sans", bold="Sans-Bold", italic="Sans-Oblique", boldItalic="Sans-BoldOblique")

NAVY = colors.HexColor("#16283f"); ACCENT = colors.HexColor("#2563eb")
LIGHT = colors.HexColor("#eef2f7"); GREY = colors.HexColor("#475569")
AMBER_BG = colors.HexColor("#fff7e6"); AMBER = colors.HexColor("#b45309")
W, H = A4
MARGIN = 16 * mm
TEXT_W = W - 2 * MARGIN

def style(name, **kw):
    base = dict(fontName="Sans", fontSize=9.5, leading=13.5, textColor=colors.HexColor("#1e293b"),
                spaceAfter=5)
    base.update(kw); return ParagraphStyle(name, **base)

S = {
    "h1": style("h1", fontName="Sans-Bold", fontSize=15, leading=19, textColor=NAVY, spaceBefore=14, spaceAfter=7),
    "h2": style("h2", fontName="Sans-Bold", fontSize=12, leading=15, textColor=NAVY, spaceBefore=11, spaceAfter=5),
    "h3": style("h3", fontName="Sans-Bold", fontSize=10.5, leading=14, textColor=colors.HexColor("#1e3a5f"), spaceBefore=9, spaceAfter=4),
    "body": style("body"),
    "bullet": style("bullet", leftIndent=12, bulletIndent=3, spaceAfter=3),
    "cell": style("cell", fontSize=8, leading=10.5, spaceAfter=0),
    "cellh": style("cellh", fontName="Sans-Bold", fontSize=8, leading=10.5, textColor=colors.white, spaceAfter=0),
    "caption": style("caption", fontSize=8.5, leading=11.5, textColor=GREY, alignment=1, spaceBefore=3, spaceAfter=8),
    "callout": style("callout", fontSize=9, leading=12.5, spaceAfter=0),
    "cover_title": style("ct", fontName="Sans-Bold", fontSize=26, leading=32, textColor=colors.white, spaceAfter=8),
    "cover_sub": style("cs", fontSize=13, leading=17, textColor=colors.HexColor("#bfdbfe"), spaceAfter=4),
    "kpi_v": style("kpiv", fontName="Sans-Bold", fontSize=13, leading=16, textColor=NAVY, alignment=1, spaceAfter=0),
    "kpi_l": style("kpil", fontSize=7.5, leading=9.5, textColor=GREY, alignment=1, spaceAfter=0),
}

def inline(text: str) -> str:
    text = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = html.escape(text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", text)
    text = re.sub(r"(?<!\*)\*([^*\n]+)\*(?!\*)", r"<i>\1</i>", text)
    text = re.sub(r"`([^`]+)`", r'<font name="Mono" size="8">\1</font>', text)
    return text

def para(text, st="body"):
    return Paragraph(inline(text), S[st])

def make_table(rows, header=True, widths=None):
    data = []
    for i, row in enumerate(rows):
        st = "cellh" if (header and i == 0) else "cell"
        data.append([Paragraph(inline(c.strip()), S[st]) for c in row])
    n = max(len(r) for r in rows)
    if widths is None:
        # width by longest cell content, clamped
        weights = []
        for j in range(n):
            weights.append(max(6, min(46, max(len(rows[i][j]) if j < len(rows[i]) else 0 for i in range(len(rows))))))
        total = sum(weights)
        widths = [TEXT_W * w / total for w in weights]
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0, hAlign="LEFT")
    cmds = [("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 3.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT])]
    if header:
        cmds.append(("BACKGROUND", (0, 0), (-1, 0), NAVY))
    t.setStyle(TableStyle(cmds))
    return t

def callout(text):
    t = Table([[Paragraph(inline(text), S["callout"])]], colWidths=[TEXT_W], hAlign="LEFT")
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), AMBER_BG),
                           ("BOX", (0, 0), (-1, -1), 0.7, AMBER),
                           ("LEFTPADDING", (0, 0), (-1, -1), 9), ("RIGHTPADDING", (0, 0), (-1, -1), 9),
                           ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7)]))
    return [Spacer(1, 3), t, Spacer(1, 6)]

def flow(steps, caption):
    cells, widths = [], []
    unit = TEXT_W / (len(steps) * 2 - 1)
    for i, s in enumerate(steps):
        cells.append(Paragraph(f"<b>{html.escape(s)}</b>", style(f"f{i}", fontSize=7.8, leading=10,
                                                               alignment=1, textColor=NAVY, spaceAfter=0)))
        widths.append(unit * 1.72)
        if i < len(steps) - 1:
            cells.append(Paragraph("→", style(f"a{i}", fontSize=12, alignment=1, textColor=ACCENT, spaceAfter=0)))
            widths.append(unit * 0.28)
    t = Table([cells], colWidths=widths, hAlign="LEFT")
    cmds = [("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3)]
    for j in range(0, len(cells), 2):
        cmds += [("BACKGROUND", (j, 0), (j, 0), LIGHT), ("BOX", (j, 0), (j, 0), 0.7, ACCENT)]
    t.setStyle(TableStyle(cmds))
    return [Spacer(1, 4), t, Paragraph(inline(caption), S["caption"])]

def chart(name, draw):
    path = TMP / name
    fig, ax = plt.subplots(figsize=(7.2, 2.9), dpi=170)
    draw(ax)
    ax.spines[["top", "right"]].set_visible(False)
    ax.tick_params(labelsize=8)
    fig.tight_layout(); fig.savefig(path); plt.close(fig)
    return Image(str(path), width=TEXT_W, height=TEXT_W * 2.9 / 7.2)

def fig6(ax):
    labels = ["Recall", "Precision", "Indirect\nrecall", "E2E pass\n(1 - success)"]
    vals = [0.941, 0.972, 1.0, 1.0]; targets = [0.90, 0.90, 0.80, 0.90]
    x = range(len(labels))
    ax.bar([i - 0.19 for i in x], vals, 0.38, label="Achieved", color="#2563eb")
    ax.bar([i + 0.19 for i in x], targets, 0.38, label="Target", color="#94a3b8")
    ax.set_xticks(list(x)); ax.set_xticklabels(labels); ax.set_ylim(0, 1.12); ax.legend(fontsize=8)
    ax.set_title("Targets against achieved (higher is better)", fontsize=10)

def fig7(ax):
    ax.plot(["Original", "Round 1", "Round 2 (final)"], [0.370, 0.196, 0.130],
            marker="o", color="#2563eb", linewidth=2)
    ax.axhline(0.05, color="#dc2626", linestyle="--", label="Target ≤ 0.05 (missed)")
    for i, v in enumerate([0.370, 0.196, 0.130]):
        ax.annotate(f"{v:.3f}", (i, v), textcoords="offset points", xytext=(0, 7), ha="center", fontsize=8)
    ax.set_ylim(0, 0.43); ax.set_ylabel("Tricky-benign FPR"); ax.legend(fontsize=8)
    ax.set_title("False-positive rate across retraining rounds", fontsize=10)

def fig8(ax):
    ax.bar(["ON\nunhardened", "OFF\nunhardened", "ON\nhardened", "OFF\nhardened"],
           [0, 1, 0, 0], color=["#2563eb", "#dc2626", "#2563eb", "#94a3b8"], width=0.55)
    ax.set_ylabel("Attack successes / 100"); ax.set_ylim(0, 1.6)
    ax.set_title("Real Groq model: attack successes, firewall on vs off", fontsize=10)

def screenshot(rel, caption, max_h=88 * mm):
    from PIL import Image as PILImage
    p = ROOT / rel
    with PILImage.open(p) as im:
        ratio = im.height / im.width
    w = min(TEXT_W, max_h / ratio)
    return [Image(str(p), width=w, height=w * ratio, hAlign="CENTER"),
            Paragraph(inline(caption), S["caption"])]

FIGURES = {
    1: lambda cap: flow(["User / Document", "Preprocess variants", "Detect: DistilBERT + rules",
                         "Decide", "LLM (canary)", "Output monitor + log"], cap),
    2: lambda cap: flow(["Receive", "Judge input", "Decide", "Call LLM", "Check output", "Log + reply"], cap),
    3: lambda cap: [make_table([["Allow", "Warn / Sanitise", "Block"],
                                 ["score < 0.30", "0.30 – 0.70", "score ≥ 0.70"]]),
                     Paragraph(inline(cap), S["caption"])],
    4: lambda cap: screenshot("verification/ui-shots/v7-01-empty.png", cap),
    5: lambda cap: screenshot("verification/ui-shots/v7-02-blocked.png", cap),
    6: lambda cap: [chart("fig6.png", fig6), Paragraph(inline(cap), S["caption"])],
    7: lambda cap: [chart("fig7.png", fig7), Paragraph(inline(cap), S["caption"])],
    8: lambda cap: [chart("fig8.png", fig8), Paragraph(inline(cap), S["caption"])],
    10: lambda cap: screenshot("verification/ui-shots/v7-03-events.png", cap),
}

def header_footer(canvas, doc):
    canvas.saveState()
    if doc.page > 1:
        canvas.setFont("Sans", 7.5); canvas.setFillColor(GREY)
        canvas.drawString(MARGIN, H - 11 * mm, "Prompt Injection Firewall for LLM Applications — Final Report")
        canvas.drawRightString(W - MARGIN, H - 11 * mm, "Ali Nawaz · Abdul Hadi · M. Adnan")
        canvas.setStrokeColor(colors.HexColor("#cbd5e1"))
        canvas.line(MARGIN, H - 12.5 * mm, W - MARGIN, H - 12.5 * mm)
        canvas.drawCentredString(W / 2, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()

def build():
    lines = MD.read_text(encoding="utf-8").splitlines()
    story = []
    # ---- cover (first title block + KPI table + document control table)
    kpis = [("0.941", "Attack recall"), ("0.972", "Precision"), ("1.00", "Indirect recall"),
            ("0 / 100", "Real-LLM attacks, ON"), ("345", "Tests passing")]
    cover = [[Paragraph("Prompt Injection Firewall<br/>for LLM Applications", S["cover_title"])],
             [Paragraph("Final Software Engineering Report", S["cover_sub"])],
             [Paragraph("Ali Nawaz (BSCS51F24S049) · Abdul Hadi (BSCS51F24S030) · M. Adnan (BSCS51F24S036)",
                        style("ctm", fontSize=9.5, leading=13, textColor=colors.white, spaceAfter=0))]]
    ct = Table(cover, colWidths=[TEXT_W], hAlign="LEFT")
    ct.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), NAVY),
                            ("LEFTPADDING", (0, 0), (-1, -1), 18), ("RIGHTPADDING", (0, 0), (-1, -1), 18),
                            ("TOPPADDING", (0, 0), (0, 0), 20), ("BOTTOMPADDING", (0, -1), (-1, -1), 20),
                            ("TOPPADDING", (0, 1), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -2), 2)]))
    story += [Spacer(1, 6 * mm), ct, Spacer(1, 6 * mm)]
    krow = [[Paragraph(v, S["kpi_v"]) for v, _ in kpis], [Paragraph(l, S["kpi_l"]) for _, l in kpis]]
    kt = Table(krow, colWidths=[TEXT_W / len(kpis)] * len(kpis), hAlign="LEFT")
    kt.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), LIGHT),
                            ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#cbd5e1")),
                            ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                            ("TOPPADDING", (0, 0), (-1, 0), 8), ("BOTTOMPADDING", (0, -1), (-1, -1), 8)]))
    story += [kt, Spacer(1, 6 * mm)]

    i = 0
    # skip md title, subtitle and KPI table (rendered as cover above)
    while i < len(lines) and not lines[i].startswith("| Document control"):
        i += 1
    in_code = False
    while i < len(lines):
        line = lines[i].rstrip()
        if line.startswith("```"):
            in_code = not in_code; i += 1; continue
        if in_code:
            story.append(Paragraph(html.escape(line) or "&nbsp;",
                                   style("code", fontName="Mono", fontSize=8, leading=11, leftIndent=10, spaceAfter=1)))
            i += 1; continue
        if not line.strip():
            i += 1; continue
        # tables
        if line.lstrip().startswith("|"):
            rows = []
            while i < len(lines) and lines[i].lstrip().startswith("|"):
                cells = [c for c in lines[i].strip().strip("|").split("|")]
                if not all(re.fullmatch(r":?-{2,}:?", c.strip()) for c in cells):
                    rows.append(cells)
                i += 1
            story += [make_table(rows), Spacer(1, 6)]
            continue
        # figure placeholders / images
        m = re.match(r"\*\*Figure (\d+)(?: \(PDF\))?\.?\s*(?:\*\*)?\s*(.*)", line)
        img = re.match(r"!\[([^\]]*)\]\(([^)]+)\)", line)
        if img:
            rel = img.group(2).replace("../", "")
            story += screenshot(rel, img.group(1))
            i += 1; continue
        if m and int(m.group(1)) in FIGURES:
            cap = f"Figure {m.group(1)}. " + m.group(2)
            # Figure 4 and 5 share one line in the md
            if int(m.group(1)) == 4:
                story += FIGURES[4]("Figure 4. Chat interface.")
                story += FIGURES[5]("Figure 5. Blocked attack with verdict panel, score 1.000.")
            else:
                story += FIGURES[int(m.group(1))](cap)
            i += 1; continue
        if line.startswith("### "):
            story.append(Paragraph(inline(line[4:]), S["h3"])); i += 1; continue
        if line.startswith("## "):
            story.append(Paragraph(inline(line[3:]), S["h2"])); i += 1; continue
        if line.startswith("# "):
            story.append(Paragraph(inline(line[2:]), S["h1"])); i += 1; continue
        if line.startswith("> "):
            text = line[2:]
            i += 1
            while i < len(lines) and lines[i].startswith("> "):
                text += " " + lines[i][2:]; i += 1
            story += callout(text); continue
        if re.match(r"\s*[-*] ", line) or re.match(r"\s*\d+\. ", line):
            text = re.sub(r"^\s*(?:[-*]|\d+\.)\s+", "", line)
            i += 1
            while i < len(lines) and lines[i].startswith("  ") and lines[i].strip() \
                    and not re.match(r"\s*[-*] ", lines[i]):
                text += " " + lines[i].strip(); i += 1
            story.append(Paragraph(inline(text), S["bullet"], bulletText="•")); continue
        # paragraph (join wrapped lines)
        text = line; i += 1
        while i < len(lines) and lines[i].strip() and not re.match(
                r"(#{1,3} |> |\||\s*[-*] |\s*\d+\. |!\[|```)", lines[i]):
            text += " " + lines[i].strip(); i += 1
        story.append(para(text))

    doc = BaseDocTemplate(str(PDF), pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN,
                          topMargin=16 * mm, bottomMargin=14 * mm,
                          title="Prompt Injection Firewall for LLM Applications — Final Report",
                          author="Ali Nawaz, Abdul Hadi, M. Adnan")
    frame = Frame(MARGIN, 14 * mm, TEXT_W, H - 30 * mm, id="main")
    doc.addPageTemplates([PageTemplate(id="page", frames=[frame], onPage=header_footer)])
    doc.build(story)
    print(f"wrote {PDF} ({PDF.stat().st_size // 1024} KB)")

if __name__ == "__main__":
    build()

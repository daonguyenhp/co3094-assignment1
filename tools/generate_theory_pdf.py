#!/usr/bin/env python3
"""Generate detailed theory PDF from report/theory_content_vi.py."""

import sys
from pathlib import Path

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "report"))
from theory_content_vi import PARAS  # noqa: E402

OUT = ROOT / "report" / "Theory_sampleapp_file_transfer.pdf"

pdfmetrics.registerFont(TTFont("VN", "C:/Windows/Fonts/arial.ttf"))
pdfmetrics.registerFont(TTFont("VN-Bold", "C:/Windows/Fonts/arialbd.ttf"))


def main():
    OUT.parent.mkdir(parents=True, exist_ok=True)
    styles = getSampleStyleSheet()
    title = ParagraphStyle(
        "T", parent=styles["Title"], fontName="VN-Bold",
        fontSize=15, leading=20, spaceAfter=16,
    )
    h1 = ParagraphStyle(
        "H1", parent=styles["Heading1"], fontName="VN-Bold",
        fontSize=12, leading=17, spaceBefore=14, spaceAfter=8,
    )
    h2 = ParagraphStyle(
        "H2", parent=styles["Heading2"], fontName="VN-Bold",
        fontSize=11, leading=15, spaceBefore=10, spaceAfter=6,
    )
    body = ParagraphStyle(
        "B", parent=styles["Normal"], fontName="VN",
        fontSize=10, leading=15, spaceAfter=9, alignment=4,
    )
    mapping = {0: title, 1: h1, 2: h2, 3: body}

    story = []
    for level, text in PARAS:
        story.append(Paragraph(text, mapping[level]))
        if level == 0:
            story.append(Spacer(1, 0.3 * cm))

    doc = SimpleDocTemplate(
        str(OUT),
        pagesize=A4,
        leftMargin=2 * cm,
        rightMargin=2 * cm,
        topMargin=1.8 * cm,
        bottomMargin=1.8 * cm,
        title="Ly thuyet chi tiet sampleapp.py va file_transfer.py",
        author="Nhom CO3094 BTL1",
    )
    doc.build(story)
    print(OUT)


if __name__ == "__main__":
    main()

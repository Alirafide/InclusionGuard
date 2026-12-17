"""Optional PDF report export using ReportLab Platypus."""
from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape


def write_pdf_report(report, destination: str | Path) -> Path:
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    except ImportError as exc:
        raise RuntimeError("PDF export requires the optional dependency: pip install inclusionguard[pdf]") from exc

    data = report.to_dict() if hasattr(report, "to_dict") else dict(report)
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    styles = getSampleStyleSheet()
    story = [Paragraph("InclusionGuard Security Assessment", styles["Title"]),
             Spacer(1, 5 * mm),
             Paragraph("Target: " + escape(str(data.get("target", ""))), styles["BodyText"]),
             Paragraph("Mode: " + escape(str(data.get("mode", ""))), styles["BodyText"]),
             Paragraph("Requests: " + str(int(data.get("requests_sent", 0))), styles["BodyText"]),
             Paragraph("Findings: " + str(len(data.get("findings", []))), styles["BodyText"]),
             Spacer(1, 5 * mm), Paragraph("Findings", styles["Heading2"])]
    rows = [["Type", "Severity", "Confidence", "Score", "Parameter", "Evidence"]]
    for item in data.get("findings", []):
        rows.append([str(item.get("type", "")), str(item.get("severity", "")),
                     str(item.get("confidence", "")), str(item.get("confidence_score", 0)), str(item.get("parameter", "")),
                     str(item.get("evidence", ""))])
    table = Table([[Paragraph(escape(str(cell)), styles["BodyText"]) for cell in row] for row in rows],
                  repeatRows=1, colWidths=[25*mm, 17*mm, 20*mm, 13*mm, 23*mm, 75*mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17324d")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#ccd5df")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
        ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(table)
    story.extend([Spacer(1, 5*mm), Paragraph("A negative canary result does not prove the absence of vulnerabilities.", styles["Italic"])])
    SimpleDocTemplate(str(path), pagesize=A4, rightMargin=15*mm, leftMargin=15*mm).build(story)
    return path

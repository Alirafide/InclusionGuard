"""Optional PDF report export. Install with: pip install inclusionguard[pdf]."""
from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape


def write_pdf_report(report: dict, output: str | Path) -> Path:
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    except ImportError as exc:
        raise RuntimeError("PDF export requires the optional dependency: pip install inclusionguard[pdf]") from exc

    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    styles = getSampleStyleSheet()
    story = [Paragraph("InclusionGuard Security Assessment", styles["Title"]), Spacer(1, 12)]
    for key in ("target", "mode", "started_at", "finished_at", "requests_sent", "pages_discovered", "parameters_tested"):
        if key in report:
            story.append(Paragraph(f"<b>{key.replace('_', ' ').title()}:</b> {escape(str(report[key])[:500])}", styles["BodyText"]))
    story.append(Spacer(1, 12))
    rows = [["Type", "Severity", "Confidence", "Score", "Parameter", "HTTP"]]
    for finding in report.get("findings", []):
        rows.append([escape(str(finding.get(k, ""))[:120]) for k in ("type", "severity", "confidence", "confidence_score", "parameter", "status_code")])
    table = Table(rows, repeatRows=1)
    table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#20304a")),
                               ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                               ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                               ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.extend([table, Spacer(1, 12), Paragraph("A negative result does not prove the target is secure. Validate findings manually.", styles["Italic"])])
    SimpleDocTemplate(str(path), pagesize=A4, title="InclusionGuard Report").build(story)
    return path

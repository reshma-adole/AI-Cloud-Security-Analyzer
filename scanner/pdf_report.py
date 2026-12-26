
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
)
from reportlab.lib.styles import getSampleStyleSheet
from datetime import datetime, timezone


def generate_pdf_report(bucket_name, findings, output_path):

    high = sum(1 for f in findings if f["risk"] == "HIGH")
    medium = sum(1 for f in findings if f["risk"] == "MEDIUM")
    low = sum(1 for f in findings if f["risk"] == "LOW")

    doc = SimpleDocTemplate(output_path, pagesize=A4)
    styles = getSampleStyleSheet()
    elements = []

    elements.append(Paragraph(
        "AI Cloud Security Analyzer",
        styles["Title"]
    ))
    elements.append(Spacer(1, 12))

    elements.append(Paragraph(
        "AWS S3 Security Assessment Report",
        styles["Heading2"]
    ))
    elements.append(Spacer(1, 12))

    elements.append(Paragraph(
        f"Bucket Name: {bucket_name}",
        styles["Normal"]
    ))
    elements.append(Paragraph(
        f"Scan Date (UTC): {datetime.now(timezone.utc).isoformat()}",
        styles["Normal"]
    ))
    elements.append(Spacer(1, 20))

    elements.append(Paragraph("Risk Summary", styles["Heading2"]))

    summary_data = [
        ["Risk Level", "Findings"],
        ["HIGH", str(high)],
        ["MEDIUM", str(medium)],
        ["LOW", str(low)],
        ["TOTAL", str(len(findings))]
    ]

    table = Table(summary_data, colWidths=[200, 100])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 1, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
    ]))

    elements.append(table)
    elements.append(Spacer(1, 20))

    elements.append(Paragraph("Security Findings", styles["Heading2"]))

    if not findings:
        elements.append(Paragraph(
            "No security issues detected.",
            styles["Normal"]
        ))

    for index, finding in enumerate(findings, start=1):
        elements.append(Paragraph(
            f"{index}. {finding['issue']}",
            styles["Heading3"]
        ))
        elements.append(Paragraph(
            f"Risk: {finding['risk']}",
            styles["Normal"]
        ))
        elements.append(Paragraph(
            f"Recommendation: {finding['recommendation']}",
            styles["Normal"]
        ))
        elements.append(Spacer(1, 12))

    elements.append(Spacer(1, 20))
    elements.append(Paragraph(
        "Note: This report contains read-only AWS configuration assessment results.",
        styles["Italic"]
    ))

    doc.build(elements)

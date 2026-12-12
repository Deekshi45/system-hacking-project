
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
)
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch


def generate_pdf_report(findings, output_path="reports/security_report.pdf"):
    doc = SimpleDocTemplate(output_path, pagesize=A4)
    styles = getSampleStyleSheet()

    elements = [
        Paragraph("System Security Assessment Report", styles["Title"]),
        Spacer(1, 0.3 * inch),
        Paragraph(
            "Educational security assessment results",
            styles["Normal"]
        ),
        Spacer(1, 0.3 * inch)
    ]

    data = [["Severity", "Finding", "Recommendation"]]

    for item in findings:
        data.append([
            item.get("severity", "INFO"),
            item.get("finding", "Unknown"),
            item.get("recommendation", "Review manually")
        ])

    table = Table(data, colWidths=[0.8*inch, 2.5*inch, 3.2*inch])

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
    ]))

    elements.append(table)
    doc.build(elements)

    return output_path

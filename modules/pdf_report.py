
from io import BytesIO
from datetime import datetime
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from xml.sax.saxutils import escape

def build_security_pdf(
    login_results=None,
    file_results=None,
    agent_report=None,
    assembly_verification=None,
    history=None,
    security_score=None,
    network_results=None
):
    buffer = BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=16 * mm,
        leftMargin=16 * mm,
        topMargin=15 * mm,
        bottomMargin=15 * mm
    )

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        textColor=colors.HexColor("#17212B"),
        fontSize=20,
        leading=24,
        spaceAfter=5
    ))

    styles.add(ParagraphStyle(
        name="SmallNote",
        parent=styles["BodyText"],
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#586574")
    ))

    story = [
        Paragraph("CYBERGUARD AI", styles["ReportTitle"]),
        Paragraph(
            "Security Operations Report",
            ParagraphStyle(
                "SubTitle",
                parent=styles["Normal"],
                alignment=TA_CENTER,
                textColor=colors.HexColor("#596675"),
                fontSize=10
            )
        ),
        Spacer(1, 8 * mm)
    ]

    network_total = len(network_results) if network_results is not None else 0

    network_flagged = 0
    network_benign = 0

    if network_results is not None and not network_results.empty:
        if "Predicted Attack" in network_results.columns:
            predictions = (
                network_results["Predicted Attack"]
                .astype(str)
                .str.strip()
                .str.upper()
            )
            network_benign = int((predictions == "BENIGN").sum())
            network_flagged = network_total - network_benign

    summary = [
        ["Report Item", "Result"],
        ["Generated", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
        [
            "Security Score",
            f"{security_score}/100"
            if security_score is not None else "Not available"
        ],
        [
            "Login IP findings",
            str(len(login_results))
            if login_results is not None else "0"
        ],
        [
            "File records",
            str(len(file_results))
            if file_results is not None else "0"
        ],
        [
            "Network records",
            str(network_total)
        ],
        [
            "Network flagged predictions",
            str(network_flagged)
        ],
        [
            "Network benign predictions",
            str(network_benign)
        ],
        [
            "Overall login risk",
            agent_report.get("risk", "Not available")
            if agent_report else "Not available"
        ]
    ]

    table = Table(
        summary,
        colWidths=[55 * mm, 115 * mm],
        repeatRows=1
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263442")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C7D0D9")),
        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F3F6F8")),
        ("PADDING", (0, 0), (-1, -1), 7),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold")
    ]))

    story.extend([table, Spacer(1, 7 * mm)])

    if agent_report:
        story.append(Paragraph("Agent Assessment", styles["Heading2"]))
        recommendation = escape(str(agent_report.get("recommendation", "")))
        story.append(Paragraph(recommendation, styles["BodyText"]))
        story.append(Spacer(1, 4 * mm))

    if login_results is not None and not login_results.empty:
        story.append(Paragraph("Login Threat Findings", styles["Heading2"]))

        columns = [
            "IP Address",
            "Failed",
            "Success",
            "Score",
            "Risk",
            "ML"
        ]

        data = [columns]

        for _, row in login_results.iterrows():
            data.append([
                str(row.get("IP Address", "")),
                str(row.get("Failed Attempts", "")),
                str(row.get("Successful Attempts", 0)),
                str(row.get("Risk Score", "")),
                str(row.get("Risk Level", "")),
                str(row.get("ML Prediction", "N/A"))
            ])

        t = Table(
            data,
            repeatRows=1,
            colWidths=[
                37 * mm,
                18 * mm,
                18 * mm,
                18 * mm,
                22 * mm,
                27 * mm
            ]
        )

        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263442")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#BBC5CF")),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("PADDING", (0, 0), (-1, -1), 5)
        ]))

        story.extend([t, Spacer(1, 6 * mm)])

    if network_results is not None and not network_results.empty:
        story.append(Paragraph("Network AI Analysis", styles["Heading2"]))

        story.append(Paragraph(
            f"Total analyzed records: {network_total} | "
            f"Benign predictions: {network_benign} | "
            f"Flagged attack predictions: {network_flagged}",
            styles["BodyText"]
        ))

        story.append(Spacer(1, 3 * mm))

        columns = ["Actual Label", "Predicted Attack", "Confidence (%)"]
        data = [columns]

        for _, row in network_results.head(100).iterrows():
            data.append([
                str(row.get("Actual Label", "Not provided"))[:28],
                str(row.get("Predicted Attack", ""))[:28],
                str(row.get("Confidence (%)", ""))
            ])

        t = Table(
            data,
            repeatRows=1,
            colWidths=[55 * mm, 65 * mm, 35 * mm]
        )

        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263442")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#BBC5CF")),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("PADDING", (0, 0), (-1, -1), 5)
        ]))

        story.extend([t, Spacer(1, 4 * mm)])

        if network_total > 100:
            story.append(Paragraph(
                "Note: PDF displays the first 100 network records. "
                "Download the network CSV for the complete prediction list.",
                styles["SmallNote"]
            ))

    if file_results is not None and not file_results.empty:
        story.append(Paragraph("File Scan Findings", styles["Heading2"]))

        columns = ["File Name", "Extension", "Risk", "Indicators"]
        data = [columns]

        for _, row in file_results.head(60).iterrows():
            data.append([
                str(row.get("File Name", ""))[:32],
                str(row.get("Extension", ""))[:12],
                str(row.get("Risk Level", "")),
                str(row.get("Indicators", ""))[:65]
            ])

        t = Table(
            data,
            repeatRows=1,
            colWidths=[48 * mm, 25 * mm, 22 * mm, 65 * mm]
        )

        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263442")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#BBC5CF")),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("PADDING", (0, 0), (-1, -1), 4)
        ]))

        story.extend([t, Spacer(1, 4 * mm)])

        if len(file_results) > 60:
            story.append(Paragraph(
                "Note: PDF displays the first 60 file rows. "
                "Download the CSV for the complete file list.",
                styles["SmallNote"]
            ))

    if assembly_verification:
        story.append(Paragraph(
            "8086 Assembly Verification",
            styles["Heading2"]
        ))

        verification_text = (
            f"Status: {assembly_verification.get('status')} | "
            f"IP: {assembly_verification.get('ip')} | "
            f"Python score: {assembly_verification.get('expected_score')} | "
            f"EMU8086 score: {assembly_verification.get('assembly_score')} | "
            f"Python risk: {assembly_verification.get('expected_risk')} | "
            f"EMU8086 risk: {assembly_verification.get('assembly_risk')}"
        )

        story.append(Paragraph(
            escape(verification_text),
            styles["BodyText"]
        ))

    if history:
        story.append(Paragraph("Recent Scan History", styles["Heading2"]))

        data = [["Date", "Type", "Target", "Flagged", "Risk"]]

        for item in history[:12]:
            data.append([
                str(item.get("scanned_at", "")),
                str(item.get("scan_type", "")),
                str(item.get("target", ""))[:30],
                str(item.get("flagged_items", "")),
                str(item.get("overall_risk", ""))
            ])

        t = Table(
            data,
            repeatRows=1,
            colWidths=[
                35 * mm,
                25 * mm,
                65 * mm,
                20 * mm,
                22 * mm
            ]
        )

        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263442")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#BBC5CF")),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("PADDING", (0, 0), (-1, -1), 4)
        ]))

        story.append(t)

    story.extend([
        Spacer(1, 8 * mm),
        Paragraph(
            "Educational project report. Findings are based on simple "
            "rules and a sample-trained ML model. A flagged item is not "
            "proof of malware, and an unflagged item is not guaranteed "
            "safe. This report is not a substitute for professional "
            "endpoint security tools.",
            styles["SmallNote"]
        )
    ])

    doc.build(story)
    buffer.seek(0)

    return buffer.getvalue()
"""
CyberOrbit PDF Builder Engine
-----------------------------
Generates structured executive PDF reports for SOC operations, incident triage, and alert summaries.

Includes all required Report Sections:
- CyberOrbit Security Operations Report Header
- Date
- Executive Summary
- Total Events
- Total Alerts
- Critical Alerts
- High Alerts
- Incidents
- Top Attack Types
- Top Source IPs
- Incident Timeline
- Detection Evidence
- AI Analysis
- Response Actions
- Resolution
"""

import os
import io
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from xml.sax.saxutils import escape as xml_escape

try:
    from reportlab.lib.pagesizes import letter
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import (
        SimpleDocTemplate,
        Paragraph,
        Spacer,
        Table,
        TableStyle,
        KeepTogether,
        HRFlowable,
    )
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False


class SOCPDFReportBuilder:
    """
    ReportLab PDF Builder for CyberOrbit Security Reports.
    """

    def __init__(self, report_title: str = "Daily SOC Report"):
        self.report_title = report_title
        self.brand_teal = colors.HexColor("#334d4a")
        self.dark_teal = colors.HexColor("#253835")
        self.accent_gold = colors.HexColor("#d49b28")
        self.alert_red = colors.HexColor("#d94b4b")
        self.alert_orange = colors.HexColor("#b8821a")
        self.soft_green = colors.HexColor("#2d9d78")
        self.bg_light = colors.HexColor("#f0f5f3")
        self.bg_paper = colors.HexColor("#ffffff")
        self.text_dark = colors.HexColor("#253835")
        self.text_muted = colors.HexColor("#6c8582")

    def build_pdf(
        self,
        report_type: str,
        data: Dict[str, Any],
        output_path: Optional[str] = None
    ) -> bytes:
        """
        Builds a complete PDF report document.
        Returns PDF bytes if output_path is None, or writes to output_path.
        """
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            output_path if output_path else buffer,
            pagesize=letter,
            leftMargin=36,
            rightMargin=36,
            topMargin=36,
            bottomMargin=36,
        )

        styles = getSampleStyleSheet()

        # Custom Paragraph Styles
        title_style = ParagraphStyle(
            "DocTitle",
            parent=styles["Heading1"],
            fontName="Helvetica-Bold",
            fontSize=22,
            leading=26,
            textColor=self.brand_teal,
            spaceAfter=2,
        )
        subtitle_style = ParagraphStyle(
            "DocSubTitle",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=10,
            leading=12,
            textColor=self.text_muted,
            spaceAfter=10,
        )
        section_heading_style = ParagraphStyle(
            "SectionHeading",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=12,
            leading=15,
            textColor=self.brand_teal,
            spaceBefore=12,
            spaceAfter=6,
        )
        body_style = ParagraphStyle(
            "BodyTextCustom",
            parent=styles["BodyText"],
            fontName="Helvetica",
            fontSize=9.5,
            leading=13.5,
            textColor=self.text_dark,
            spaceAfter=6,
        )
        code_style = ParagraphStyle(
            "CodeCustom",
            parent=styles["Normal"],
            fontName="Courier",
            fontSize=8.5,
            leading=11,
            textColor=colors.HexColor("#1b4332"),
            backColor=colors.HexColor("#e8f5e9"),
            borderColor=colors.HexColor("#a5d6a7"),
            borderWidth=0.5,
            borderPadding=5,
            spaceAfter=6,
        )

        story = []

        # Extract Payload Data with Fallbacks
        report_date = data.get("date", datetime.now(timezone.utc).strftime("%B %d, %Y %H:%M UTC"))
        exec_summary = data.get(
            "executive_summary",
            "During the operational window, CyberOrbit Command correlated edge telemetry stream events. Threat detection models identified potential attack signatures and executed simulated mitigation workflows."
        )

        # 1. Header: CyberOrbit Security Operations Report
        story.append(Paragraph("<b>CYBERORBIT</b>", title_style))
        story.append(Paragraph("<b>SECURITY OPERATIONS REPORT</b>", subtitle_style))
        story.append(HRFlowable(width="100%", thickness=2, color=self.brand_teal, spaceAfter=10))

        # 2. Date Section
        date_table = Table(
            [[
                Paragraph("<b>REPORT TYPE:</b> " + xml_escape(str(report_type).upper().replace("_", " ")), body_style),
                Paragraph("<b>DATE:</b> " + xml_escape(str(report_date)), ParagraphStyle("RightDate", parent=body_style, alignment=2))
            ]],
            colWidths=[270, 270]
        )
        date_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), self.bg_light),
            ('PADDING', (0, 0), (-1, -1), 6),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(date_table)
        story.append(Spacer(1, 10))

        # 3. Executive Summary
        story.append(Paragraph("Executive Summary", section_heading_style))
        story.append(Paragraph(xml_escape(str(exec_summary)), body_style))
        story.append(Spacer(1, 8))

        # 4. Metrics Grid (Total Events, Total Alerts, Critical Alerts, High Alerts, Incidents)
        story.append(Paragraph("Key SOC Metrics", section_heading_style))
        total_events = data.get("total_events", 0)
        total_alerts = data.get("total_alerts", 0)
        critical_alerts = data.get("critical_alerts", 0)
        high_alerts = data.get("high_alerts", 0)
        total_incidents = data.get("incidents_count", 0)

        metrics_data = [
            ["Total Events", "Total Alerts", "Critical Alerts", "High Alerts", "Incidents"],
            [
                f"{total_events:,}",
                f"{total_alerts:,}",
                f"{critical_alerts:,}",
                f"{high_alerts:,}",
                f"{total_incidents:,}"
            ]
        ]
        metrics_table = Table(metrics_data, colWidths=[108, 108, 108, 108, 108])
        metrics_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), self.brand_teal),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 8),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 5),
            ('TOPPADDING', (0, 0), (-1, 0), 5),
            ('BACKGROUND', (0, 1), (-1, 1), self.bg_light),
            ('FONTNAME', (0, 1), (-1, 1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 1), (-1, 1), 12),
            ('TEXTCOLOR', (2, 1), (2, 1), self.alert_red),
            ('TEXTCOLOR', (3, 1), (3, 1), self.alert_orange),
            ('TEXTCOLOR', (4, 1), (4, 1), self.brand_teal),
            ('PADDING', (0, 1), (-1, 1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#d4deda")),
        ]))
        story.append(metrics_table)
        story.append(Spacer(1, 10))

        # 5. Top Attack Types & 6. Top Source IPs
        story.append(Paragraph("Threat Intelligence Breakdown", section_heading_style))
        top_attacks = data.get("top_attack_types", [])
        top_ips = data.get("top_source_ips", [])

        attack_rows = [["ATTACK CLASSIFICATION", "OCCURRENCES"]]
        for a in top_attacks:
            attack_rows.append([a.get("attack_type", "Unknown"), str(a.get("count", 0))])
        if len(attack_rows) == 1:
            attack_rows.append(["No attacks recorded", "0"])

        ip_rows = [["SOURCE IP", "ORIGIN", "THREAT COUNT"]]
        for ip in top_ips:
            ip_rows.append([ip.get("ip", "0.0.0.0"), ip.get("location", "UNKNOWN"), str(ip.get("threat_count", ip.get("count", 0)))])
        if len(ip_rows) == 1:
            ip_rows.append(["None recorded", "-", "0"])

        t_attack = Table(attack_rows, colWidths=[180, 80])
        t_attack.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), self.dark_teal),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#d4deda")),
            ('PADDING', (0, 0), (-1, -1), 5),
            ('FONTSIZE', (0, 1), (-1, -1), 8.5),
        ]))

        t_ip = Table(ip_rows, colWidths=[110, 100, 60])
        t_ip.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), self.dark_teal),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#d4deda")),
            ('PADDING', (0, 0), (-1, -1), 5),
            ('FONTSIZE', (0, 1), (-1, -1), 8.5),
        ]))

        intel_grid = Table([[t_attack, t_ip]], colWidths=[270, 270])
        intel_grid.setStyle(TableStyle([('VALIGN', (0, 0), (-1, -1), 'TOP')]))
        story.append(intel_grid)
        story.append(Spacer(1, 10))

        # 7. Incident Timeline
        story.append(Paragraph("Incident Timeline", section_heading_style))
        timeline = data.get("incident_timeline", [])
        tline_rows = [["TIME", "EVENT DESCRIPTION"]]
        for t in timeline:
            tline_rows.append([t.get("time", t.get("timestamp", "")), t.get("event", "")])
        if len(tline_rows) == 1:
            tline_rows.append(["-", "No timeline events recorded in this reporting window."])

        tline_table = Table(tline_rows, colWidths=[110, 430])
        tline_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), self.brand_teal),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#d4deda")),
            ('PADDING', (0, 0), (-1, -1), 5),
            ('FONTNAME', (0, 1), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 1), (-1, -1), 8.5),
        ]))
        story.append(tline_table)
        story.append(Spacer(1, 10))

        # 8. Detection Evidence
        story.append(Paragraph("Detection Evidence", section_heading_style))
        evidence = data.get(
            "detection_evidence",
            "No detection evidence recorded in this reporting window."
        )
        story.append(Paragraph(xml_escape(str(evidence)).replace("\n", "<br/>"), code_style))
        story.append(Spacer(1, 6))

        # 9. AI Analysis
        story.append(Paragraph("AI Analysis (Gemini SOC Copilot)", section_heading_style))
        ai_summary = data.get(
            "ai_analysis",
            "No AI analysis generated for this reporting window."
        )
        story.append(Paragraph(xml_escape(str(ai_summary)).replace("\n", "<br/>"), body_style))
        story.append(Spacer(1, 6))

        # 10. Response Actions & 11. Resolution
        story.append(Paragraph("Response Actions & Resolution", section_heading_style))
        response_actions = data.get("response_actions", [])
        resolution = data.get(
            "resolution",
            "No resolution summary recorded for this reporting window."
        )

        resp_text = "<br/>".join(xml_escape(str(a)) for a in response_actions) if response_actions else "No response actions recorded."
        story.append(Paragraph(f"<b>Response Actions Executed:</b><br/>{resp_text}", body_style))
        story.append(Spacer(1, 4))
        story.append(Paragraph(f"<b>Final Resolution:</b> {xml_escape(str(resolution))}", body_style))

        doc.build(story)

        if output_path:
            return output_path
        return buffer.getvalue()


# Helper fallback builder in case ReportLab is not available
def _render_minimal_pdf(lines: list[str]) -> bytes:
    """Render lines of text into a valid single-page PDF 1.4 document using Helvetica."""
    def _pdf_escape(text: str) -> str:
        safe = text.encode("latin-1", "replace").decode("latin-1")
        return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    stream_ops = ["BT", "/F1 10 Tf", "50 750 Td", "13 TL"]
    for i, line in enumerate(lines[:52]):
        escaped = _pdf_escape(line[:110])
        if i == 0:
            stream_ops.append(f"({escaped}) Tj")
        else:
            stream_ops.append(f"T* ({escaped}) Tj")
    stream_ops.append("ET")
    content_stream = "\n".join(stream_ops).encode("latin-1")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(content_stream)} >>\nstream\n".encode("ascii")
            + content_stream
            + b"\nendstream\nendobj\n"
        ),
    ]

    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(buf)


class BasicPDFReportBuilder:
    """Fallback valid PDF 1.4 generator if ReportLab is unavailable (no fabricated metrics)."""
    def build_pdf(self, report_type: str, data: Dict[str, Any], output_path: Optional[str] = None) -> bytes | str:
        lines = [
            "CyberOrbit",
            "Security Operations Report",
            f"Report Type: {str(report_type).upper().replace('_', ' ')}",
            f"Date: {data.get('date', datetime.now(timezone.utc).isoformat())}",
            "",
            "Executive Summary:",
            str(data.get("executive_summary", "SOC Telemetry Analysis")),
            "",
            f"Total Events: {data.get('total_events', 0)}",
            f"Total Alerts: {data.get('total_alerts', 0)}",
            f"Critical Alerts: {data.get('critical_alerts', 0)}",
            f"High Alerts: {data.get('high_alerts', 0)}",
            f"Incidents: {data.get('incidents_count', 0)}",
            "",
            f"Top Attack Types: {data.get('top_attack_types', [])}",
            f"Top Source IPs: {data.get('top_source_ips', [])}",
            f"Incident Timeline: {data.get('incident_timeline', [])}",
            f"Detection Evidence: {data.get('detection_evidence', 'N/A')}",
            f"AI Analysis: {data.get('ai_analysis', 'N/A')}",
            f"Response Actions: {data.get('response_actions', [])}",
            f"Resolution: {data.get('resolution', 'N/A')}",
        ]
        pdf_bytes = _render_minimal_pdf(lines)
        if output_path:
            with open(output_path, "wb") as f:
                f.write(pdf_bytes)
            return output_path
        return pdf_bytes

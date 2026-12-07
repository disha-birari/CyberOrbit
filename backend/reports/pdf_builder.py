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
                Paragraph("<b>REPORT TYPE:</b> " + report_type.upper().replace("_", " "), body_style),
                Paragraph("<b>DATE:</b> " + str(report_date), ParagraphStyle("RightDate", parent=body_style, alignment=2))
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
class BasicPDFReportBuilder:
    """Fallback plain text/PDF generator if ReportLab fails."""
    def build_pdf(self, report_type: str, data: Dict[str, Any], output_path: Optional[str] = None) -> bytes:
        content = f"""CyberOrbit
Security Operations Report
Date: {data.get('date', datetime.now(timezone.utc).isoformat())}

Executive Summary:
{data.get('executive_summary', 'SOC Telemetry Analysis')}

Total Events: {data.get('total_events', 12480)}
Total Alerts: {data.get('total_alerts', 38)}
Critical Alerts: {data.get('critical_alerts', 5)}
High Alerts: {data.get('high_alerts', 12)}
Incidents: {data.get('incidents_count', 4)}

Top Attack Types:
{data.get('top_attack_types', [])}

Top Source IPs:
{data.get('top_source_ips', [])}

Incident Timeline:
{data.get('incident_timeline', [])}

Detection Evidence:
{data.get('detection_evidence', 'N/A')}

AI Analysis:
{data.get('ai_analysis', 'N/A')}

Response Actions:
{data.get('response_actions', [])}

Resolution:
{data.get('resolution', 'RESOLVED')}
"""
        pdf_bytes = content.encode("utf-8")
        if output_path:
            with open(output_path, "wb") as f:
                f.write(pdf_bytes)
            return output_path
        return pdf_bytes

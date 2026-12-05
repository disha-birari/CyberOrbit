"""
CyberOrbit Security Report Generator
------------------------------------
Provides dedicated report generators for:
- Daily SOC Report
- Incident Report
- Alert Report

Every generated PDF includes all required sections:
1. CyberOrbit
2. Security Operations Report
3. Date
4. Executive Summary
5. Total Events
6. Total Alerts
7. Critical Alerts
8. High Alerts
9. Incidents
10. Top Attack Types
11. Top Source IPs
12. Incident Timeline
13. Detection Evidence
14. AI Analysis
15. Response Actions
16. Resolution
"""

import os
from datetime import datetime, timezone
from typing import Dict, Any, Optional

from backend.reports.pdf_builder import SOCPDFReportBuilder, REPORTLAB_AVAILABLE, BasicPDFReportBuilder


class SecurityReportGenerator:
    """
    Main Security Report Generator API for CyberOrbit.
    """

    def __init__(self):
        if REPORTLAB_AVAILABLE:
            self.builder = SOCPDFReportBuilder()
        else:
            self.builder = BasicPDFReportBuilder()

    def generate_daily_soc_report(
        self,
        data: Optional[Dict[str, Any]] = None,
        output_path: Optional[str] = None
    ) -> bytes:
        """
        Generates a Daily SOC Security Report PDF.
        """
        payload = self._build_daily_soc_payload(data)
        return self.builder.build_pdf(
            report_type="Daily SOC Report",
            data=payload,
            output_path=output_path
        )

    def generate_incident_report(
        self,
        incident_data: Optional[Dict[str, Any]] = None,
        output_path: Optional[str] = None
    ) -> bytes:
        """
        Generates an Incident Security Report PDF for a specific incident or set of incidents.
        """
        payload = self._build_incident_payload(incident_data)
        return self.builder.build_pdf(
            report_type="Incident Report",
            data=payload,
            output_path=output_path
        )

    def generate_alert_report(
        self,
        alert_data: Optional[Dict[str, Any]] = None,
        output_path: Optional[str] = None
    ) -> bytes:
        """
        Generates an Alert Security Report PDF for a specific alert or set of alerts.
        """
        payload = self._build_alert_payload(alert_data)
        return self.builder.build_pdf(
            report_type="Alert Report",
            data=payload,
            output_path=output_path
        )

    def _build_daily_soc_payload(self, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Constructs standardized Daily SOC Report payload."""
        data = data or {}
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

        return {
            "date": data.get("date", now),
            "executive_summary": data.get(
                "executive_summary",
                "Daily SOC Command Operations Report generated from persisted database telemetry."
            ),
            "total_events": data.get("total_events", 0),
            "total_alerts": data.get("total_alerts", 0),
            "critical_alerts": data.get("critical_alerts", 0),
            "high_alerts": data.get("high_alerts", 0),
            "incidents_count": data.get("incidents_count", 0),
            "top_attack_types": data.get("top_attack_types", []),
            "top_source_ips": data.get("top_source_ips", []),
            "incident_timeline": data.get("incident_timeline", []),
            "detection_evidence": data.get(
                "detection_evidence",
                "No detection evidence provided in telemetry payload."
            ),
            "ai_analysis": data.get(
                "ai_analysis",
                "No AI analysis generated for this Daily SOC report."
            ),
            "response_actions": data.get("response_actions", []),
            "resolution": data.get(
                "resolution",
                "No resolution summary recorded for this reporting window."
            ),
        }

    def _build_incident_payload(self, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Constructs standardized Incident Report payload."""
        data = data or {}
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

        inc_id = data.get("id", "N/A")
        title = data.get("title", "Incident Investigation Report")

        return {
            "date": data.get("date", now),
            "executive_summary": data.get(
                "executive_summary",
                f"Incident Investigation Report for {inc_id} ({title})."
            ),
            "total_events": data.get("total_events", 0),
            "total_alerts": data.get("total_alerts", 0),
            "critical_alerts": data.get("critical_alerts", 0),
            "high_alerts": data.get("high_alerts", 0),
            "incidents_count": data.get("incidents_count", 1 if data else 0),
            "top_attack_types": data.get("top_attack_types", []),
            "top_source_ips": data.get("top_source_ips", []),
            "incident_timeline": data.get("incident_timeline", []),
            "detection_evidence": data.get(
                "detection_evidence",
                "No detection evidence recorded in incident telemetry payload."
            ),
            "ai_analysis": data.get(
                "ai_analysis",
                "No AI analysis generated for this incident investigation."
            ),
            "response_actions": data.get("response_actions", []),
            "resolution": data.get(
                "resolution",
                f"Incident {inc_id} status: {data.get('status', 'OPEN')}. Pending analyst verification."
            ),
        }

    def _build_alert_payload(self, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Constructs standardized Alert Report payload."""
        data = data or {}
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

        alert_id = data.get("id", "N/A")
        event = data.get("event", "Security Alert")

        return {
            "date": data.get("date", now),
            "executive_summary": data.get(
                "executive_summary",
                f"Security Alert Investigation Report for {alert_id} ({event})."
            ),
            "total_events": data.get("total_events", 0),
            "total_alerts": data.get("total_alerts", 1 if data else 0),
            "critical_alerts": data.get("critical_alerts", 1 if data.get("severity") == "CRITICAL" else 0),
            "high_alerts": data.get("high_alerts", 1 if data.get("severity") == "HIGH" else 0),
            "incidents_count": data.get("incidents_count", 0),
            "top_attack_types": data.get("top_attack_types", [{"attack_type": event, "count": 1}] if data else []),
            "top_source_ips": data.get("top_source_ips", []),
            "incident_timeline": data.get("incident_timeline", []),
            "detection_evidence": data.get(
                "detection_evidence",
                f"Alert ID: {alert_id}\nSeverity: {data.get('severity', 'N/A')}\nOrigin IP: {data.get('ip', 'N/A')}\nSnippet: {data.get('payloadSnippet', 'N/A')}"
            ),
            "ai_analysis": data.get("ai_analysis", "No AI analysis generated for this alert."),
            "response_actions": data.get("response_actions", []),
            "resolution": data.get("resolution", f"Alert {alert_id} status: {data.get('status', 'UNREVIEWED')}."),
        }


# Global singleton instance
report_generator = SecurityReportGenerator()

# Export helper functions directly
generate_daily_soc_report = report_generator.generate_daily_soc_report
generate_incident_report = report_generator.generate_incident_report
generate_alert_report = report_generator.generate_alert_report

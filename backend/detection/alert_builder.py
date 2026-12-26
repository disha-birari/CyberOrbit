"""
Unified CyberOrbit Threat Alert Builder
---------------------------------------
Separates raw detection from standardised alert generation.
Normalises findings from all detectors (Network Anomaly, Port Scan, Brute Force,
DNS Tunnelling, Outbound/Exfiltration, Sigma, YARA/Rules, ML, Threat Intel)
into one consistent, deduplicated, backward-compatible alert schema.
"""

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from backend.detection.mitre_mapping import map_alert_to_mitre
from backend.normalizer.validator import compute_event_hash

VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SEVERITY_DEFAULT_RISK = {"CRITICAL": 88, "HIGH": 72, "MEDIUM": 52, "LOW": 25}
VALID_STATUSES = {"UNREVIEWED", "INVESTIGATING", "CONTAINED", "RESOLVED", "DISMISSED"}


def normalize_severity(raw_severity: Any, risk_score: Optional[int] = None) -> str:
    sev = str(raw_severity or "").strip().upper()
    if sev in VALID_SEVERITIES:
        return sev
    if risk_score is not None:
        if risk_score >= 85:
            return "CRITICAL"
        if risk_score >= 65:
            return "HIGH"
        if risk_score >= 40:
            return "MEDIUM"
    return "LOW"


def normalize_confidence(raw_conf: Any, fallback_risk: int) -> int:
    try:
        val = int(round(float(raw_conf)))
        return max(10, min(99, val))
    except (TypeError, ValueError):
        return max(50, min(95, fallback_risk))


class ThreatAlertBuilder:
    """Builds standardised, deduplicated CyberOrbit alerts from detector findings."""

    @staticmethod
    def build_alert(
        detection: Dict[str, Any],
        source_event: Optional[Dict[str, Any]] = None,
        *,
        source_label: Optional[str] = None,
        reputation: Optional[Dict[str, Any]] = None,
        ioc_matches: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        ev = source_event if isinstance(source_event, dict) else {}
        det = dict(detection or {})

        raw_risk = det.get("risk_score") or det.get("exfiltration_risk_score")
        severity = normalize_severity(det.get("severity"), int(raw_risk) if raw_risk is not None else None)
        risk_score = int(
            min(
                100,
                max(
                    0,
                    int(round(float(raw_risk)))
                    if raw_risk is not None
                    else SEVERITY_DEFAULT_RISK[severity],
                ),
            )
        )
        confidence = normalize_confidence(det.get("confidence"), risk_score)

        ts = (
            str(det.get("timestamp") or ev.get("timestamp") or "").strip()
            or datetime.now(timezone.utc).isoformat()
        )
        src_ip = str(det.get("source_ip") or det.get("ip") or ev.get("source_ip") or "0.0.0.0").strip()
        dst_ip = det.get("destination_ip") or det.get("dest_ip") or ev.get("destination_ip")
        dst_port = det.get("destination_port") if det.get("destination_port") is not None else ev.get("destination_port")
        protocol = str(det.get("protocol") or ev.get("protocol") or "TCP").strip().upper()

        threat_name = str(
            det.get("threat") or det.get("title") or det.get("event") or det.get("rule_name") or "Security Alert"
        ).strip()
        reason = str(
            det.get("reason") or det.get("evidence") or det.get("payload_snippet") or "Detection rule triggered"
        ).strip()
        recommended_action = str(
            det.get("recommended_action")
            or det.get("mitigation_rule")
            or f"Investigate source {src_ip} and review telemetry."
        ).strip()

        status = str(det.get("status") or "UNREVIEWED").strip().upper()
        if status not in VALID_STATUSES:
            status = "UNREVIEWED"

        mitre_mappings = map_alert_to_mitre(det)
        primary_mitre = mitre_mappings[0] if mitre_mappings else None
        mitre_id = (
            primary_mitre["technique_id"]
            if primary_mitre
            else (det.get("mitre_technique_id") or det.get("mitre_attack"))
        )
        mitre_name = primary_mitre["technique_name"] if primary_mitre else None
        mitre_tactic = primary_mitre["tactic"] if primary_mitre else None

        owner_id = det.get("owner_id") or ev.get("owner_id")
        rule_id = str(det.get("rule_id") or "CYBERORBIT-DET").strip()

        # Deterministic UUIDv5 prevents duplicate alerts across retries/replays
        dedupe_seed = f"{owner_id or ''}:{rule_id}:{src_ip}:{dst_ip or ''}:{dst_port or ''}:{ts}"
        alert_id = str(det.get("id") or uuid.uuid5(uuid.NAMESPACE_DNS, dedupe_seed))

        existing_raw = det.get("raw_event") if isinstance(det.get("raw_event"), dict) else {}
        raw_event = {
            **existing_raw,
            "event": existing_raw.get("event") or ev,
            "threat_name": threat_name,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "destination_port": dst_port,
            "protocol": protocol,
            "reason": reason,
            "recommended_action": recommended_action,
            "recommended_investigation_steps": det.get("recommended_investigation_steps")
            or existing_raw.get("recommended_investigation_steps")
            or [],
            "evidence_event_ids": det.get("evidence_event_ids")
            or existing_raw.get("evidence_event_ids")
            or [],
            "mitre_technique_id": mitre_id,
            "mitre_technique_name": mitre_name,
            "mitre_tactic": mitre_tactic,
            "mitre_mappings": mitre_mappings,
            "reputation_enrichment": reputation or existing_raw.get("reputation_enrichment"),
            "ioc_matches": ioc_matches if ioc_matches is not None else existing_raw.get("ioc_matches", []),
        }

        alert_record: Dict[str, Any] = {
            "id": alert_id,
            "severity": severity,
            "event": threat_name,
            "ip": src_ip,
            "dest_ip": dst_ip,
            "source_port": det.get("source_port") if det.get("source_port") is not None else ev.get("source_port"),
            "destination_port": dst_port,
            "protocol": protocol,
            "asset": str(det.get("asset") or dst_ip or "internal-asset"),
            "timestamp": ts,
            "detected_at": ts,
            "status": status,
            "confidence": confidence,
            "risk_score": risk_score,
            "payload_snippet": reason[:400],
            "attack_vector": (
                f"{mitre_id} · {mitre_name}"
                if mitre_id and mitre_name
                else str(det.get("attack_vector") or det.get("category") or det.get("rule_name") or "Security Detection")
            ),
            "rule_id": rule_id,
            "rule_name": str(det.get("rule_name") or threat_name),
            "source": source_label or str(det.get("source") or "cyberorbit-engine"),
            "raw_event": raw_event,
        }
        if owner_id:
            alert_record["owner_id"] = owner_id
        alert_record["event_hash"] = str(det.get("event_hash") or compute_event_hash(alert_record))
        return alert_record

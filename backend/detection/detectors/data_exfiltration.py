"""
Data Exfiltration Indicators Detector (MITRE ATT&CK T1041 / T1048)
------------------------------------------------------------------
Combines multiple corroborated indicators (never a single threshold) to
distinguish suspicious exfiltration indicators from confirmed exfiltration:
1. Unusually high outbound volume (bytes_out / Z-score vs baseline)
2. Abnormal upload-to-download ratio
3. Large transfer to unfamiliar external destination
4. Unusual transfer during uncommon activity hours (from historical baseline)
5. Repeated outbound transfers to the same external destination
6. Suspicious DNS-based / alternative-protocol data transfer indicators
"""

import ipaddress
import math
from collections import deque
from datetime import datetime
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from backend.detection.detectors.bounded import BoundedDict
from backend.detection.detectors.dns_anomaly import shannon_entropy
from backend.detection.detectors.window_store import SlidingWindowStore

ALTERNATIVE_EXFIL_PROTOCOLS: Set[str] = {"DNS", "ICMP", "GRE", "FTP", "TFTP"}


def _is_external_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast)
    except ValueError:
        return False


def _extract_utc_hour(ts_raw: Any) -> Optional[int]:
    if not isinstance(ts_raw, str) or not ts_raw.strip():
        return None
    try:
        return datetime.fromisoformat(ts_raw.strip().replace("Z", "+00:00")).hour
    except ValueError:
        return None


class DataExfiltrationDetector:
    """
    Multi-indicator data exfiltration detector (T1041 / T1048).
    """

    def __init__(
        self,
        store: SlidingWindowStore,
        high_volume_bytes: int = 100_000,
        min_ratio: float = 5.0,
        repeat_transfer_threshold: int = 4,
        window_sec: int = 300,
    ):
        self.store = store
        self.high_volume_bytes = high_volume_bytes
        self.min_ratio = min_ratio
        self.repeat_transfer_threshold = repeat_transfer_threshold
        self.window_sec = window_sec

        self._known_destinations: Set[Tuple[str, str, str]] = set()
        self._active_hours: Dict[str, Set[int]] = BoundedDict()
        self._baseline_bytes_out: Dict[str, Deque[float]] = BoundedDict()

    def seed_baseline(self, events: List[Dict[str, Any]]) -> int:
        """Seed normal outbound bytes, known destinations, and active hours."""
        seeded = 0
        for ev in events:
            if not isinstance(ev, dict):
                continue
            src = str(ev.get("source_ip") or "").strip()
            dst = str(ev.get("destination_ip") or "").strip()
            if not src or not dst:
                continue
            owner = str(ev.get("owner_id") or "default")
            host_key = f"{owner}:{src}"
            if _is_external_ip(dst):
                self._known_destinations.add((owner, src, dst))
            try:
                b_out = max(0.0, float(ev.get("bytes_out") or 0.0))
                self._baseline_bytes_out.setdefault(host_key, deque(maxlen=200)).append(b_out)
            except (TypeError, ValueError):
                pass
            hr = _extract_utc_hour(ev.get("timestamp"))
            if hr is not None:
                self._active_hours.setdefault(host_key, set()).add(hr)
            seeded += 1
        return seeded

    def evaluate(self, event: Dict[str, Any], ts: Optional[float] = None) -> Optional[Dict[str, Any]]:
        src_ip = str(event.get("source_ip") or "").strip()
        dst_ip = str(event.get("destination_ip") or "").strip()
        if not src_ip or not dst_ip or not _is_external_ip(dst_ip):
            return None

        owner_id = str(event.get("owner_id") or "default")
        host_key = f"{owner_id}:{src_ip}"
        event_id = str(event.get("id") or f"dexfil:{src_ip}:{dst_ip}")
        protocol = str(event.get("protocol") or "TCP").strip().upper() or "TCP"

        try:
            bytes_out = max(0.0, float(event.get("bytes_out") or 0.0))
        except (TypeError, ValueError):
            bytes_out = 0.0
        try:
            bytes_in = max(0.0, float(event.get("bytes_in") or 0.0))
        except (TypeError, ValueError):
            bytes_in = 0.0
        try:
            duration = max(0.0, float(event.get("duration") or 0.0))
        except (TypeError, ValueError):
            duration = 0.0

        ratio = round(bytes_out / max(1.0, bytes_in), 2)
        indicators: List[str] = []
        risk_points = 0

        # 1. Unusually high outbound volume (absolute or Z-score vs normal baseline)
        base_dq = self._baseline_bytes_out.setdefault(host_key, deque(maxlen=200))
        high_vol = bytes_out >= self.high_volume_bytes
        if len(base_dq) >= 5:
            mean_b = sum(base_dq) / len(base_dq)
            std_b = math.sqrt(sum((v - mean_b) ** 2 for v in base_dq) / len(base_dq))
            z = (bytes_out - mean_b) / std_b if std_b > 1e-6 else (5.0 if bytes_out > mean_b * 5 else 0.0)
            if z >= 3.0 and bytes_out >= 25_000:
                high_vol = True
        if high_vol:
            indicators.append(f"high_outbound_volume({int(bytes_out)}B)")
            risk_points += 30

        # 2. Abnormal upload-to-download ratio
        if ratio >= self.min_ratio and bytes_out >= 10_000:
            indicators.append(f"abnormal_upload_ratio({ratio}x)")
            risk_points += 25

        # 3. Unfamiliar external destination
        is_unfamiliar = (owner_id, src_ip, dst_ip) not in self._known_destinations
        if is_unfamiliar and bytes_out >= 25_000:
            indicators.append("unfamiliar_external_destination")
            risk_points += 20

        # 4. Unusual activity period (off-hours compared to seeded baseline)
        hr = _extract_utc_hour(event.get("timestamp"))
        known_hours = self._active_hours.get(host_key)
        if hr is not None and known_hours and len(known_hours) >= 3 and hr not in known_hours:
            indicators.append(f"uncommon_activity_hour({hr:02d}:00UTC)")
            risk_points += 20

        # 5. Repeated outbound transfers to the same external IP
        rep_key = f"dexfil:rep:{owner_id}:{src_ip}:{dst_ip}"
        _, transfer_count, ev_ids = self.store.record_and_count(
            rep_key, event_id, event_id, ts=ts, window_sec=self.window_sec
        )
        if transfer_count >= self.repeat_transfer_threshold and (high_vol or ratio >= self.min_ratio or is_unfamiliar):
            indicators.append(f"repeated_outbound_transfers({transfer_count})")
            risk_points += 25

        # 6. Suspicious DNS-based / alternative-protocol data transfer indicators
        raw_ev = event.get("raw_event") if isinstance(event.get("raw_event"), dict) else {}
        dns_query = str(event.get("dns_query") or raw_ev.get("query") or "").strip()
        is_dns_exfil = False
        if protocol == "DNS" or dns_query:
            sub = dns_query.split(".")[0] if dns_query else ""
            if (len(sub) >= 24 and shannon_entropy(sub) >= 3.5) or bytes_out >= 1500:
                is_dns_exfil = True
                indicators.append("dns_data_exfiltration_indicator")
                risk_points += 40
        elif protocol in ALTERNATIVE_EXFIL_PROTOCOLS and bytes_out >= 10_000:
            is_dns_exfil = True
            indicators.append(f"alternative_protocol_transfer({protocol})")
            risk_points += 30

        # Require multiple corroborated indicators (never rely on a single threshold)
        if len(indicators) < 2 or risk_points < 50:
            base_dq.append(bytes_out)
            return None

        risk_score = min(99, risk_points)
        confirmed = len(indicators) >= 3 or risk_score >= 80
        classification = "CONFIRMED_DATA_EXFILTRATION" if confirmed else "SUSPICIOUS_EXFILTRATION_INDICATOR"
        severity = "CRITICAL" if risk_score >= 85 else ("HIGH" if confirmed or risk_score >= 65 else "MEDIUM")
        confidence = min(97, max(72, 60 + risk_score // 3))

        # Assign MITRE ATT&CK mapping strictly based on observed evidence
        mitre_id = "T1048" if is_dns_exfil else "T1041"
        rule_id = "BEHAV-EXFIL-ALT-001" if mitre_id == "T1048" else "BEHAV-EXFIL-IND-001"
        threat_title = (
            "Confirmed Data Exfiltration"
            if confirmed
            else "Suspicious Data Exfiltration Indicator"
        )
        reason = (
            f"{classification.replace('_', ' ').title()}: {src_ip} -> {dst_ip} via {protocol} "
            f"({int(bytes_out)}B transferred in {duration:.1f}s; indicators: {', '.join(indicators)})."
        )

        return {
            "rule_id": rule_id,
            "rule_name": threat_title,
            "threat": threat_title,
            "classification": classification,
            "severity": severity,
            "confidence": confidence,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "bytes_transferred": int(bytes_out),
            "protocol": protocol,
            "transfer_duration": duration,
            "exfiltration_risk_score": risk_score,
            "risk_score": risk_score,
            "mitre_technique_id": mitre_id,
            "threshold_crossed": ", ".join(indicators[:3]),
            "observed_value": {
                "bytes_transferred": int(bytes_out),
                "bytes_in": int(bytes_in),
                "upload_ratio": ratio,
                "transfer_duration": duration,
                "transfer_count": transfer_count,
                "classification": classification,
                "exfiltration_risk_score": risk_score,
            },
            "evidence_event_ids": ev_ids,
            "reason": reason,
            "recommended_action": (
                f"Block egress to {dst_ip} ({protocol}), preserve flow/packet captures, and isolate {src_ip} for data-loss investigation."
                if confirmed
                else f"Monitor {src_ip} -> {dst_ip} ({protocol}) and verify whether the outbound transfer is authorized."
            ),
            "evidence": reason,
        }

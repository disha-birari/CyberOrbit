"""
Suspicious Outbound Traffic & Exfiltration Detector (MITRE ATT&CK T1041 / T1071)
---------------------------------------------------------------------------------
Combines behavioral indicators, historical baselines, beaconing interval analysis,
and threat reputation evidence without classifying normal external browsing as malicious.
"""

import ipaddress
import math
import time
from collections import deque
from datetime import datetime
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from backend.detection.detectors.bounded import BoundedDict
from backend.config.settings import settings
from backend.detection.detectors.window_store import SlidingWindowStore

RARE_OUTBOUND_PORTS: Set[int] = {4444, 31337, 6667, 1337, 9001, 5555, 12345}
UNUSUAL_OUTBOUND_PROTOCOLS: Set[str] = {"IRC", "TOR", "GRE"}


def _is_external_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast)
    except ValueError:
        return False


def _parse_ts(event: Dict[str, Any], ts: Optional[float]) -> float:
    if ts is not None:
        return float(ts)
    raw_ts = event.get("timestamp")
    if isinstance(raw_ts, str) and raw_ts.strip():
        try:
            return datetime.fromisoformat(raw_ts.replace("Z", "+00:00")).timestamp()
        except ValueError:
            pass
    return time.time()


def _detect_beaconing(timestamps: List[float], min_samples: int, max_cv: float) -> Tuple[bool, float]:
    if len(timestamps) < min_samples:
        return False, 0.0
    deltas = [timestamps[i] - timestamps[i - 1] for i in range(1, len(timestamps)) if timestamps[i] > timestamps[i - 1]]
    if len(deltas) < min_samples - 1:
        return False, 0.0
    mean_d = sum(deltas) / len(deltas)
    if mean_d < 1.0:
        return False, 0.0
    var_d = sum((d - mean_d) ** 2 for d in deltas) / len(deltas)
    cv = math.sqrt(var_d) / mean_d
    return cv <= max_cv, round(mean_d, 2)


class OutboundExfilDetector:
    """
    Suspicious outbound traffic, C2 beaconing, & exfiltration detector (MITRE ATT&CK T1041 / T1071).
    """

    def __init__(
        self,
        store: SlidingWindowStore,
        min_exfil_bytes: Optional[int] = None,
        min_byte_ratio: Optional[float] = None,
        repeat_conn_threshold: Optional[int] = None,
        beacon_min_samples: Optional[int] = None,
        beacon_max_cv: Optional[float] = None,
        window_sec: Optional[int] = None,
    ):
        self.store = store
        self.min_exfil_bytes = (
            min_exfil_bytes if min_exfil_bytes is not None else settings.OUTBOUND_MIN_EXFIL_BYTES
        )
        self.min_byte_ratio = (
            min_byte_ratio if min_byte_ratio is not None else settings.OUTBOUND_MIN_BYTE_RATIO
        )
        self.repeat_conn_threshold = (
            repeat_conn_threshold
            if repeat_conn_threshold is not None
            else settings.OUTBOUND_REPEAT_CONN_THRESHOLD
        )
        self.beacon_min_samples = (
            beacon_min_samples
            if beacon_min_samples is not None
            else settings.OUTBOUND_BEACON_MIN_SAMPLES
        )
        self.beacon_max_cv = (
            beacon_max_cv if beacon_max_cv is not None else settings.OUTBOUND_BEACON_MAX_CV
        )
        self.window_sec = window_sec if window_sec is not None else settings.OUTBOUND_WINDOW_SEC

        self._known_external_dsts: Set[Tuple[str, str, str]] = set()
        self._bytes_out_baseline: Dict[str, Deque[float]] = BoundedDict()
        self._beacon_timestamps: Dict[Tuple[str, str, str], Deque[float]] = BoundedDict()

    def seed_baseline(self, events: List[Dict[str, Any]]) -> int:
        """Seed known benign external destinations & historical outbound byte baselines."""
        seeded = 0
        for ev in events:
            if not isinstance(ev, dict):
                continue
            src = str(ev.get("source_ip") or "").strip()
            dst = str(ev.get("destination_ip") or "").strip()
            if not src or not dst or not _is_external_ip(dst):
                continue
            owner = str(ev.get("owner_id") or "default")
            self._known_external_dsts.add((owner, src, dst))
            dq = self._bytes_out_baseline.setdefault(f"{owner}:{src}", deque(maxlen=200))
            try:
                dq.append(max(0.0, float(ev.get("bytes_out") or 0.0)))
            except (TypeError, ValueError):
                pass
            seeded += 1
        return seeded

    def evaluate(self, event: Dict[str, Any], ts: Optional[float] = None) -> Optional[Dict[str, Any]]:
        src_ip = str(event.get("source_ip") or "").strip()
        dst_ip = str(event.get("destination_ip") or "").strip()
        if not src_ip or not dst_ip or not _is_external_ip(dst_ip):
            return None

        owner_id = str(event.get("owner_id") or "default")
        event_id = str(event.get("id") or f"exfil:{src_ip}:{dst_ip}")
        try:
            dst_port = int(event.get("destination_port") or 0)
        except (TypeError, ValueError):
            dst_port = 0
        protocol = str(event.get("protocol") or "TCP").strip().upper() or "TCP"
        try:
            bytes_out = max(0.0, float(event.get("bytes_out") or 0.0))
        except (TypeError, ValueError):
            bytes_out = 0.0
        try:
            bytes_in = max(0.0, float(event.get("bytes_in") or 0.0))
        except (TypeError, ValueError):
            bytes_in = 0.0

        ratio = round(bytes_out / max(1.0, bytes_in), 2)
        ev_ts = _parse_ts(event, ts)

        is_seeded_known = (owner_id, src_ip, dst_ip) in self._known_external_dsts
        first_seen = (
            False
            if is_seeded_known
            else self.store.is_first_seen(f"outbound:{owner_id}:{src_ip}", dst_ip, ttl_sec=86400, ts=ev_ts)
        )

        # Connection frequency per (owner_id, src_ip, dst_ip)
        freq_key = f"outbound:freq:{owner_id}:{src_ip}:{dst_ip}"
        _, conn_freq, freq_evs = self.store.record_and_count(
            freq_key, event_id, event_id, ts=ev_ts, window_sec=self.window_sec
        )

        # Beaconing cadence tracking
        beacon_key = (owner_id, src_ip, dst_ip)
        ts_dq = self._beacon_timestamps.setdefault(beacon_key, deque(maxlen=20))
        ts_dq.append(ev_ts)
        is_beaconing, mean_interval = _detect_beaconing(
            list(ts_dq), self.beacon_min_samples, self.beacon_max_cv
        )

        # Historical outbound baseline comparison
        base_dq = self._bytes_out_baseline.setdefault(f"{owner_id}:{src_ip}", deque(maxlen=200))
        baseline_anomaly = False
        if len(base_dq) >= 5:
            mean_b = sum(base_dq) / len(base_dq)
            std_b = math.sqrt(sum((v - mean_b) ** 2 for v in base_dq) / len(base_dq))
            if std_b > 1e-6 and (bytes_out - mean_b) / std_b >= 3.0 and bytes_out >= self.min_exfil_bytes:
                baseline_anomaly = True
            elif std_b <= 1e-6 and bytes_out >= max(self.min_exfil_bytes, mean_b * 5):
                baseline_anomaly = True

        # Reputation intelligence from raw_event.ioc_matches or event.reputation
        raw_ev = event.get("raw_event") if isinstance(event.get("raw_event"), dict) else {}
        ioc_matches = event.get("ioc_matches") or raw_ev.get("ioc_matches") or []
        reputation = event.get("reputation") if isinstance(event.get("reputation"), dict) else {}
        has_bad_reputation = bool(ioc_matches) or (
            str(reputation.get("verdict") or "").lower() in {"malicious", "suspicious"}
            or float(reputation.get("risk_score") or 0) >= 70
        )

        is_high_ratio_exfil = bytes_out >= self.min_exfil_bytes and ratio >= self.min_byte_ratio
        is_rare_port = dst_port in RARE_OUTBOUND_PORTS
        is_unusual_proto = protocol in UNUSUAL_OUTBOUND_PROTOCOLS

        # Multi-indicator risk score
        indicators: List[str] = []
        risk_points = 0

        if is_rare_port:
            indicators.append(f"unusual_destination_port({dst_port})")
            risk_points += 55
        if is_unusual_proto:
            indicators.append(f"unusual_protocol({protocol})")
            risk_points += 45
        if (first_seen and is_high_ratio_exfil) or baseline_anomaly:
            indicators.append(f"abnormal_outbound_volume({int(bytes_out)}B, ratio={ratio}x)")
            risk_points += 55
        if is_beaconing and not is_seeded_known:
            indicators.append(f"beaconing_cadence(~{mean_interval}s)")
            risk_points += 55
        if conn_freq >= self.repeat_conn_threshold and not is_seeded_known:
            indicators.append(f"repeated_external_connections({conn_freq} in {self.window_sec}s)")
            risk_points += 45
        if has_bad_reputation:
            indicators.append("threat_intel_reputation_match")
            risk_points += 50
        if first_seen and indicators:
            indicators.append("first_seen_external_destination")
            risk_points += 15

        if risk_points < 50:
            base_dq.append(bytes_out)
            return None

        risk_score = min(99, risk_points)
        severity = "CRITICAL" if risk_score >= 85 else ("HIGH" if risk_score >= 60 else "MEDIUM")
        confidence = min(98, max(75, 65 + risk_score // 3))
        mitre_id = "T1071" if (is_beaconing and not is_high_ratio_exfil) else "T1041"
        evidence_ids = list(dict.fromkeys(freq_evs + [event_id]))[-15:]
        reason = (
            f"Suspicious outbound {protocol} traffic from {src_ip} to external {dst_ip}:{dst_port} "
            f"(indicators: {', '.join(indicators)})."
        )

        return {
            "rule_id": "BEHAV-EXFIL-001",
            "rule_name": "Suspicious Outbound Traffic / C2 / Exfiltration",
            "threat": "Suspicious Outbound Traffic",
            "severity": severity,
            "confidence": confidence,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "destination_port": dst_port,
            "protocol": protocol,
            "connection_frequency": conn_freq,
            "risk_score": risk_score,
            "mitre_technique_id": mitre_id,
            "threshold_crossed": ", ".join(indicators[:3]),
            "observed_value": {
                "first_seen_dst": first_seen,
                "bytes_out": bytes_out,
                "bytes_in": bytes_in,
                "outbound_ratio": ratio,
                "destination_port": dst_port,
                "protocol": protocol,
                "connection_frequency": conn_freq,
                "beaconing_interval_sec": mean_interval if is_beaconing else None,
                "risk_score": risk_score,
            },
            "evidence_event_ids": evidence_ids,
            "reason": reason,
            "recommended_action": (
                f"Block outbound traffic to {dst_ip}:{dst_port} and isolate/inspect host {src_ip} for C2 or data exfiltration."
            ),
            "evidence": reason,
        }

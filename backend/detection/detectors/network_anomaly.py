"""
Real-Time Network Anomaly Detector
----------------------------------
Continuously analyses incoming Suricata/Scapy network_events per tenant,
maintains historical + rolling baselines, and detects:
1. Unusual increases in traffic volume (bytes_in + bytes_out Z-score)
2. Abnormal packet rates (packets/sec Z-score)
3. Unusual protocol distributions (rare/unseen protocol share)
4. Unexpected communication patterns (repeated traffic from unseen src -> dst pairs)
5. Abnormal inbound vs outbound traffic asymmetry

Note: Port-scanning detection is intentionally excluded here.
"""

import math
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Deque, Dict, Iterable, List, Optional, Set, Tuple

from backend.config.settings import settings


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        num = float(value)
        if math.isnan(num) or math.isinf(num) or num < 0:
            return default
        return num
    except (TypeError, ValueError):
        return default


def _mean_std(samples: Iterable[float]) -> Tuple[float, float]:
    vals = list(samples)
    if not vals:
        return 0.0, 0.0
    mean = sum(vals) / len(vals)
    var = sum((v - mean) ** 2 for v in vals) / len(vals)
    return mean, math.sqrt(var)


def _z_score(value: float, mean: float, std: float, min_floor: float) -> float:
    if std > 1e-6:
        return max(0.0, (value - mean) / std)
    if value >= min_floor and value > mean * 5.0:
        return 5.0
    return 0.0


@dataclass
class _TenantBaseline:
    window_size: int
    volume_bytes: Deque[float] = field(default_factory=deque)
    inbound_bytes: Deque[float] = field(default_factory=deque)
    outbound_bytes: Deque[float] = field(default_factory=deque)
    packet_rates: Deque[float] = field(default_factory=deque)
    protocol_counts: Counter = field(default_factory=Counter)
    protocol_history: Deque[str] = field(default_factory=deque)
    known_pairs: Set[Tuple[str, str]] = field(default_factory=set)
    unseen_pair_counts: Counter = field(default_factory=Counter)
    seeded_count: int = 0

    def record_normal(
        self,
        bytes_in: float,
        bytes_out: float,
        pkt_rate: float,
        protocol: str,
        pair: Tuple[str, str],
        learn_pair: bool = True,
    ) -> None:
        total = bytes_in + bytes_out
        for dq, val in (
            (self.volume_bytes, total),
            (self.inbound_bytes, bytes_in),
            (self.outbound_bytes, bytes_out),
            (self.packet_rates, pkt_rate),
        ):
            dq.append(val)
            if len(dq) > self.window_size:
                dq.popleft()

        if protocol and protocol != "UNKNOWN":
            self.protocol_history.append(protocol)
            self.protocol_counts[protocol] += 1
            if len(self.protocol_history) > self.window_size:
                expired = self.protocol_history.popleft()
                self.protocol_counts[expired] -= 1
                if self.protocol_counts[expired] <= 0:
                    del self.protocol_counts[expired]

        if learn_pair and pair[0] != "0.0.0.0" and pair[1] != "0.0.0.0":
            self.known_pairs.add(pair)
            if len(self.known_pairs) > 5000:
                self.known_pairs.pop()

        self.seeded_count += 1


class NetworkAnomalyDetector:
    """
    Stateful per-tenant real-time network anomaly detector integrated with
    StreamTelemetryWorker and Suricata/Scapy normalized network_events.
    """

    def __init__(
        self,
        min_baseline: Optional[int] = None,
        baseline_window: Optional[int] = None,
        volume_zscore: Optional[float] = None,
        packet_rate_zscore: Optional[float] = None,
        protocol_min_share: Optional[float] = None,
        unexpected_pair_repeat: Optional[int] = None,
        score_threshold: Optional[float] = None,
    ):
        self.min_baseline = min_baseline if min_baseline is not None else settings.ANOMALY_MIN_BASELINE
        self.baseline_window = (
            baseline_window if baseline_window is not None else settings.ANOMALY_BASELINE_WINDOW
        )
        self.volume_zscore = (
            volume_zscore if volume_zscore is not None else settings.ANOMALY_VOLUME_ZSCORE
        )
        self.packet_rate_zscore = (
            packet_rate_zscore
            if packet_rate_zscore is not None
            else settings.ANOMALY_PACKET_RATE_ZSCORE
        )
        self.protocol_min_share = (
            protocol_min_share
            if protocol_min_share is not None
            else settings.ANOMALY_PROTOCOL_MIN_SHARE
        )
        self.unexpected_pair_repeat = (
            unexpected_pair_repeat
            if unexpected_pair_repeat is not None
            else settings.ANOMALY_UNEXPECTED_PAIR_REPEAT
        )
        self.score_threshold = (
            score_threshold if score_threshold is not None else settings.ANOMALY_SCORE_THRESHOLD
        )
        self._tenants: Dict[str, _TenantBaseline] = {}

    def _get_baseline(self, tenant_id: Optional[str]) -> _TenantBaseline:
        key = str(tenant_id or "global")
        if key not in self._tenants:
            self._tenants[key] = _TenantBaseline(window_size=self.baseline_window)
        return self._tenants[key]

    @staticmethod
    def _extract_metrics(event: Dict[str, Any]) -> Tuple[float, float, float, str, Tuple[str, str], str]:
        bytes_in = _safe_float(event.get("bytes_in"), 0.0)
        bytes_out = _safe_float(event.get("bytes_out"), 0.0)
        packets_in = _safe_float(event.get("packets_in"), 0.0)
        packets_out = _safe_float(event.get("packets_out"), 0.0)
        duration = _safe_float(event.get("duration"), 1.0)
        if duration <= 0.0:
            duration = 1.0

        explicit_pps = _safe_float(event.get("packets_per_second"), -1.0)
        pkt_rate = explicit_pps if explicit_pps >= 0.0 else (packets_in + packets_out) / duration

        raw_proto = str(event.get("protocol") or "UNKNOWN").strip().upper()
        protocol = raw_proto if raw_proto else "UNKNOWN"
        src_ip = str(event.get("source_ip") or "0.0.0.0").strip() or "0.0.0.0"
        dst_ip = str(event.get("destination_ip") or "0.0.0.0").strip() or "0.0.0.0"
        ts = str(event.get("timestamp") or "").strip() or datetime.now(timezone.utc).isoformat()
        return bytes_in, bytes_out, pkt_rate, protocol, (src_ip, dst_ip), ts

    def seed_baseline(self, events: List[Dict[str, Any]]) -> int:
        """Populate baseline statistics from historical network_events without raising alerts."""
        seeded = 0
        for ev in events:
            if not isinstance(ev, dict):
                continue
            baseline = self._get_baseline(ev.get("owner_id"))
            bytes_in, bytes_out, pkt_rate, protocol, pair, _ = self._extract_metrics(ev)
            baseline.record_normal(bytes_in, bytes_out, pkt_rate, protocol, pair)
            seeded += 1
        return seeded

    def evaluate(self, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Analyse a single network_event against the tenant's baseline.
        Returns a structured anomaly alert dict if threshold is exceeded, else None.
        """
        if not isinstance(event, dict) or not event:
            return None

        baseline = self._get_baseline(event.get("owner_id"))
        bytes_in, bytes_out, pkt_rate, protocol, pair, ts = self._extract_metrics(event)
        total_bytes = bytes_in + bytes_out

        # While establishing initial baseline, record normal samples (still guard extreme cold-start spikes)
        if baseline.seeded_count < self.min_baseline:
            if total_bytes >= 25_000_000 or pkt_rate >= 10_000:
                return self._build_alert(
                    event=event,
                    pair=pair,
                    protocol=protocol,
                    ts=ts,
                    threat="Cold-Start Extreme Network Spike",
                    anomaly_score=0.88,
                    confidence=86,
                    severity="HIGH",
                    reason=(
                        f"Extreme cold-start traffic observed ({int(total_bytes)} bytes, "
                        f"{pkt_rate:.1f} pkt/s) between {pair[0]} and {pair[1]}."
                    ),
                    recommended_action=f"Rate-limit or inspect flow {pair[0]} -> {pair[1]} ({protocol}).",
                    indicators=["cold_start_extreme_spike"],
                )
            baseline.record_normal(bytes_in, bytes_out, pkt_rate, protocol, pair)
            return None

        indicators: List[str] = []
        reasons: List[str] = []
        sub_scores: List[float] = []
        recommended_actions: List[str] = []
        threat_label = "Real-Time Network Traffic Anomaly"

        # 1. Traffic Volume Spike (bytes_in + bytes_out)
        vol_mean, vol_std = _mean_std(baseline.volume_bytes)
        vol_z = _z_score(total_bytes, vol_mean, vol_std, min_floor=100_000.0)
        if vol_z >= self.volume_zscore and total_bytes >= 50_000.0:
            indicators.append("traffic_volume_spike")
            sub_scores.append(min(0.99, 0.65 + (vol_z - self.volume_zscore) * 0.06))
            reasons.append(
                f"Traffic volume {total_bytes / 1024:.1f} KB is {vol_z:.1f}σ above baseline ({vol_mean / 1024:.1f} KB)"
            )
            recommended_actions.append(f"Throttle high-volume flow between {pair[0]} and {pair[1]}")
            threat_label = "Abnormal Network Traffic Volume Spike"

        # 2. Abnormal Inbound / Outbound Traffic & Asymmetry
        in_mean, in_std = _mean_std(baseline.inbound_bytes)
        out_mean, out_std = _mean_std(baseline.outbound_bytes)
        in_z = _z_score(bytes_in, in_mean, in_std, min_floor=100_000.0)
        out_z = _z_score(bytes_out, out_mean, out_std, min_floor=100_000.0)
        if out_z >= self.volume_zscore and bytes_out >= 50_000.0:
            indicators.append("abnormal_outbound_traffic")
            sub_scores.append(min(0.99, 0.68 + (out_z - self.volume_zscore) * 0.06))
            reasons.append(f"Abnormal outbound transfer {bytes_out / 1024:.1f} KB ({out_z:.1f}σ above baseline)")
            recommended_actions.append(f"Inspect {pair[0]} for unauthorized data exfiltration to {pair[1]}")
            threat_label = "Abnormal Outbound Network Traffic"
        elif in_z >= self.volume_zscore and bytes_in >= 50_000.0:
            indicators.append("abnormal_inbound_traffic")
            sub_scores.append(min(0.97, 0.66 + (in_z - self.volume_zscore) * 0.05))
            reasons.append(f"Abnormal inbound transfer {bytes_in / 1024:.1f} KB ({in_z:.1f}σ above baseline)")
            recommended_actions.append(f"Inspect inbound flood/payload from {pair[0]} to {pair[1]}")
            threat_label = "Abnormal Inbound Network Traffic"

        # 3. Abnormal Packet Rate
        pps_mean, pps_std = _mean_std(baseline.packet_rates)
        pps_z = _z_score(pkt_rate, pps_mean, pps_std, min_floor=50.0)
        if pps_z >= self.packet_rate_zscore and pkt_rate >= 50.0:
            indicators.append("abnormal_packet_rate")
            sub_scores.append(min(0.99, 0.68 + (pps_z - self.packet_rate_zscore) * 0.06))
            reasons.append(
                f"Packet rate {pkt_rate:.1f} pkt/s is {pps_z:.1f}σ above baseline ({pps_mean:.1f} pkt/s)"
            )
            recommended_actions.append(f"Apply PPS rate-limiting for {pair[0]} on edge firewall")
            if threat_label == "Real-Time Network Traffic Anomaly":
                threat_label = "Abnormal Packet Rate Burst"

        # 4. Unusual Protocol Distribution
        total_proto_events = sum(baseline.protocol_counts.values())
        if protocol != "UNKNOWN" and total_proto_events >= self.min_baseline:
            proto_share = baseline.protocol_counts.get(protocol, 0) / total_proto_events
            if proto_share < self.protocol_min_share:
                indicators.append("unusual_protocol_activity")
                sub_scores.append(0.76 if proto_share == 0.0 else 0.70)
                reasons.append(
                    f"Unusual protocol {protocol} (baseline share {proto_share * 100:.1f}% < {self.protocol_min_share * 100:.1f}%)"
                )
                recommended_actions.append(f"Verify if {protocol} traffic between {pair[0]} and {pair[1]} is authorized")
                if threat_label == "Real-Time Network Traffic Anomaly":
                    threat_label = f"Unusual Protocol Activity ({protocol})"

        # 5. Unexpected Source -> Destination IP Communication Pattern
        if pair[0] != "0.0.0.0" and pair[1] != "0.0.0.0" and pair not in baseline.known_pairs:
            baseline.unseen_pair_counts[pair] += 1
            repeat_count = baseline.unseen_pair_counts[pair]
            if repeat_count >= self.unexpected_pair_repeat:
                indicators.append("unexpected_ip_communication")
                sub_scores.append(min(0.95, 0.72 + (repeat_count - self.unexpected_pair_repeat) * 0.04))
                reasons.append(
                    f"Repeated communication ({repeat_count} flows) from unexpected source {pair[0]} to {pair[1]}"
                )
                recommended_actions.append(f"Investigate unexpected peer {pair[0]} communicating with {pair[1]}")
                if threat_label == "Real-Time Network Traffic Anomaly":
                    threat_label = "Unexpected Source-Destination Communication"

        if not sub_scores:
            baseline.record_normal(bytes_in, bytes_out, pkt_rate, protocol, pair, learn_pair=False)
            return None

        # Combine strongest signal with multi-signal corroboration bonus
        max_sub = max(sub_scores)
        corroboration_bonus = min(0.12, 0.05 * (len(sub_scores) - 1))
        anomaly_score = round(min(0.99, max_sub + corroboration_bonus), 2)

        if anomaly_score < self.score_threshold:
            baseline.record_normal(bytes_in, bytes_out, pkt_rate, protocol, pair, learn_pair=False)
            return None

        confidence = int(round(min(99, max(55, anomaly_score * 100))))
        severity = (
            "CRITICAL"
            if anomaly_score >= 0.90
            else ("HIGH" if anomaly_score >= 0.78 else "MEDIUM")
        )

        return self._build_alert(
            event=event,
            pair=pair,
            protocol=protocol,
            ts=ts,
            threat=threat_label,
            anomaly_score=anomaly_score,
            confidence=confidence,
            severity=severity,
            reason="; ".join(reasons),
            recommended_action=recommended_actions[0] if recommended_actions else "Investigate network flow anomaly.",
            indicators=indicators,
        )

    @staticmethod
    def _build_alert(
        *,
        event: Dict[str, Any],
        pair: Tuple[str, str],
        protocol: str,
        ts: str,
        threat: str,
        anomaly_score: float,
        confidence: int,
        severity: str,
        reason: str,
        recommended_action: str,
        indicators: List[str],
    ) -> Dict[str, Any]:
        return {
            "threat": threat,
            "event": threat,
            "source_ip": pair[0],
            "ip": pair[0],
            "destination_ip": pair[1],
            "dest_ip": pair[1],
            "protocol": protocol,
            "timestamp": ts,
            "detected_at": ts,
            "severity": severity,
            "confidence": confidence,
            "anomaly_score": anomaly_score,
            "risk_score": int(round(anomaly_score * 100)),
            "reason": reason,
            "payload_snippet": reason[:400],
            "recommended_action": recommended_action,
            "source": "stream-worker-network-anomaly",
            "rule_id": f"NET-ANOM-{'-'.join(i.split('_')[0].upper() for i in indicators[:2])}",
            "rule_name": threat,
            "attack_vector": "Real-Time Network Anomaly",
            "asset": pair[1] if pair[1] != "0.0.0.0" else "internal-network",
            "status": "UNREVIEWED",
            "source_port": event.get("source_port"),
            "destination_port": event.get("destination_port"),
            "raw_event": {
                "event": event,
                "indicators": indicators,
                "anomaly_score": anomaly_score,
                "confidence": confidence,
                "reason": reason,
                "recommended_action": recommended_action,
            },
        }

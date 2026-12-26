"""
DNS Tunnelling & DGA Detector (MITRE ATT&CK T1071.004 / T1568.002)
--------------------------------------------------------------------
Combines multiple DNS telemetry indicators to detect covert C2 / exfiltration:
1. Unusually long DNS query names & subdomain labels
2. High-entropy subdomains (Base64 / Base32 / Hex encoding)
3. Unusual DNS query frequency per source IP & domain
4. Unusually large DNS response sizes
5. Excessive unique subdomains for a base domain
6. Unusual DNS record types (TXT, NULL, CNAME, MX, ANY, SRV)
"""

import math
import re
from typing import Any, Dict, List, Optional

from backend.config.settings import settings
from backend.detection.detectors.window_store import SlidingWindowStore

UNUSUAL_RECORD_TYPES = {"TXT", "NULL", "CNAME", "MX", "ANY", "SRV"}


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _extract_base_domain(labels: List[str]) -> str:
    if len(labels) >= 2:
        return ".".join(labels[-2:]).lower()
    return labels[0].lower() if labels else ""


class DnsAnomalyDetector:
    """
    DNS Tunnelling & DGA detector (MITRE ATT&CK T1071.004 / T1568.002).
    """

    def __init__(
        self,
        store: SlidingWindowStore,
        max_label_len: Optional[int] = None,
        max_query_len: Optional[int] = None,
        min_entropy: Optional[float] = None,
        nxdomain_threshold: Optional[int] = None,
        query_freq_threshold: Optional[int] = None,
        unique_subdomain_threshold: Optional[int] = None,
        large_response_bytes: Optional[int] = None,
        window_sec: Optional[int] = None,
    ):
        self.store = store
        self.max_label_len = (
            max_label_len if max_label_len is not None else settings.DNS_MAX_LABEL_LEN
        )
        self.max_query_len = (
            max_query_len if max_query_len is not None else settings.DNS_MAX_QUERY_LEN
        )
        self.min_entropy = min_entropy if min_entropy is not None else settings.DNS_MIN_ENTROPY
        self.nxdomain_threshold = (
            nxdomain_threshold
            if nxdomain_threshold is not None
            else settings.DNS_NXDOMAIN_THRESHOLD
        )
        self.query_freq_threshold = (
            query_freq_threshold
            if query_freq_threshold is not None
            else settings.DNS_QUERY_FREQ_THRESHOLD
        )
        self.unique_subdomain_threshold = (
            unique_subdomain_threshold
            if unique_subdomain_threshold is not None
            else settings.DNS_UNIQUE_SUBDOMAIN_THRESHOLD
        )
        self.large_response_bytes = (
            large_response_bytes
            if large_response_bytes is not None
            else settings.DNS_LARGE_RESPONSE_BYTES
        )
        self.window_sec = window_sec if window_sec is not None else settings.DNS_WINDOW_SEC

    def evaluate(self, event: Dict[str, Any], ts: Optional[float] = None) -> Optional[Dict[str, Any]]:
        proto = str(event.get("protocol") or "").upper()
        ev_type = str(event.get("event_type") or "").lower()
        raw_ev = event.get("raw_event") if isinstance(event.get("raw_event"), dict) else {}
        dns_obj = raw_ev.get("dns") if isinstance(raw_ev.get("dns"), dict) else {}

        query = str(
            event.get("dns_query")
            or dns_obj.get("rrname")
            or raw_ev.get("query")
            or raw_ev.get("rrname")
            or ""
        ).strip().rstrip(".")

        if proto != "DNS" and "dns" not in ev_type and not query:
            return None

        src_ip = str(event.get("source_ip") or "0.0.0.0").strip()
        dst_ip = str(event.get("destination_ip") or "0.0.0.0").strip()
        owner_id = str(event.get("owner_id") or "default")
        event_id = str(event.get("id") or f"dns:{src_ip}:{query}")
        rcode = str(event.get("rcode_name") or dns_obj.get("rcode") or raw_ev.get("rcode_name") or "").upper()
        qtype = str(
            event.get("dns_record_type")
            or event.get("qtype_name")
            or dns_obj.get("rrtype")
            or raw_ev.get("qtype_name")
            or "A"
        ).strip().upper()

        try:
            resp_bytes = int(
                event.get("response_size")
                or event.get("bytes_in")
                or dns_obj.get("size")
                or raw_ev.get("bytes_in")
                or 0
            )
        except (TypeError, ValueError):
            resp_bytes = 0

        # Check NXDOMAIN burst rate (DGA / Recon)
        if rcode == "NXDOMAIN":
            nx_key = f"dns:nxdomain:{owner_id}:{src_ip}"
            _, nx_count, ev_ids = self.store.record_and_count(
                nx_key, f"{query}:{event_id}", event_id, ts=ts, window_sec=self.window_sec
            )
            if nx_count >= self.nxdomain_threshold:
                return {
                    "rule_id": "BEHAV-DNS-002",
                    "rule_name": "High NXDOMAIN Burst Rate (DGA / Recon)",
                    "threat": "DNS DGA / NXDOMAIN Burst",
                    "severity": "HIGH",
                    "confidence": 88,
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "queried_domain": query,
                    "query_count": nx_count,
                    "entropy_score": round(shannon_entropy(query), 3),
                    "risk_score": 82,
                    "mitre_technique_id": "T1568.002",
                    "threshold_crossed": f"nxdomain_count>={self.nxdomain_threshold} in {self.window_sec}s",
                    "observed_value": {"nxdomain_count": nx_count, "sample_query": query},
                    "evidence_event_ids": ev_ids,
                    "reason": f"Host {src_ip} generated {nx_count} NXDOMAIN responses within {self.window_sec}s.",
                    "recommended_action": f"Inspect {src_ip} for DGA malware or DNS reconnaissance activity.",
                    "evidence": f"Host {src_ip} generated {nx_count} NXDOMAIN responses within {self.window_sec}s.",
                }

        if not query:
            return None

        labels = [lbl for lbl in query.split(".") if lbl]
        subdomain_labels = labels[:-2] if len(labels) > 2 else labels
        longest_label = max(subdomain_labels, key=len) if subdomain_labels else query
        tokens = [tok for tok in longest_label.split("-") if tok]
        longest_token = max(tokens, key=len) if tokens else longest_label
        entropy = round(shannon_entropy(longest_token), 3)
        base_domain = _extract_base_domain(labels)

        # Sliding window counters for DNS query frequency & unique subdomains
        freq_key = f"dns:freq:{owner_id}:{src_ip}"
        _, query_count, freq_evs = self.store.record_and_count(
            freq_key, event_id, event_id, ts=ts, window_sec=self.window_sec
        )

        sub_key = f"dns:subdomains:{owner_id}:{src_ip}:{base_domain}"
        unique_subdomains, domain_query_count, sub_evs = self.store.record_and_count(
            sub_key, ".".join(subdomain_labels).lower() or query.lower(), event_id, ts=ts, window_sec=self.window_sec
        )

        # Multi-indicator scoring (avoids flagging benign long domains on length alone)
        indicators: List[str] = []
        risk_points = 0

        is_high_entropy = len(longest_token) >= 14 and entropy >= self.min_entropy
        is_long_label = len(longest_label) >= self.max_label_len
        is_long_query = len(query) >= self.max_query_len

        if is_high_entropy:
            indicators.append(f"high_entropy({entropy})")
            risk_points += 45
        if is_long_label and (entropy >= 3.2 or qtype in UNUSUAL_RECORD_TYPES or unique_subdomains >= 3):
            indicators.append(f"long_subdomain_label({len(longest_label)} chars)")
            risk_points += 35
        elif is_long_query and (entropy >= 3.3 or unique_subdomains >= 3 or qtype in UNUSUAL_RECORD_TYPES):
            indicators.append(f"long_query_name({len(query)} chars)")
            risk_points += 30

        if query_count >= self.query_freq_threshold:
            indicators.append(f"high_query_frequency({query_count}/{self.window_sec}s)")
            risk_points += 30

        if unique_subdomains >= self.unique_subdomain_threshold:
            indicators.append(f"excessive_unique_subdomains({unique_subdomains} for {base_domain})")
            risk_points += 35

        if resp_bytes >= self.large_response_bytes:
            indicators.append(f"large_dns_response({resp_bytes} bytes)")
            risk_points += 25

        if qtype in UNUSUAL_RECORD_TYPES:
            indicators.append(f"unusual_record_type({qtype})")
            risk_points += 20

        # Require either high-confidence payload encoding (>=45 pts) or >=2 corroborated indicators (>=55 pts)
        if risk_points < 45 or (len(indicators) == 1 and not is_high_entropy and not is_long_label):
            return None

        risk_score = min(99, risk_points)
        confidence = min(98, max(72, 62 + risk_score // 3))
        severity = (
            "CRITICAL" if risk_score >= 85 else ("HIGH" if risk_score >= 60 else "MEDIUM")
        )
        evidence_ids = list(dict.fromkeys(sub_evs + freq_evs))[-15:]
        reason = (
            f"Potential DNS tunnelling from {src_ip} querying '{query[:80]}' "
            f"(indicators: {', '.join(indicators)})."
        )

        return {
            "rule_id": "BEHAV-DNS-001",
            "rule_name": "DNS Tunnelling / Covert Channel Activity",
            "threat": "DNS Tunnelling",
            "severity": severity,
            "confidence": confidence,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "queried_domain": query,
            "query_count": max(query_count, domain_query_count),
            "entropy_score": entropy,
            "risk_score": risk_score,
            "mitre_technique_id": "T1071.004",
            "threshold_crossed": f"dns_tunnel_risk_score={risk_score} ({', '.join(indicators[:3])})",
            "observed_value": {
                "label_len": len(longest_label),
                "query_len": len(query),
                "entropy": entropy,
                "query_count": query_count,
                "unique_subdomains": unique_subdomains,
                "response_bytes": resp_bytes,
                "record_type": qtype,
                "risk_score": risk_score,
                "query": query[:120],
            },
            "evidence_event_ids": evidence_ids,
            "reason": reason,
            "recommended_action": (
                f"Block or sinkhole base domain '{base_domain}' and inspect host {src_ip} for DNS tunnelling C2."
            ),
            "evidence": reason,
        }

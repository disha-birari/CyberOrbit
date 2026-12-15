import math
from typing import Any, Dict, Optional

from backend.detection.detectors.window_store import SlidingWindowStore


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


class DnsAnomalyDetector:
    """
    DNS Tunneling & DGA detector (MITRE ATT&CK T1071.004 / T1568.002).
    Checks subdomain label length, Shannon entropy, and NXDOMAIN burst rate.
    """

    def __init__(
        self,
        store: SlidingWindowStore,
        max_label_len: int = 40,
        min_entropy: float = 3.6,
        nxdomain_threshold: int = 10,
        window_sec: int = 60,
    ):
        self.store = store
        self.max_label_len = max_label_len
        self.min_entropy = min_entropy
        self.nxdomain_threshold = nxdomain_threshold
        self.window_sec = window_sec

    def evaluate(self, event: Dict[str, Any], ts: Optional[float] = None) -> Optional[Dict[str, Any]]:
        proto = str(event.get("protocol") or "").upper()
        ev_type = str(event.get("event_type") or "").lower()
        raw_ev = event.get("raw_event") if isinstance(event.get("raw_event"), dict) else {}
        query = str(
            event.get("dns_query")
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
        rcode = str(event.get("rcode_name") or raw_ev.get("rcode_name") or "").upper()

        # Check NXDOMAIN burst rate
        if rcode == "NXDOMAIN":
            nx_key = f"dns:nxdomain:{owner_id}:{src_ip}"
            _, nx_count, ev_ids = self.store.record_and_count(
                nx_key, f"{query}:{event_id}", event_id, ts=ts, window_sec=self.window_sec
            )
            if nx_count >= self.nxdomain_threshold:
                return {
                    "rule_id": "BEHAV-DNS-002",
                    "rule_name": "High NXDOMAIN Burst Rate (DGA / Recon)",
                    "severity": "HIGH",
                    "confidence": 88,
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "mitre_technique_id": "T1568.002",
                    "threshold_crossed": f"nxdomain_count>={self.nxdomain_threshold} in {self.window_sec}s",
                    "observed_value": {"nxdomain_count": nx_count, "sample_query": query},
                    "evidence_event_ids": ev_ids,
                    "evidence": f"Host {src_ip} generated {nx_count} NXDOMAIN responses within {self.window_sec}s.",
                }

        if not query:
            return None

        labels = [lbl for lbl in query.split(".") if lbl]
        longest_label = max(labels, key=len) if labels else query
        entropy = round(shannon_entropy(longest_label), 3)

        if len(longest_label) >= self.max_label_len or (len(longest_label) >= 14 and entropy >= self.min_entropy):
            return {
                "rule_id": "BEHAV-DNS-001",
                "rule_name": "Anomalous High-Entropy / Long DNS Query (Tunneling / DGA)",
                "severity": "HIGH" if len(longest_label) >= self.max_label_len else "MEDIUM",
                "confidence": 89 if len(longest_label) >= self.max_label_len else 82,
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "mitre_technique_id": "T1071.004",
                "threshold_crossed": f"label_len>={self.max_label_len} or entropy>={self.min_entropy}",
                "observed_value": {"label_len": len(longest_label), "entropy": entropy, "query": query[:120]},
                "evidence_event_ids": [event_id],
                "evidence": (
                    f"Suspicious DNS query '{query[:80]}' from {src_ip} "
                    f"(label_len={len(longest_label)}, entropy={entropy})."
                ),
            }
        return None

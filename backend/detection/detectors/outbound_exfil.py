import ipaddress
from typing import Any, Dict, Optional, Set

from backend.detection.detectors.window_store import SlidingWindowStore

RARE_OUTBOUND_PORTS: Set[int] = {4444, 31337, 6667, 1337, 9001, 5555}


def _is_external_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast)
    except ValueError:
        return False


class OutboundExfilDetector:
    """
    First-seen external destination & outbound exfiltration detector (MITRE ATT&CK T1041).
    """

    def __init__(
        self,
        store: SlidingWindowStore,
        min_exfil_bytes: int = 50_000,
        min_byte_ratio: float = 5.0,
    ):
        self.store = store
        self.min_exfil_bytes = min_exfil_bytes
        self.min_byte_ratio = min_byte_ratio

    def evaluate(self, event: Dict[str, Any], ts: Optional[float] = None) -> Optional[Dict[str, Any]]:
        src_ip = str(event.get("source_ip") or "").strip()
        dst_ip = str(event.get("destination_ip") or "").strip()
        if not src_ip or not dst_ip or not _is_external_ip(dst_ip):
            return None

        owner_id = str(event.get("owner_id") or "default")
        event_id = str(event.get("id") or f"exfil:{src_ip}:{dst_ip}")
        dst_port = int(event.get("destination_port") or 0)
        bytes_out = float(event.get("bytes_out") or 0.0)
        bytes_in = float(event.get("bytes_in") or 0.0)
        ratio = round(bytes_out / max(1.0, bytes_in), 2)

        first_seen = self.store.is_first_seen(f"outbound:{owner_id}:{src_ip}", dst_ip, ttl_sec=86400, ts=ts)

        is_high_ratio_exfil = bytes_out >= self.min_exfil_bytes and ratio >= self.min_byte_ratio
        is_rare_port = dst_port in RARE_OUTBOUND_PORTS

        if (first_seen and is_high_ratio_exfil) or is_rare_port:
            return {
                "rule_id": "BEHAV-EXFIL-001",
                "rule_name": "First-Seen External Destination / Outbound Exfiltration",
                "severity": "CRITICAL" if (is_high_ratio_exfil and is_rare_port) else "HIGH",
                "confidence": 92 if is_high_ratio_exfil else 85,
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "mitre_technique_id": "T1041",
                "threshold_crossed": (
                    f"first_seen={first_seen}, bytes_out>={self.min_exfil_bytes}, ratio>={self.min_byte_ratio}"
                    if is_high_ratio_exfil
                    else f"rare_outbound_port={dst_port}"
                ),
                "observed_value": {
                    "first_seen_dst": first_seen,
                    "bytes_out": bytes_out,
                    "bytes_in": bytes_in,
                    "outbound_ratio": ratio,
                    "destination_port": dst_port,
                },
                "evidence_event_ids": [event_id],
                "evidence": (
                    f"Host {src_ip} connected to external {dst_ip}:{dst_port} "
                    f"(first_seen={first_seen}, bytes_out={int(bytes_out)}, ratio={ratio}x)."
                ),
            }
        return None

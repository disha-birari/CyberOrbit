from typing import Any, Dict, Optional

from backend.detection.detectors.window_store import SlidingWindowStore

FAILED_CONN_STATES = {"S0", "REJ", "RSTO", "RSTR", "SH", "OTH"}


class PortScanDetector:
    """
    Windowed port-scan / host-sweep detector (MITRE ATT&CK T1046).
    Counts distinct (dst_port, dst_ip) pairs with failed/rejected states per source IP.
    """

    def __init__(
        self,
        store: SlidingWindowStore,
        port_threshold: int = 10,
        host_threshold: int = 8,
        window_sec: int = 60,
    ):
        self.store = store
        self.port_threshold = port_threshold
        self.host_threshold = host_threshold
        self.window_sec = window_sec

    def evaluate(self, event: Dict[str, Any], ts: Optional[float] = None) -> Optional[Dict[str, Any]]:
        src_ip = str(event.get("source_ip") or "").strip()
        dst_ip = str(event.get("destination_ip") or "").strip()
        dst_port = event.get("destination_port")
        if not src_ip or not dst_ip or dst_port is None:
            return None

        raw_ev = event.get("raw_event") if isinstance(event.get("raw_event"), dict) else {}
        conn_state = str(event.get("conn_state") or raw_ev.get("conn_state") or "").upper()
        ev_type = str(event.get("event_type") or "").lower()

        # Focus on unanswered/rejected probes (or explicit scan/syn events)
        if conn_state and conn_state not in FAILED_CONN_STATES and "scan" not in ev_type:
            return None

        owner_id = str(event.get("owner_id") or "default")
        event_id = str(event.get("id") or f"{src_ip}:{dst_ip}:{dst_port}")

        port_key = f"scan:ports:{owner_id}:{src_ip}"
        distinct_ports, _tot, port_evs = self.store.record_and_count(
            port_key, f"{dst_ip}:{dst_port}", event_id, ts=ts, window_sec=self.window_sec
        )

        host_key = f"scan:hosts:{owner_id}:{src_ip}"
        distinct_hosts, _tot_h, host_evs = self.store.record_and_count(
            host_key, dst_ip, event_id, ts=ts, window_sec=self.window_sec
        )

        if distinct_ports >= self.port_threshold or distinct_hosts >= self.host_threshold:
            evidence_ids = list(dict.fromkeys(port_evs + host_evs))[-15:]
            return {
                "rule_id": "BEHAV-SCAN-001",
                "rule_name": "Behavioral Port Scan / Host Sweep",
                "severity": "HIGH" if distinct_ports >= self.port_threshold * 2 else "MEDIUM",
                "confidence": min(98, 75 + distinct_ports),
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "mitre_technique_id": "T1046",
                "threshold_crossed": f"distinct_ports>={self.port_threshold} or distinct_hosts>={self.host_threshold}",
                "observed_value": {"distinct_ports": distinct_ports, "distinct_hosts": distinct_hosts},
                "evidence_event_ids": evidence_ids,
                "evidence": (
                    f"Source {src_ip} probed {distinct_ports} distinct port/host pairs "
                    f"across {distinct_hosts} hosts within {self.window_sec}s "
                    f"(state={conn_state or 'probe'}; evidence={len(evidence_ids)} events)."
                ),
            }
        return None

"""
Port Scanning Detector (MITRE ATT&CK T1046 – Network Service Discovery)
-----------------------------------------------------------------------
Detects sequential, random, TCP SYN, and open-port sweep scanning within a
configurable sliding time window while suppressing normal/ephemeral/baseline traffic.
"""

from collections import deque
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from backend.detection.detectors.bounded import BoundedDict
from backend.config.settings import settings
from backend.detection.detectors.window_store import SlidingWindowStore

FAILED_CONN_STATES = {"S0", "REJ", "RSTO", "RSTR", "SH", "OTH"}
EPHEMERAL_PORT_MIN = 49152


def _is_syn_only(event: Dict[str, Any], raw_ev: Dict[str, Any], conn_state: str) -> bool:
    if conn_state == "S0":
        return True
    tcp_info = raw_ev.get("tcp") if isinstance(raw_ev.get("tcp"), dict) else {}
    if tcp_info.get("syn") is True and not tcp_info.get("ack"):
        return True
    flags = str(event.get("tcp_flags") or tcp_info.get("flags") or "").strip().upper()
    if flags in {"S", "SYN", "0X02", "0X2", "2"}:
        return True
    return False


def _classify_scan_pattern(ports: List[int]) -> str:
    if len(ports) < 4:
        return "UNKNOWN"
    deltas = [abs(ports[i] - ports[i - 1]) for i in range(1, len(ports)) if ports[i] != ports[i - 1]]
    if not deltas:
        return "UNKNOWN"
    sequential_steps = sum(1 for d in deltas if 1 <= d <= 2)
    return "SEQUENTIAL" if (sequential_steps / len(deltas)) >= 0.6 else "RANDOM"


class PortScanDetector:
    """
    Windowed port-scan / host-sweep detector (MITRE ATT&CK T1046).
    Detects:
    - Failed/SYN/explicit port scans (BEHAV-SCAN-001)
    - High-volume non-ephemeral open-port sweeps (BEHAV-SCAN-002)
    - Sequential vs random port ordering
    """

    def __init__(
        self,
        store: SlidingWindowStore,
        port_threshold: Optional[int] = None,
        host_threshold: Optional[int] = None,
        window_sec: Optional[int] = None,
        open_port_threshold: Optional[int] = None,
    ):
        self.store = store
        self.port_threshold = (
            port_threshold if port_threshold is not None else settings.PORT_SCAN_PORT_THRESHOLD
        )
        self.host_threshold = (
            host_threshold if host_threshold is not None else settings.PORT_SCAN_HOST_THRESHOLD
        )
        self.window_sec = window_sec if window_sec is not None else settings.PORT_SCAN_WINDOW_SEC
        self.open_port_threshold = (
            open_port_threshold
            if open_port_threshold is not None
            else settings.PORT_SCAN_OPEN_PORT_THRESHOLD
        )
        self._port_history: Dict[str, Deque[int]] = BoundedDict()
        self._benign_baseline: Set[Tuple[str, str, str, int]] = set()

    def seed_baseline(self, events: List[Dict[str, Any]]) -> int:
        """Record known benign (owner_id, src_ip, dst_ip, dst_port) flows to reduce false positives."""
        added = 0
        for ev in events:
            if not isinstance(ev, dict):
                continue
            src = str(ev.get("source_ip") or "").strip()
            dst = str(ev.get("destination_ip") or "").strip()
            port = ev.get("destination_port")
            if not src or not dst or port is None:
                continue
            try:
                port_int = int(port)
            except (TypeError, ValueError):
                continue
            owner_id = str(ev.get("owner_id") or "default")
            self._benign_baseline.add((owner_id, src, dst, port_int))
            added += 1
        return added

    def evaluate(self, event: Dict[str, Any], ts: Optional[float] = None) -> Optional[Dict[str, Any]]:
        src_ip = str(event.get("source_ip") or "").strip()
        dst_ip = str(event.get("destination_ip") or "").strip()
        raw_port = event.get("destination_port")
        if not src_ip or not dst_ip or raw_port is None:
            return None

        try:
            dst_port = int(raw_port)
        except (TypeError, ValueError):
            return None
        if dst_port <= 0 or dst_port > 65535:
            return None

        owner_id = str(event.get("owner_id") or "default")
        if (owner_id, src_ip, dst_ip, dst_port) in self._benign_baseline:
            return None

        raw_ev = event.get("raw_event") if isinstance(event.get("raw_event"), dict) else {}
        conn_state = str(event.get("conn_state") or raw_ev.get("conn_state") or "").strip().upper()
        ev_type = str(event.get("event_type") or "").strip().lower()
        syn_scan = _is_syn_only(event, raw_ev, conn_state)
        is_failed_or_scan = conn_state in FAILED_CONN_STATES or syn_scan or ("scan" in ev_type)

        # Ignore ephemeral return ports on non-failed connections to avoid normal traffic false positives
        if not is_failed_or_scan and dst_port >= EPHEMERAL_PORT_MIN:
            return None

        event_id = str(event.get("id") or f"{src_ip}:{dst_ip}:{dst_port}")

        seq_key = f"{owner_id}:{src_ip}"
        seq_dq = self._port_history.setdefault(seq_key, deque(maxlen=60))
        seq_dq.append(dst_port)
        scan_pattern = _classify_scan_pattern(list(seq_dq))

        if is_failed_or_scan:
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
                severity = (
                    "CRITICAL"
                    if distinct_ports >= self.port_threshold * 3
                    else ("HIGH" if distinct_ports >= self.port_threshold or syn_scan else "MEDIUM")
                )
                confidence = min(98, 78 + distinct_ports + (4 if syn_scan else 0))
                scan_desc = "TCP SYN " if syn_scan else ""
                pattern_desc = f"{scan_pattern.lower()} " if scan_pattern != "UNKNOWN" else ""
                reason = (
                    f"Unusual number of destination ports ({distinct_ports} ports across {distinct_hosts} host(s) "
                    f"within {self.window_sec}s; {scan_desc}{pattern_desc}scan pattern, state={conn_state or 'probe'})."
                )
                return {
                    "rule_id": "BEHAV-SCAN-001",
                    "rule_name": "Behavioral Port Scan / Host Sweep",
                    "threat": "Port Scanning",
                    "severity": severity,
                    "confidence": confidence,
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "mitre_technique_id": "T1046",
                    "scan_pattern": scan_pattern,
                    "syn_scan": syn_scan,
                    "threshold_crossed": f"distinct_ports>={self.port_threshold} or distinct_hosts>={self.host_threshold}",
                    "observed_value": {
                        "distinct_ports": distinct_ports,
                        "distinct_hosts": distinct_hosts,
                        "scan_pattern": scan_pattern,
                        "syn_scan": syn_scan,
                    },
                    "evidence_event_ids": evidence_ids,
                    "reason": reason,
                    "recommended_action": f"Investigate source host {src_ip} and block unauthorized port probing toward {dst_ip}.",
                    "recommended_investigation_steps": [
                        f"Inspect active processes and network sockets on {src_ip}.",
                        f"Review firewall/Suricata logs for {src_ip} -> {dst_ip} over the last {self.window_sec}s.",
                        f"Verify whether {src_ip} is an authorized vulnerability scanner; otherwise isolate or block it.",
                    ],
                    "evidence": reason,
                }
            return None

        # Open-port sweep detection (connections without failed conn_state across >= open_port_threshold non-ephemeral ports)
        open_key = f"scan:open_ports:{owner_id}:{src_ip}"
        distinct_open_ports, _tot_o, open_evs = self.store.record_and_count(
            open_key, f"{dst_ip}:{dst_port}", event_id, ts=ts, window_sec=self.window_sec
        )
        if distinct_open_ports >= self.open_port_threshold:
            evidence_ids = list(dict.fromkeys(open_evs))[-15:]
            confidence = min(96, 70 + distinct_open_ports)
            pattern_desc = f"{scan_pattern.lower()} " if scan_pattern != "UNKNOWN" else ""
            reason = (
                f"Unusual number of non-ephemeral destination ports ({distinct_open_ports} ports) "
                f"accessed by {src_ip} -> {dst_ip} within {self.window_sec}s ({pattern_desc}sweep)."
            )
            return {
                "rule_id": "BEHAV-SCAN-002",
                "rule_name": "Behavioral Open-Port Service Sweep",
                "threat": "Port Scanning",
                "severity": "HIGH",
                "confidence": confidence,
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "mitre_technique_id": "T1046",
                "scan_pattern": scan_pattern,
                "syn_scan": False,
                "threshold_crossed": f"distinct_open_ports>={self.open_port_threshold}",
                "observed_value": {
                    "distinct_ports": distinct_open_ports,
                    "scan_pattern": scan_pattern,
                    "syn_scan": False,
                },
                "evidence_event_ids": evidence_ids,
                "reason": reason,
                "recommended_action": f"Investigate source host {src_ip} for service discovery sweep.",
                "recommended_investigation_steps": [
                    f"Inspect outbound connection history from {src_ip} to {dst_ip}.",
                    "Confirm whether an authorized asset inventory scan is running.",
                ],
                "evidence": reason,
            }
        return None

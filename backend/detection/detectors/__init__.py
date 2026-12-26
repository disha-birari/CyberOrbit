from typing import Any, Dict, List, Optional

from backend.detection.detectors.brute_force import BruteForceDetector
from backend.detection.detectors.data_exfiltration import DataExfiltrationDetector
from backend.detection.detectors.dns_anomaly import DnsAnomalyDetector
from backend.detection.detectors.outbound_exfil import OutboundExfilDetector
from backend.detection.detectors.port_scan import PortScanDetector
from backend.detection.detectors.window_store import SlidingWindowStore


class BehavioralDetectorSuite:
    """
    Aggregates all 5 windowed behavioral detectors:
    - PortScanDetector (T1046)
    - BruteForceDetector (T1110 / T1110.001)
    - DnsAnomalyDetector (T1071.004 / T1568.002)
    - OutboundExfilDetector (T1041 / T1071)
    - DataExfiltrationDetector (T1041 / T1048)
    """

    def __init__(self, redis_client: Optional[Any] = None):
        self.store = SlidingWindowStore(redis_client=redis_client)
        self.port_scan = PortScanDetector(self.store)
        self.brute_force = BruteForceDetector(self.store)
        self.dns_anomaly = DnsAnomalyDetector(self.store)
        self.outbound_exfil = OutboundExfilDetector(self.store)
        self.data_exfiltration = DataExfiltrationDetector(self.store)

    def evaluate_event(self, event: Dict[str, Any], ts: Optional[float] = None) -> List[Dict[str, Any]]:
        matches: List[Dict[str, Any]] = []
        for det in (
            self.port_scan,
            self.brute_force,
            self.dns_anomaly,
            self.outbound_exfil,
            self.data_exfiltration,
        ):
            hit = det.evaluate(event, ts=ts)
            if hit is not None:
                matches.append(hit)
        return matches

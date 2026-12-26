import unittest

from backend.detection.detectors.port_scan import PortScanDetector
from backend.detection.detectors.window_store import SlidingWindowStore


def run(ports):
    detector = PortScanDetector(SlidingWindowStore())
    return [
        detector.evaluate({"id": f"e{p}", "source_ip": "198.51.100.9", "destination_ip": "10.0.0.5", "destination_port": p}, ts=1000.0)
        for p in ports
    ]


class OpenPortScanTest(unittest.TestCase):
    def test_sweep_of_open_ports_alerts(self):
        self.assertEqual(run(range(20, 45))[-1]["rule_id"], "BEHAV-SCAN-002")

    def test_normal_and_ephemeral_traffic_is_quiet(self):
        self.assertFalse(any(run([80, 443, 53])))
        self.assertFalse(any(run(range(50000, 50060))))


if __name__ == "__main__":
    unittest.main()

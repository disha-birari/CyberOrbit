import unittest
from unittest.mock import MagicMock

from backend.collector.stream_bus import TelemetryStreamBus
from backend.collector.stream_worker import StreamTelemetryWorker
from backend.detection.detectors.port_scan import PortScanDetector
from backend.detection.detectors.window_store import SlidingWindowStore


class TestPortScanDetection(unittest.TestCase):
    def test_1_normal_connections_do_not_trigger_port_scan(self):
        detector = PortScanDetector(SlidingWindowStore(), port_threshold=10, window_sec=60)
        for idx, port in enumerate([80, 443, 53, 80, 443, 50120, 50121]):
            res = detector.evaluate(
                {
                    "id": f"norm-{idx}",
                    "source_ip": "192.0.2.10",
                    "destination_ip": "192.0.2.20",
                    "destination_port": port,
                    "conn_state": "SF",
                },
                ts=1000.0 + idx,
            )
            self.assertIsNone(res)

    def test_2_sequential_tcp_syn_scan_detects_t1046(self):
        detector = PortScanDetector(SlidingWindowStore(), port_threshold=10, window_sec=60)
        alert = None
        for idx, port in enumerate(range(20, 31)):
            alert = detector.evaluate(
                {
                    "id": f"syn-seq-{idx}",
                    "source_ip": "192.0.2.10",
                    "destination_ip": "192.0.2.20",
                    "destination_port": port,
                    "conn_state": "S0",
                },
                ts=2000.0 + idx * 0.5,
            )
        self.assertIsNotNone(alert)
        self.assertEqual(alert["threat"], "Port Scanning")
        self.assertEqual(alert["source_ip"], "192.0.2.10")
        self.assertEqual(alert["destination_ip"], "192.0.2.20")
        self.assertEqual(alert["mitre_technique_id"], "T1046")
        self.assertEqual(alert["scan_pattern"], "SEQUENTIAL")
        self.assertTrue(alert["syn_scan"])
        self.assertIn(alert["severity"], {"HIGH", "CRITICAL"})
        self.assertGreaterEqual(alert["confidence"], 85)
        self.assertTrue(bool(alert["reason"]))
        self.assertTrue(bool(alert["recommended_action"]))
        self.assertGreaterEqual(len(alert["recommended_investigation_steps"]), 2)

    def test_3_random_port_scan_via_tcp_flags_detected(self):
        detector = PortScanDetector(SlidingWindowStore(), port_threshold=10, window_sec=60)
        random_ports = [8080, 22, 3389, 445, 1433, 5432, 6379, 9200, 27017, 11211, 2375]
        alert = None
        for idx, port in enumerate(random_ports):
            alert = detector.evaluate(
                {
                    "id": f"rand-{idx}",
                    "source_ip": "198.51.100.44",
                    "destination_ip": "10.0.1.50",
                    "destination_port": port,
                    "tcp_flags": "SYN",
                },
                ts=3000.0 + idx,
            )
        self.assertIsNotNone(alert)
        self.assertEqual(alert["mitre_technique_id"], "T1046")
        self.assertEqual(alert["scan_pattern"], "RANDOM")
        self.assertTrue(alert["syn_scan"])

    def test_4_time_window_and_benign_baseline_suppress_false_positives(self):
        detector = PortScanDetector(SlidingWindowStore(), port_threshold=10, window_sec=10)
        detector.seed_baseline(
            [{"source_ip": "10.0.0.5", "destination_ip": "10.0.0.10", "destination_port": p} for p in range(8000, 8015)]
        )
        for idx, port in enumerate(range(8000, 8015)):
            self.assertIsNone(
                detector.evaluate(
                    {
                        "id": f"base-{idx}",
                        "source_ip": "10.0.0.5",
                        "destination_ip": "10.0.0.10",
                        "destination_port": port,
                        "conn_state": "S0",
                    },
                    ts=4000.0 + idx,
                )
            )

        # Probes spaced > window_sec apart do not exceed threshold in a single window
        for idx, port in enumerate(range(100, 115)):
            res = detector.evaluate(
                {
                    "id": f"slow-{idx}",
                    "source_ip": "203.0.113.7",
                    "destination_ip": "10.0.0.10",
                    "destination_port": port,
                    "conn_state": "S0",
                },
                ts=5000.0 + idx * 15.0,
            )
            self.assertIsNone(res)

    def test_5_stream_worker_end_to_end_processes_port_scan_to_alerts(self):
        bus = TelemetryStreamBus(redis_url="")
        mock_sb = MagicMock()
        mock_sb.from_.return_value.select.return_value.order.return_value.limit.return_value.execute.return_value.data = []
        mock_sb.from_.return_value.select.return_value.eq.return_value.order.return_value.limit.return_value.execute.return_value.data = []
        mock_sb.from_.return_value.select.return_value.eq.return_value.gt.return_value.execute.return_value.data = []
        mock_sb.from_.return_value.upsert.return_value.execute.return_value.data = []

        worker = StreamTelemetryWorker(stream_bus=bus, supabase_client=mock_sb)
        batch = [
            {
                "target_table": "network_events",
                "data": {
                    "id": f"ps-ev-{idx}",
                    "owner_id": "tenant-ps",
                    "source": "suricata-eve",
                    "event_type": "flow",
                    "timestamp": f"2026-12-26T12:00:{idx:02d}Z",
                    "source_ip": "192.0.2.10",
                    "destination_ip": "192.0.2.20",
                    "destination_port": port,
                    "protocol": "TCP",
                    "conn_state": "S0",
                },
            }
            for idx, port in enumerate(range(20, 32))
        ]
        bus.publish_batch(batch)
        summary = worker.process_once(count=20)
        self.assertEqual(summary["acked"], 12)
        self.assertGreaterEqual(summary["alerts_generated"], 1)


if __name__ == "__main__":
    unittest.main()

import unittest
from unittest.mock import MagicMock

from backend.collector.stream_bus import TelemetryStreamBus
from backend.collector.stream_worker import StreamTelemetryWorker
from backend.detection.detectors.outbound_exfil import OutboundExfilDetector
from backend.detection.detectors.window_store import SlidingWindowStore


class TestSuspiciousOutboundTraffic(unittest.TestCase):
    def test_1_normal_browsing_does_not_classify_external_traffic_as_malicious(self):
        detector = OutboundExfilDetector(SlidingWindowStore())
        detector.seed_baseline(
            [
                {
                    "source_ip": "10.0.1.10",
                    "destination_ip": "93.184.216.34",
                    "destination_port": 443,
                    "bytes_in": 20000,
                    "bytes_out": 1500,
                }
            ]
        )
        for idx in range(8):
            res = detector.evaluate(
                {
                    "id": f"browse-{idx}",
                    "source_ip": "10.0.1.10",
                    "destination_ip": "93.184.216.34",
                    "destination_port": 443,
                    "protocol": "TCP",
                    "bytes_in": 25000,
                    "bytes_out": 1400,
                },
                ts=1000.0 + idx * 12,
            )
            self.assertIsNone(res)

    def test_2_unusual_outbound_port_and_exfiltration_volume_triggers_alert(self):
        detector = OutboundExfilDetector(SlidingWindowStore())
        alert = detector.evaluate(
            {
                "id": "out-1",
                "source_ip": "10.0.1.15",
                "destination_ip": "185.220.101.99",
                "destination_port": 4444,
                "protocol": "TCP",
                "bytes_in": 300,
                "bytes_out": 250_000,
            },
            ts=2000.0,
        )
        self.assertIsNotNone(alert)
        self.assertEqual(alert["source_ip"], "10.0.1.15")
        self.assertEqual(alert["destination_ip"], "185.220.101.99")
        self.assertEqual(alert["destination_port"], 4444)
        self.assertEqual(alert["protocol"], "TCP")
        self.assertGreaterEqual(alert["connection_frequency"], 1)
        self.assertEqual(alert["severity"], "CRITICAL")
        self.assertGreaterEqual(alert["confidence"], 90)
        self.assertEqual(alert["mitre_technique_id"], "T1041")
        self.assertTrue(bool(alert["reason"]))
        self.assertTrue(bool(alert["recommended_action"]))

    def test_3_repeated_connections_and_beaconing_intervals_detected(self):
        detector = OutboundExfilDetector(
            SlidingWindowStore(),
            repeat_conn_threshold=15,
            beacon_min_samples=5,
            beacon_max_cv=0.25,
            window_sec=300,
        )
        alert = None
        for idx in range(5):
            alert = detector.evaluate(
                {
                    "id": f"beacon-{idx}",
                    "source_ip": "10.0.2.30",
                    "destination_ip": "185.220.101.77",
                    "destination_port": 8080,
                    "protocol": "TCP",
                    "bytes_in": 600,
                    "bytes_out": 400,
                },
                ts=3000.0 + idx * 30.0,
            )
        self.assertIsNotNone(alert)
        self.assertEqual(alert["mitre_technique_id"], "T1071")
        self.assertEqual(alert["connection_frequency"], 5)
        self.assertIn("beaconing_cadence", alert["reason"])

    def test_4_reputation_intelligence_triggers_alert(self):
        detector = OutboundExfilDetector(SlidingWindowStore())
        alert = detector.evaluate(
            {
                "id": "rep-1",
                "source_ip": "10.0.3.10",
                "destination_ip": "45.33.32.156",
                "destination_port": 443,
                "protocol": "TCP",
                "bytes_in": 1200,
                "bytes_out": 800,
                "reputation": {"verdict": "malicious", "risk_score": 92},
            },
            ts=4000.0,
        )
        self.assertIsNotNone(alert)
        self.assertIn("threat_intel_reputation_match", alert["reason"])

    def test_5_stream_worker_end_to_end_processes_outbound_exfil_to_alerts(self):
        bus = TelemetryStreamBus(redis_url="")
        mock_sb = MagicMock()
        mock_sb.from_.return_value.select.return_value.order.return_value.limit.return_value.execute.return_value.data = []
        mock_sb.from_.return_value.select.return_value.eq.return_value.order.return_value.limit.return_value.execute.return_value.data = []
        mock_sb.from_.return_value.select.return_value.eq.return_value.gt.return_value.execute.return_value.data = []
        mock_sb.from_.return_value.upsert.return_value.execute.return_value.data = []

        worker = StreamTelemetryWorker(stream_bus=bus, supabase_client=mock_sb)
        bus.publish_batch(
            [
                {
                    "target_table": "network_events",
                    "data": {
                        "id": "out-ev-1",
                        "owner_id": "tenant-out",
                        "source": "suricata-eve",
                        "event_type": "flow",
                        "timestamp": "2026-12-26T12:30:00Z",
                        "source_ip": "10.0.1.15",
                        "destination_ip": "185.220.101.99",
                        "destination_port": 4444,
                        "protocol": "TCP",
                        "bytes_in": 200,
                        "bytes_out": 200_000,
                    },
                }
            ]
        )
        summary = worker.process_once(count=10)
        self.assertEqual(summary["acked"], 1)
        self.assertGreaterEqual(summary["alerts_generated"], 1)


if __name__ == "__main__":
    unittest.main()

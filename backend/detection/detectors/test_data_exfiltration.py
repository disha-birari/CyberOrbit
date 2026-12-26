import unittest
from unittest.mock import MagicMock

from backend.collector.stream_bus import TelemetryStreamBus
from backend.collector.stream_worker import StreamTelemetryWorker
from backend.detection.detectors.data_exfiltration import DataExfiltrationDetector
from backend.detection.detectors.window_store import SlidingWindowStore


def _baseline_events():
    return [
        {
            "source_ip": "10.0.1.20",
            "destination_ip": "93.184.216.34",
            "protocol": "TCP",
            "bytes_in": 15000,
            "bytes_out": 2000 + i * 100,
            "duration": 1.5,
            "timestamp": f"2026-12-26T{9 + (i % 4):02d}:15:00Z",
        }
        for i in range(6)
    ]


class TestDataExfiltrationIndicators(unittest.TestCase):
    def test_1_normal_traffic_and_single_indicator_do_not_alert(self):
        detector = DataExfiltrationDetector(SlidingWindowStore())
        detector.seed_baseline(_baseline_events())

        # Normal traffic to known external IP during business hours
        self.assertIsNone(
            detector.evaluate(
                {
                    "id": "norm-1",
                    "source_ip": "10.0.1.20",
                    "destination_ip": "93.184.216.34",
                    "protocol": "TCP",
                    "bytes_in": 20000,
                    "bytes_out": 2200,
                    "duration": 1.2,
                    "timestamp": "2026-12-26T10:30:00Z",
                },
                ts=1000.0,
            )
        )

        # Single indicator only (large volume to *known* destination with balanced ratio) -> no alert
        self.assertIsNone(
            detector.evaluate(
                {
                    "id": "single-1",
                    "source_ip": "10.0.1.20",
                    "destination_ip": "93.184.216.34",
                    "protocol": "TCP",
                    "bytes_in": 150_000,
                    "bytes_out": 120_000,
                    "duration": 5.0,
                    "timestamp": "2026-12-26T10:35:00Z",
                },
                ts=1005.0,
            )
        )

    def test_2_suspicious_indicator_vs_confirmed_exfiltration_t1041(self):
        detector = DataExfiltrationDetector(SlidingWindowStore(), repeat_transfer_threshold=3)
        detector.seed_baseline(_baseline_events())

        # 2 indicators (Z-score volume + unfamiliar destination, balanced ratio) -> SUSPICIOUS_EXFILTRATION_INDICATOR
        suspicious = detector.evaluate(
            {
                "id": "susp-1",
                "source_ip": "10.0.1.20",
                "destination_ip": "185.220.101.55",
                "protocol": "TCP",
                "bytes_in": 15_000,
                "bytes_out": 26_000,
                "duration": 3.5,
                "timestamp": "2026-12-26T10:40:00Z",
            },
            ts=2000.0,
        )
        self.assertIsNotNone(suspicious)
        self.assertEqual(suspicious["classification"], "SUSPICIOUS_EXFILTRATION_INDICATOR")
        self.assertEqual(suspicious["mitre_technique_id"], "T1041")
        self.assertEqual(suspicious["bytes_transferred"], 26_000)
        self.assertEqual(suspicious["transfer_duration"], 3.5)

        # Repeated off-hours large transfers -> CONFIRMED_DATA_EXFILTRATION
        confirmed = None
        for idx in range(3):
            confirmed = detector.evaluate(
                {
                    "id": f"conf-{idx}",
                    "source_ip": "10.0.1.20",
                    "destination_ip": "45.33.32.199",
                    "protocol": "TCP",
                    "bytes_in": 800,
                    "bytes_out": 500_000,
                    "duration": 12.0,
                    "timestamp": "2026-12-26T02:15:00Z",
                },
                ts=2100.0 + idx * 10,
            )
        self.assertIsNotNone(confirmed)
        self.assertEqual(confirmed["classification"], "CONFIRMED_DATA_EXFILTRATION")
        self.assertEqual(confirmed["mitre_technique_id"], "T1041")
        self.assertIn(confirmed["severity"], {"HIGH", "CRITICAL"})
        self.assertGreaterEqual(confirmed["exfiltration_risk_score"], 80)
        self.assertTrue(bool(confirmed["recommended_action"]))

    def test_3_dns_based_data_exfiltration_maps_to_t1048(self):
        detector = DataExfiltrationDetector(SlidingWindowStore())
        alert = detector.evaluate(
            {
                "id": "dns-exfil-1",
                "source_ip": "10.0.1.25",
                "destination_ip": "8.8.8.8",
                "protocol": "DNS",
                "dns_query": "7365637265742d646174612d6368756e6b2d3031.exfil.example",
                "bytes_in": 120,
                "bytes_out": 28_000,
                "duration": 2.0,
                "timestamp": "2026-12-26T11:00:00Z",
            },
            ts=3000.0,
        )
        self.assertIsNotNone(alert)
        self.assertEqual(alert["mitre_technique_id"], "T1048")
        self.assertEqual(alert["protocol"], "DNS")
        self.assertIn("dns_data_exfiltration_indicator", alert["reason"])

    def test_4_stream_worker_end_to_end_processes_data_exfiltration_to_alerts(self):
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
                        "id": "dex-ev-1",
                        "owner_id": "tenant-dex",
                        "source": "suricata-eve",
                        "event_type": "flow",
                        "timestamp": "2026-12-26T03:00:00Z",
                        "source_ip": "10.0.1.20",
                        "destination_ip": "185.220.101.55",
                        "destination_port": 443,
                        "protocol": "TCP",
                        "bytes_in": 400,
                        "bytes_out": 400_000,
                        "duration": 8.0,
                    },
                }
            ]
        )
        summary = worker.process_once(count=10)
        self.assertEqual(summary["acked"], 1)
        self.assertGreaterEqual(summary["alerts_generated"], 1)


if __name__ == "__main__":
    unittest.main()

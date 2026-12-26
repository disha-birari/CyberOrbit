import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

from backend.collector.stream_bus import TelemetryStreamBus
from backend.collector.stream_worker import StreamTelemetryWorker
from backend.detection.detectors.network_anomaly import NetworkAnomalyDetector


def _make_baseline(count: int = 12, owner_id: str = "tenant-1"):
    base = datetime(2026, 12, 26, 10, 0, 0, tzinfo=timezone.utc)
    events = []
    for i in range(count):
        events.append(
            {
                "id": f"ev-base-{i}",
                "owner_id": owner_id,
                "timestamp": (base + timedelta(seconds=i * 2)).isoformat(),
                "source_ip": "10.0.1.10",
                "destination_ip": "10.0.2.20",
                "source_port": 40000 + i,
                "destination_port": 443,
                "protocol": "TCP",
                "bytes_in": 1200 + (i % 3) * 100,
                "bytes_out": 800 + (i % 4) * 80,
                "packets_in": 8,
                "packets_out": 6,
                "duration": 1.0,
            }
        )
    return events


class TestNetworkAnomalyDetector(unittest.TestCase):
    REQUIRED_ALERT_KEYS = {
        "threat",
        "source_ip",
        "destination_ip",
        "protocol",
        "timestamp",
        "severity",
        "confidence",
        "anomaly_score",
        "reason",
        "recommended_action",
    }

    def test_1_normal_network_traffic_produces_no_alerts(self):
        detector = NetworkAnomalyDetector(min_baseline=10)
        for ev in _make_baseline(15):
            res = detector.evaluate(ev)
            self.assertIsNone(res)

    def test_2_sudden_traffic_spike_triggers_alert_with_all_fields(self):
        detector = NetworkAnomalyDetector(min_baseline=10)
        detector.seed_baseline(_make_baseline(12))

        spike_event = {
            "owner_id": "tenant-1",
            "timestamp": "2026-12-26T10:01:00Z",
            "source_ip": "10.0.1.10",
            "destination_ip": "10.0.2.20",
            "protocol": "TCP",
            "bytes_in": 1500,
            "bytes_out": 3_500_000,
            "packets_in": 10,
            "packets_out": 20,
            "duration": 2.0,
        }
        alert = detector.evaluate(spike_event)
        self.assertIsNotNone(alert)
        for key in self.REQUIRED_ALERT_KEYS:
            self.assertIn(key, alert)
            self.assertTrue(bool(alert[key]))
        self.assertGreaterEqual(alert["anomaly_score"], 0.65)
        self.assertGreaterEqual(alert["confidence"], 65)
        self.assertEqual(alert["source_ip"], "10.0.1.10")
        self.assertEqual(alert["destination_ip"], "10.0.2.20")
        self.assertEqual(alert["protocol"], "TCP")

    def test_3_abnormal_packet_rate_triggers_alert(self):
        detector = NetworkAnomalyDetector(min_baseline=10)
        detector.seed_baseline(_make_baseline(12))

        pps_burst = {
            "owner_id": "tenant-1",
            "timestamp": "2026-12-26T10:02:00Z",
            "source_ip": "10.0.1.10",
            "destination_ip": "10.0.2.20",
            "protocol": "UDP",
            "bytes_in": 2000,
            "bytes_out": 2500,
            "packets_in": 1500,
            "packets_out": 1500,
            "duration": 0.5,
        }
        alert = detector.evaluate(pps_burst)
        self.assertIsNotNone(alert)
        self.assertIn("Packet rate", alert["reason"])

    def test_4_unusual_protocol_activity_triggers_alert(self):
        detector = NetworkAnomalyDetector(min_baseline=10)
        detector.seed_baseline(_make_baseline(15))

        rare_proto = {
            "owner_id": "tenant-1",
            "timestamp": "2026-12-26T10:03:00Z",
            "source_ip": "10.0.1.10",
            "destination_ip": "10.0.2.20",
            "protocol": "GRE",
            "bytes_in": 1000,
            "bytes_out": 900,
            "packets_in": 8,
            "packets_out": 6,
            "duration": 1.0,
        }
        alert = detector.evaluate(rare_proto)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["protocol"], "GRE")
        self.assertIn("Unusual protocol GRE", alert["reason"])

    def test_5_repeated_communication_from_unexpected_source_triggers_alert(self):
        detector = NetworkAnomalyDetector(min_baseline=10, unexpected_pair_repeat=4)
        detector.seed_baseline(_make_baseline(12))

        alert = None
        for i in range(4):
            ev = {
                "owner_id": "tenant-1",
                "timestamp": f"2026-12-26T10:04:0{i}Z",
                "source_ip": "198.51.100.88",
                "destination_ip": "10.0.2.20",
                "protocol": "TCP",
                "bytes_in": 1100,
                "bytes_out": 900,
                "packets_in": 7,
                "packets_out": 5,
                "duration": 1.0,
            }
            alert = detector.evaluate(ev)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["source_ip"], "198.51.100.88")
        self.assertIn("unexpected source", alert["reason"])

    def test_6_missing_or_incomplete_network_data_handled_safely(self):
        detector = NetworkAnomalyDetector(min_baseline=5)
        self.assertIsNone(detector.evaluate({}))
        self.assertIsNone(
            detector.evaluate(
                {
                    "bytes_in": None,
                    "bytes_out": "not-a-number",
                    "packets_in": float("nan"),
                    "duration": 0,
                    "protocol": None,
                    "source_ip": None,
                    "destination_ip": "",
                }
            )
        )

    def test_7_stream_worker_end_to_end_processes_network_anomaly_into_alerts(self):
        bus = TelemetryStreamBus(redis_url="")
        mock_sb = MagicMock()
        mock_sb.from_.return_value.select.return_value.order.return_value.limit.return_value.execute.return_value.data = []
        mock_sb.from_.return_value.select.return_value.eq.return_value.order.return_value.limit.return_value.execute.return_value.data = []
        mock_sb.from_.return_value.select.return_value.eq.return_value.gt.return_value.execute.return_value.data = []
        mock_sb.from_.return_value.upsert.return_value.execute.return_value.data = []

        worker = StreamTelemetryWorker(stream_bus=bus, supabase_client=mock_sb)
        worker.network_anomaly_detector.seed_baseline(_make_baseline(12))

        bus.publish_batch(
            [
                {
                    "target_table": "network_events",
                    "data": {
                        "id": "ev-anom-1",
                        "owner_id": "tenant-1",
                        "source": "suricata-eve",
                        "event_type": "flow",
                        "timestamp": "2026-12-26T10:05:00Z",
                        "source_ip": "10.0.1.10",
                        "destination_ip": "10.0.2.20",
                        "protocol": "GRE",
                        "bytes_in": 1200,
                        "bytes_out": 2_000_000,
                        "packets_in": 10,
                        "packets_out": 25,
                        "duration": 1.0,
                    },
                }
            ]
        )

        summary = worker.process_once(count=10)
        self.assertEqual(summary["acked"], 1)
        self.assertGreaterEqual(summary["alerts_generated"], 1)


if __name__ == "__main__":
    unittest.main()

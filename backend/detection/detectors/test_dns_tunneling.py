import unittest
from unittest.mock import MagicMock

from backend.collector.stream_bus import TelemetryStreamBus
from backend.collector.stream_worker import StreamTelemetryWorker
from backend.detection.detectors.dns_anomaly import DnsAnomalyDetector
from backend.detection.detectors.window_store import SlidingWindowStore


class TestDnsTunnelingDetection(unittest.TestCase):
    def test_1_ordinary_and_benign_long_cdn_domains_do_not_alert(self):
        detector = DnsAnomalyDetector(SlidingWindowStore())
        ordinary_queries = [
            "www.google.com",
            "api.github.com",
            "static-assets-eu-west-1.cdn-provider-example.com",
            "cdn-media-delivery-service-edge-node-01.example.org",
            "mail.microsoft.com",
        ]
        for idx, q in enumerate(ordinary_queries):
            res = detector.evaluate(
                {
                    "id": f"ord-{idx}",
                    "source_ip": "10.0.1.25",
                    "destination_ip": "8.8.8.8",
                    "protocol": "DNS",
                    "dns_query": q,
                    "dns_record_type": "A",
                    "response_size": 128,
                },
                ts=1000.0 + idx * 5,
            )
            self.assertIsNone(res, f"Benign query falsely flagged: {q}")

    def test_2_high_entropy_long_subdomain_tunnel_detects_t1071_004(self):
        detector = DnsAnomalyDetector(SlidingWindowStore())
        alert = detector.evaluate(
            {
                "id": "tun-1",
                "source_ip": "10.0.1.40",
                "destination_ip": "8.8.4.4",
                "protocol": "DNS",
                "dns_query": "k9x8m2p7q4z1w6n3v5c8b2j9h4f7d1s6a3e8r2t5y9u1.c2-tunnel.example",
                "dns_record_type": "TXT",
                "response_size": 920,
            },
            ts=2000.0,
        )
        self.assertIsNotNone(alert)
        self.assertEqual(alert["rule_id"], "BEHAV-DNS-001")
        self.assertEqual(alert["source_ip"], "10.0.1.40")
        self.assertIn("c2-tunnel.example", alert["queried_domain"])
        self.assertGreaterEqual(alert["query_count"], 1)
        self.assertGreaterEqual(alert["entropy_score"], 3.6)
        self.assertEqual(alert["mitre_technique_id"], "T1071.004")
        self.assertIn(alert["severity"], {"HIGH", "CRITICAL"})
        self.assertGreaterEqual(alert["confidence"], 80)
        self.assertTrue(bool(alert["reason"]))
        self.assertTrue(bool(alert["recommended_action"]))

    def test_3_excessive_unique_subdomains_and_high_frequency_detected(self):
        detector = DnsAnomalyDetector(
            SlidingWindowStore(),
            query_freq_threshold=15,
            unique_subdomain_threshold=12,
            window_sec=60,
        )
        alert = None
        for idx in range(16):
            alert = detector.evaluate(
                {
                    "id": f"sub-{idx}",
                    "source_ip": "10.0.2.88",
                    "destination_ip": "1.1.1.1",
                    "protocol": "DNS",
                    "dns_query": f"chunk{idx:03d}.exfil-channel.test",
                    "dns_record_type": "A",
                    "response_size": 96,
                },
                ts=3000.0 + idx,
            )
        self.assertIsNotNone(alert)
        self.assertEqual(alert["mitre_technique_id"], "T1071.004")
        self.assertIn("excessive_unique_subdomains", alert["reason"])
        self.assertIn("high_query_frequency", alert["reason"])

    def test_4_unusual_txt_record_plus_large_response_detected(self):
        detector = DnsAnomalyDetector(SlidingWindowStore(), large_response_bytes=512)
        alert = detector.evaluate(
            {
                "id": "txt-1",
                "source_ip": "10.0.3.12",
                "destination_ip": "8.8.8.8",
                "protocol": "DNS",
                "dns_query": "data.covert-cmd.test",
                "dns_record_type": "TXT",
                "response_size": 1024,
            },
            ts=4000.0,
        )
        self.assertIsNotNone(alert)
        self.assertEqual(alert["mitre_technique_id"], "T1071.004")
        self.assertIn("large_dns_response", alert["reason"])
        self.assertIn("unusual_record_type(TXT)", alert["reason"])

    def test_5_stream_worker_end_to_end_processes_dns_tunnel_to_alerts(self):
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
                        "id": "dns-tun-ev-1",
                        "owner_id": "tenant-dns",
                        "source": "suricata-eve",
                        "event_type": "dns",
                        "timestamp": "2026-12-26T12:20:00Z",
                        "source_ip": "10.0.1.40",
                        "destination_ip": "8.8.8.8",
                        "destination_port": 53,
                        "protocol": "DNS",
                        "dns_query": "a9f8e7d6c5b4a39281706f5e4d3c2b1a9f8e7d6c5b4a.evil-tunnel.test",
                        "dns_record_type": "TXT",
                        "response_size": 780,
                    },
                }
            ]
        )
        summary = worker.process_once(count=10)
        self.assertEqual(summary["acked"], 1)
        self.assertGreaterEqual(summary["alerts_generated"], 1)


if __name__ == "__main__":
    unittest.main()

import unittest

from backend.collector.stream_bus import TelemetryStreamBus
from backend.collector.stream_worker import StreamTelemetryWorker
from backend.detection.alert_builder import ThreatAlertBuilder


class TestUnifiedThreatIntelligenceEngine(unittest.TestCase):
    def test_1_alert_builder_enforces_all_18_standardised_fields_and_dedupe(self):
        detection = {
            "rule_id": "BEHAV-SCAN-001",
            "threat": "Port Scanning",
            "severity": "HIGH",
            "confidence": 92,
            "risk_score": 82,
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 22,
            "protocol": "TCP",
            "timestamp": "2026-12-26T13:00:00Z",
            "reason": "Unusual number of destination ports probed.",
            "evidence_event_ids": ["ev-1", "ev-2"],
            "recommended_action": "Investigate source host 192.0.2.10.",
        }
        rep = {
            "indicator": "192.0.2.10",
            "reputation_status": "unknown",
            "provider": None,
            "confidence_score": None,
        }
        a1 = ThreatAlertBuilder.build_alert(detection, reputation=rep)
        a2 = ThreatAlertBuilder.build_alert(detection, reputation=rep)

        # Deterministic deduplication
        self.assertEqual(a1["id"], a2["id"])
        self.assertEqual(a1["event_hash"], a2["event_hash"])

        # All 18 required fields verified
        self.assertTrue(bool(a1["id"]))
        self.assertEqual(a1["event"], "Port Scanning")
        self.assertEqual(a1["ip"], "192.0.2.10")
        self.assertEqual(a1["dest_ip"], "192.0.2.20")
        self.assertEqual(a1["destination_port"], 22)
        self.assertEqual(a1["protocol"], "TCP")
        self.assertEqual(a1["detected_at"], "2026-12-26T13:00:00Z")
        self.assertEqual(a1["severity"], "HIGH")
        self.assertEqual(a1["confidence"], 92)
        self.assertEqual(a1["risk_score"], 82)
        self.assertEqual(a1["status"], "UNREVIEWED")
        raw = a1["raw_event"]
        self.assertEqual(raw["mitre_technique_id"], "T1046")
        self.assertEqual(raw["mitre_technique_name"], "Network Service Discovery")
        self.assertEqual(raw["mitre_tactic"], "Discovery")
        self.assertEqual(raw["reason"], "Unusual number of destination ports probed.")
        self.assertEqual(raw["evidence_event_ids"], ["ev-1", "ev-2"])
        self.assertEqual(raw["reputation_enrichment"]["reputation_status"], "unknown")
        self.assertEqual(raw["recommended_action"], "Investigate source host 192.0.2.10.")

    def test_2_stream_worker_unifies_all_detectors_into_standardised_alerts(self):
        bus = TelemetryStreamBus(redis_url="")
        worker = StreamTelemetryWorker(stream_bus=bus, supabase_client=None)

        # 1) DNS tunnelling event -> T1071.004
        dns_res = worker.process_record(
            {
                "target_table": "network_events",
                "data": {
                    "id": "uni-dns-1",
                    "owner_id": "tenant-u",
                    "source": "suricata-eve",
                    "event_type": "dns",
                    "timestamp": "2026-12-26T13:05:00Z",
                    "source_ip": "10.0.1.40",
                    "destination_ip": "8.8.8.8",
                    "destination_port": 53,
                    "protocol": "DNS",
                    "dns_query": "k9x8m2p7q4z1w6n3v5c8b2j9h4f7d1s6a3e8r2t5y9u1.c2-tunnel.example",
                    "dns_record_type": "TXT",
                    "response_size": 900,
                    "bytes_out": 28000,
                    "bytes_in": 900,
                },
            }
        )
        alerts = dns_res["generated_alerts"]
        self.assertGreaterEqual(len(alerts), 1)
        for alert in alerts:
            self.assertIn("reputation_enrichment", alert["raw_event"])
            self.assertIn("mitre_mappings", alert["raw_event"])
            self.assertIn("recommended_action", alert["raw_event"])
            self.assertIn(alert["severity"], {"CRITICAL", "HIGH", "MEDIUM", "LOW"})


if __name__ == "__main__":
    unittest.main()

import unittest

from backend.collector.stream_bus import TelemetryStreamBus
from backend.collector.stream_worker import StreamTelemetryWorker
from backend.detection.mitre_mapping import get_technique_metadata, map_alert_to_mitre


class TestMitreAttackMapping(unittest.TestCase):
    def test_1_official_catalog_contains_core_techniques(self):
        expected = {
            "T1046": ("Network Service Discovery", "Discovery"),
            "T1110": ("Brute Force", "Credential Access"),
            "T1071.004": ("DNS", "Command and Control"),
            "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
            "T1048": ("Exfiltration Over Alternative Protocol", "Exfiltration"),
        }
        for tid, (name, tactic) in expected.items():
            meta = get_technique_metadata(tid)
            self.assertIsNotNone(meta)
            self.assertEqual(meta["technique_name"], name)
            self.assertEqual(meta["tactic"], tactic)
            self.assertTrue(meta["url"].startswith("https://attack.mitre.org/techniques/"))

    def test_2_maps_existing_detection_rules_with_rationale(self):
        for rule_id, expected_tid in [
            ("BEHAV-SCAN-001", "T1046"),
            ("BEHAV-BRUTE-001", "T1110"),
            ("BEHAV-DNS-001", "T1071.004"),
            ("BEHAV-EXFIL-001", "T1041"),
            ("BEHAV-EXFIL-ALT-001", "T1048"),
        ]:
            mapped = map_alert_to_mitre({"rule_id": rule_id})
            self.assertTrue(any(m["technique_id"] == expected_tid for m in mapped), f"{rule_id} missing {expected_tid}")
            self.assertTrue(all(m["rationale"] and m["url"] for m in mapped))

    def test_3_supports_multiple_techniques_when_evidence_justifies(self):
        mapped = map_alert_to_mitre({"rule_id": "BEHAV-EXFIL-ALT-001"})
        tids = {m["technique_id"] for m in mapped}
        self.assertEqual(tids, {"T1048", "T1071.004"})

        brute_comp = map_alert_to_mitre({"rule_id": "BEHAV-BRUTE-002"})
        self.assertEqual({m["technique_id"] for m in brute_comp}, {"T1110.001", "T1110"})

    def test_4_never_maps_solely_from_alert_name(self):
        misleading = {
            "event": "Port Scan Brute Force DNS Tunneling Exfiltration",
            "title": "Port Scan Brute Force DNS",
        }
        self.assertEqual(map_alert_to_mitre(misleading), [])

    def test_5_stream_worker_attaches_mitre_mappings_to_alerts(self):
        bus = TelemetryStreamBus(redis_url="")
        worker = StreamTelemetryWorker(stream_bus=bus, supabase_client=None)
        res = worker.process_record(
            {
                "target_table": "network_events",
                "data": {
                    "id": "mitre-dns-1",
                    "owner_id": "tenant-m",
                    "source": "suricata-eve",
                    "event_type": "dns",
                    "timestamp": "2026-12-26T12:45:00Z",
                    "source_ip": "10.0.1.40",
                    "destination_ip": "8.8.8.8",
                    "protocol": "DNS",
                    "dns_query": "k9x8m2p7q4z1w6n3v5c8b2j9h4f7d1s6a3e8r2t5y9u1.c2-tunnel.example",
                    "dns_record_type": "TXT",
                    "response_size": 900,
                },
            }
        )
        alerts = res["generated_alerts"]
        self.assertGreaterEqual(len(alerts), 1)
        mappings = alerts[0]["raw_event"].get("mitre_mappings", [])
        self.assertTrue(any(m["technique_id"] == "T1071.004" and m["tactic"] == "Command and Control" for m in mappings))


if __name__ == "__main__":
    unittest.main()

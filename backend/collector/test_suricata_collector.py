import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend.collector.suricata_collector import SuricataCollector


class TestCyberOrbitSuricataCollector(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.eve_path = Path(self.temp_dir.name) / "eve.json"
        # Initialize collector in DRY-RUN mode without remote Supabase network calls
        with patch.dict(
            "os.environ",
            {
                "SUPABASE_URL": "",
                "VITE_SUPABASE_URL": "",
                "SUPABASE_SERVICE_ROLE_KEY": "",
                "SUPABASE_KEY": "",
                "VITE_SUPABASE_ANON_KEY": "",
                "VITE_SUPABASE_PUBLISHABLE_KEY": "",
            },
        ):
            self.collector = SuricataCollector(log_path=self.eve_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_timestamp_and_non_neg_int_validation(self):
        self.assertEqual(
            SuricataCollector.normalize_timestamp("2026-10-30T12:00:05.123456+0000"),
            "2026-10-30T12:00:05.123456Z",
        )
        self.assertIsNone(SuricataCollector.normalize_timestamp("not-a-timestamp"))
        self.assertIsNone(SuricataCollector.normalize_timestamp(None))

        self.assertEqual(SuricataCollector.safe_non_neg_int(42), 42)
        self.assertEqual(SuricataCollector.safe_non_neg_int("15"), 15)
        self.assertEqual(SuricataCollector.safe_non_neg_int(-10), 0)
        self.assertEqual(SuricataCollector.safe_non_neg_int("bad"), 0)

    def test_stats_uses_interval_deltas_and_handles_counter_resets(self):
        # Interval 1: uptime 10s, 1,250,000 bytes (10,000,000 bits -> 1.0 Mbps), 1000 pkts (100 pps)
        stat1 = {
            "timestamp": "2026-10-30T12:00:10+0000",
            "event_type": "stats",
            "stats": {
                "uptime": 10,
                "decoder": {"bytes": 1_250_000, "pkts": 1000},
                "flow": {"active": 8},
                "detect": {"alert": 1},
            },
        }
        res1 = self.collector.normalize_event(stat1)
        self.assertIsNotNone(res1)
        self.assertEqual(res1["target_table"], "traffic_metrics")
        rec1 = res1["data"]
        self.assertEqual(rec1["timestamp"], "2026-10-30T12:00:10Z")
        self.assertAlmostEqual(rec1["throughput_mbps"], 1.0, places=3)
        self.assertAlmostEqual(rec1["packets_per_second"], 100.0, places=2)
        self.assertEqual(rec1["inbound_bytes"], 1_250_000)
        self.assertEqual(rec1["inbound_packets"], 1000)
        self.assertEqual(rec1["active_connections"], 8)
        self.assertEqual(rec1["threat_count"], 1)

        # Interval 2: uptime 20s (+10s), cumulative bytes 3,750,000 (delta 2,500,000 -> 2.0 Mbps),
        # cumulative pkts 3000 (delta 2000 -> 200 pps), cumulative alerts 1 (delta 0)
        stat2 = {
            "timestamp": "2026-10-30T12:00:20+0000",
            "event_type": "stats",
            "stats": {
                "uptime": 20,
                "decoder": {"bytes": 3_750_000, "pkts": 3000},
                "flow": {"active": 12},
                "detect": {"alert": 1},
            },
        }
        res2 = self.collector.normalize_event(stat2)
        self.assertIsNotNone(res2)
        self.assertEqual(res2["target_table"], "traffic_metrics")
        rec2 = res2["data"]
        self.assertAlmostEqual(rec2["throughput_mbps"], 2.0, places=3)
        self.assertAlmostEqual(rec2["packets_per_second"], 200.0, places=2)
        self.assertEqual(rec2["inbound_bytes"], 2_500_000)
        self.assertEqual(rec2["inbound_packets"], 2000)
        self.assertEqual(rec2["threat_count"], 0)

        # Interval 3: Suricata restarted (uptime reset to 5s, bytes reset to 625,000 -> 1.0 Mbps)
        stat_reset = {
            "timestamp": "2026-10-30T12:01:00+0000",
            "event_type": "stats",
            "stats": {
                "uptime": 5,
                "decoder": {"bytes": 625_000, "pkts": 500},
                "flow": {"active": 3},
                "detect": {"alert": 2},
            },
        }
        res3 = self.collector.normalize_event(stat_reset)
        self.assertIsNotNone(res3)
        self.assertEqual(res3["target_table"], "traffic_metrics")
        rec3 = res3["data"]
        self.assertAlmostEqual(rec3["throughput_mbps"], 1.0, places=3)
        self.assertAlmostEqual(rec3["packets_per_second"], 100.0, places=2)
        self.assertEqual(rec3["inbound_packets"], 500)
        self.assertEqual(rec3["threat_count"], 2)

    def test_flow_and_alert_normalization_match_supabase_schema(self):
        flow_ev = {
            "timestamp": "2026-10-30T12:05:00+0000",
            "event_type": "flow",
            "src_ip": "10.0.0.50",
            "src_port": 50500,
            "dest_ip": "93.184.216.34",
            "dest_port": 443,
            "proto": "TCP",
            "app_proto": "tls",
            "flow": {
                "pkts_toserver": 14,
                "pkts_toclient": 11,
                "bytes_toserver": 1400,
                "bytes_toclient": 5200,
                "age": 3,
            },
        }
        res_flow = self.collector.normalize_event(flow_ev)
        self.assertIsNotNone(res_flow)
        self.assertEqual(res_flow["target_table"], "network_events")
        flow_rec = res_flow["data"]
        self.assertEqual(flow_rec["timestamp"], "2026-10-30T12:05:00Z")
        self.assertEqual(flow_rec["packets_in"], 14)
        self.assertEqual(flow_rec["packets_out"], 11)
        self.assertEqual(flow_rec["bytes_in"], 1400)
        self.assertEqual(flow_rec["bytes_out"], 5200)

        alert_ev = {
            "timestamp": "2026-10-30T12:05:05+0000",
            "event_type": "alert",
            "src_ip": "203.0.113.19",
            "src_port": 44444,
            "dest_ip": "10.0.0.10",
            "dest_port": 22,
            "proto": "TCP",
            "alert": {
                "signature": "ET SCAN Potential SSH Scan",
                "severity": 1,
                "category": "Attempted Information Leak",
                "signature_id": 2001219,
            },
        }
        res_alert = self.collector.normalize_event(alert_ev)
        self.assertIsNotNone(res_alert)
        self.assertEqual(res_alert["target_table"], "alerts")
        alert_rec = res_alert["data"]
        self.assertEqual(alert_rec["ip"], "203.0.113.19")
        self.assertEqual(alert_rec["dest_ip"], "10.0.0.10")
        self.assertEqual(alert_rec["timestamp"], "2026-10-30T12:05:05Z")
        self.assertEqual(alert_rec["detected_at"], "2026-10-30T12:05:05Z")
        self.assertEqual(alert_rec["severity"], "CRITICAL")
        self.assertEqual(alert_rec["rule_id"], "SID-2001219")
        self.assertEqual(alert_rec["rule_name"], "ET SCAN Potential SSH Scan")
        self.assertEqual(alert_rec["source_port"], 44444)
        self.assertEqual(alert_rec["destination_port"], 22)
        self.assertEqual(alert_rec["protocol"], "TCP")
        self.assertEqual(alert_rec["source"], "suricata")
        self.assertIsInstance(alert_rec["raw_event"], dict)
        self.assertNotIn("source_ip", alert_rec)

    def test_malformed_and_duplicate_eve_lines_handled_idempotently(self):
        valid_line = json.dumps(
            {
                "timestamp": "2026-10-30T12:10:00+0000",
                "event_type": "flow",
                "src_ip": "192.168.1.5",
                "dest_ip": "8.8.8.8",
                "flow": {
                    "pkts_toserver": 4,
                    "pkts_toclient": 4,
                    "bytes_toserver": 320,
                    "bytes_toclient": 640,
                },
            }
        )
        malformed_ts_line = json.dumps(
            {
                "timestamp": "not-valid-iso",
                "event_type": "flow",
                "src_ip": "192.168.1.5",
                "dest_ip": "8.8.8.8",
            }
        )
        # Same timestamp + 5-tuple + event_type yields identical deterministic UUID
        self.assertEqual(
            SuricataCollector.generate_event_id(json.loads(valid_line)),
            SuricataCollector.generate_event_id(json.loads(valid_line)),
        )
        # Different tenant owner_ids produce distinct UUIDs for identical raw events
        self.assertNotEqual(
            SuricataCollector.generate_event_id(json.loads(valid_line), owner_id="user-a"),
            SuricataCollector.generate_event_id(json.loads(valid_line), owner_id="user-b"),
        )

        self.eve_path.write_text(
            f"{{corrupt json\n{malformed_ts_line}\n{valid_line}\n{valid_line}\n",
            encoding="utf-8",
        )

        self.assertIsNone(self.collector.normalize_event(json.loads(malformed_ts_line)))

        summary = self.collector.run_once()
        self.assertEqual(summary["total_lines"], 4)
        self.assertEqual(summary["malformed"], 1)
        self.assertEqual(summary["skipped_duplicates"], 1)
        self.assertEqual(summary["ingested"], 1)

    def test_collectors_cap_seen_event_ids_cache(self):
        from backend.collector.wazuh_collector import WazuhCollector

        self.assertEqual(self.collector.max_seen_event_ids, 50_000)
        self.collector.max_seen_event_ids = 3
        for i in range(5):
            self.collector._record_seen_event_id(f"sur-{i}")
        self.assertEqual(len(self.collector.seen_event_ids), 3)
        self.assertNotIn("sur-0", self.collector.seen_event_ids)
        self.assertIn("sur-4", self.collector.seen_event_ids)

        wc = WazuhCollector(log_path=str(self.eve_path))
        self.assertEqual(wc.max_seen_event_ids, 50_000)
        wc.max_seen_event_ids = 3
        for i in range(5):
            wc._record_seen_event_id(f"waz-{i}")
        self.assertEqual(len(wc.seen_event_ids), 3)
        self.assertNotIn("waz-0", wc.seen_event_ids)
        self.assertIn("waz-4", wc.seen_event_ids)


if __name__ == "__main__":
    unittest.main()

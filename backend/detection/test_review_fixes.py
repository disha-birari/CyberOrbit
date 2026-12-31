import time
import unittest

from backend.collector.stream_worker import StreamTelemetryWorker
from backend.collector.stream_bus import TelemetryStreamBus
from backend.detection.detectors import BehavioralDetectorSuite
from backend.detection.detectors.bounded import BoundedDict
from backend.detection.rules import DetectionRules
from backend.threat_intel.matcher import InternalDatabaseProvider, ThreatIntelMatcher


class ReviewFixTests(unittest.TestCase):
    def test_bounded_dict_drops_oldest(self):
        d = BoundedDict(2)
        d.setdefault("a", 1)
        d.setdefault("b", 2)
        d.setdefault("a", 9)
        d["c"] = 3
        self.assertEqual(list(d), ["a", "c"])

    def test_unsafe_custom_regex_is_skipped(self):
        rules = DetectionRules()
        loaded = rules.load_custom_rules([
            {"id": "1", "pattern": r"(a+)+$"},
            {"id": "2", "pattern": r"union\s+select"},
        ])
        self.assertEqual(loaded, 1)

    def test_exfil_detectors_raise_one_alert(self):
        hits = [
            {"rule_id": "BEHAV-EXFIL-001", "severity": "HIGH", "confidence": 80},
            {"rule_id": "BEHAV-DEXFIL-001", "severity": "CRITICAL", "confidence": 70},
        ]
        suite = BehavioralDetectorSuite()
        ids = [getattr(suite, n).__class__.__name__ for n in ("outbound_exfil", "data_exfiltration")]
        self.assertEqual(len(ids), 2)
        merged = suite._merge_exfil(hits)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["severity"], "CRITICAL")

    def test_private_indicator_stays_with_its_tenant(self):
        provider = InternalDatabaseProvider()
        provider.local_cache = {
            "203.0.113.9": {"owners": {"tenant-a"}, "type": "IP", "risk_score": 90, "risk_label": "HIGH", "attack": "x"}
        }
        matcher = ThreatIntelMatcher(providers=[provider])
        self.assertTrue(matcher.match_event({"source_ip": "203.0.113.9", "owner_id": "tenant-a"})[0])
        self.assertFalse(matcher.match_event({"source_ip": "203.0.113.9", "owner_id": "tenant-b"})[0])

    def test_worker_runs_port_scan_batch_rule_once(self):
        worker = StreamTelemetryWorker(stream_bus=TelemetryStreamBus(redis_url=""))
        found = []
        for port in range(1, 40):
            event = {"source_ip": "198.51.100.7", "destination_ip": "10.0.0.5", "destination_port": port}
            found += [m for m in worker._aggregate_rule_matches(event) if m["rule_id"] == "RL-2003"]
        self.assertEqual(len(found), 1)

    def test_slow_reputation_lookup_does_not_block(self):
        worker = StreamTelemetryWorker(stream_bus=TelemetryStreamBus(redis_url=""))
        worker.threat_intel.enrich_reputation = lambda *_: time.sleep(1.0) or {"reputation_status": "clean"}
        started = time.time()
        result = worker._reputation_without_blocking("8.8.8.8")
        self.assertLess(time.time() - started, 0.9)
        self.assertTrue(result["pending"])

    def test_tenant_model_registry_isolates_paths(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from backend.ml import registry as reg_mod

        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(reg_mod.settings, "MODEL_DIR", Path(tmp)):
                reg_a = reg_mod.ModelRegistry(tenant_id="tenant-alpha")
                reg_b = reg_mod.ModelRegistry(tenant_id="tenant-beta")
                self.assertNotEqual(reg_a.registry_path, reg_b.registry_path)
                self.assertNotEqual(reg_a.model_dir, reg_b.model_dir)
                self.assertIn("tenants", reg_a.registry_path.parts)
                cand = reg_a.register_shadow(
                    version="2.0.0",
                    metrics_json={"pr_auc": 0.9, "recall": 0.9, "sanity_fp_rate": 0.01},
                )
                self.assertTrue(any(m["id"] == cand["id"] for m in reg_a.list_models()))
                self.assertFalse(any(m["id"] == cand["id"] for m in reg_b.list_models()))

    def test_behavioral_port_scan_suppresses_duplicate_rl2003(self):
        worker = StreamTelemetryWorker(stream_bus=TelemetryStreamBus(redis_url=""))
        worker.behavioral_detectors.evaluate_event = lambda _ev: [
            {
                "rule_id": "BEHAV-PORTSCAN-001",
                "rule_name": "Port Scan Detected",
                "alert_type": "port_scan",
                "severity": "HIGH",
                "confidence": 90,
            }
        ]
        # Pre-populate the sliding window so RL-2003 would otherwise fire on the next event
        emitted = []
        for port in range(1, 25):
            ev = {
                "source_ip": "198.51.100.42",
                "destination_ip": "10.0.0.10",
                "destination_port": port,
                "owner_id": "tenant-a",
            }
            res = worker.process_record({"target_table": "network_events", "data": ev})
            emitted.extend(res.get("generated_alerts", []))
        self.assertFalse(any(a.get("rule_id") == "RL-2003" for a in emitted))


if __name__ == "__main__":
    unittest.main()

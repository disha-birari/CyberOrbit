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


if __name__ == "__main__":
    unittest.main()

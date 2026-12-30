import json
import tempfile
import unittest
from unittest.mock import MagicMock
from pathlib import Path

from backend.collector.ebpf_collector import EbpfTetragonCollector
from backend.collector.stream_bus import TelemetryStreamBus
from backend.collector.stream_worker import StreamTelemetryWorker
from backend.collector.zeek_collector import ZeekCollector
from backend.threat_intel.matcher import InternalDatabaseProvider, ThreatIntelMatcher


class TestEbpfCliAndStreamWorker(unittest.TestCase):
    def test_ebpf_collector_publishes_to_stream_and_worker_evaluates(self):
        bus = TelemetryStreamBus(stream_name="test.ebpf.stream", redis_url="")
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "tetragon.log"
            exec_ev = {
                "time": "2026-10-30T14:00:00Z",
                "node_name": "app-node-01",
                "process_exec": {
                    "process": {
                        "pid": 888,
                        "uid": 0,
                        "binary": "/tmp/miner_bin",
                        "arguments": "--pool stratum+tcp://evil",
                    },
                    "parent": {"binary": "/bin/sh"},
                },
            }
            conn_ev = {
                "time": "2026-10-30T14:00:05Z",
                "node_name": "app-node-01",
                "process_kprobe": {
                    "process": {"pid": 888, "binary": "/tmp/miner_bin"},
                    "args": [
                        {
                            "sock_arg": {
                                "saddr": "10.0.1.5",
                                "sport": 55100,
                                "daddr": "198.51.100.200",
                                "dport": 4444,
                                "protocol": "IPPROTO_TCP",
                            }
                        }
                    ],
                },
            }
            log_path.write_text(
                json.dumps(exec_ev) + "\n" + json.dumps(conn_ev) + "\n",
                encoding="utf-8",
            )

            collector = EbpfTetragonCollector(
                log_path=log_path,
                owner_id="tenant-user-1",
                stream_bus=bus,
            )
            ingest_summary = collector.run_once()
            self.assertEqual(ingest_summary["streamed"], 2)
            self.assertEqual(ingest_summary["alerts"], 1)
            self.assertEqual(ingest_summary["network_events"], 1)

            worker = StreamTelemetryWorker(stream_bus=bus, supabase_client=MagicMock())
            worker_summary = worker.process_once(count=10)
            self.assertEqual(worker_summary["processed"], 2)
            self.assertGreaterEqual(worker_summary["alerts_generated"], 1)
            self.assertGreaterEqual(worker_summary["incidents_correlated"], 1)
            self.assertEqual(worker_summary["acked"], 2)

    def test_zeek_to_worker_threat_intel_and_incident_correlation(self):
        bus = TelemetryStreamBus(stream_name="test.zeek.stream", redis_url="")
        provider = InternalDatabaseProvider()
        provider.supabase_client = None
        provider.local_cache = dict(InternalDatabaseProvider.DEFAULT_SEED_INDICATORS)
        ti_matcher = ThreatIntelMatcher(providers=[provider])

        with tempfile.TemporaryDirectory() as tmpdir:
            conn_log = Path(tmpdir) / "conn.log"
            conn_row = {
                "ts": 1730289600.0,
                "uid": "CZeekTest01",
                "id.orig_h": "198.51.100.99",
                "id.orig_p": 54321,
                "id.resp_h": "10.0.1.25",
                "id.resp_p": 443,
                "proto": "tcp",
                "service": "ssl",
                "orig_bytes": 1200,
                "resp_bytes": 450,
            }
            conn_log.write_text(json.dumps(conn_row) + "\n", encoding="utf-8")

            zeek = ZeekCollector(
                log_dir=Path(tmpdir),
                owner_id="11111111-1111-1111-1111-111111111111",
                stream_bus=bus,
            )
            zeek.supabase_client = None
            events = zeek.run_once()
            self.assertEqual(len(events), 1)

            worker = StreamTelemetryWorker(
                stream_bus=bus,
                threat_intel=ti_matcher,
            )
            summary = worker.process_once(count=10)
            self.assertEqual(summary["processed"], 1)
            self.assertGreaterEqual(summary["alerts_generated"], 1)
            self.assertEqual(summary["incidents_correlated"], 1)

            correlated = list(worker.correlator.incidents.values())
            self.assertEqual(len(correlated), 1)
            self.assertGreaterEqual(correlated[0]["risk_score"], 90)
            self.assertEqual(correlated[0]["source_ip"], "198.51.100.99")

            # Unresolved incident must not embed
            self.assertFalse(worker.embed_resolved_incident(correlated[0]))

    def test_stream_worker_evaluates_sigma_rules(self):
        from backend.detection.sigma_runner import SigmaRunner

        bus = TelemetryStreamBus(stream_name="test.sigma.stream", redis_url="")
        custom_sigma = SigmaRunner(
            rules=[
                {
                    "id": "SIGMA-TEST-999",
                    "title": "Suspicious Curl User-Agent",
                    "level": "high",
                    "tags": ["attack.t1071"],
                    "detection": {
                        "selection": {"application|contains": "curl-exfil"},
                        "condition": "selection",
                    },
                }
            ]
        )
        worker = StreamTelemetryWorker(stream_bus=bus, sigma_runner=custom_sigma)
        res = worker.process_record(
            {
                "target_table": "network_events",
                "data": {
                    "event_type": "http",
                    "source": "suricata",
                    "source_ip": "198.51.100.77",
                    "destination_ip": "10.0.0.5",
                    "destination_port": 80,
                    "protocol": "TCP",
                    "application": "curl-exfil/1.0",
                    "timestamp": "2026-12-25T10:00:00Z",
                    "event_hash": "a" * 32,
                },
            }
        )
        sigma_alerts = [a for a in res["generated_alerts"] if a.get("rule_id") == "SIGMA-TEST-999"]
        self.assertEqual(len(sigma_alerts), 1)
        self.assertEqual(sigma_alerts[0]["source"], "stream-worker-rules")
        self.assertEqual(sigma_alerts[0]["raw_event"]["mitre_technique_id"], "T1071")

    def test_stream_worker_applies_suppression_rules_before_supabase_upsert(self):
        bus = TelemetryStreamBus(stream_name="test.sup.stream", redis_url="")
        worker = StreamTelemetryWorker(stream_bus=bus)
        worker._suppression_rules = [
            {
                "id": "sup-py-1",
                "owner_id": "tenant-a",
                "source_ip": "198.51.100.77",
                "reason": "Known benign scanner",
                "expires_at": "2099-01-01T00:00:00Z",
                "is_active": True,
            }
        ]
        alerts = [
            {
                "id": "alt-1",
                "owner_id": "tenant-a",
                "ip": "198.51.100.77",
                "rule_id": "RL-1",
                "status": "UNREVIEWED",
                "raw_event": {},
            },
            {
                "id": "alt-2",
                "owner_id": "tenant-a",
                "ip": "203.0.113.5",
                "rule_id": "RL-1",
                "status": "UNREVIEWED",
                "raw_event": {},
            },
        ]
        out = worker._apply_suppression_rules(alerts)
        self.assertEqual(out[0]["status"], "DISMISSED")
        self.assertTrue(out[0]["raw_event"]["suppressed"])
        self.assertEqual(out[1]["status"], "UNREVIEWED")


if __name__ == "__main__":
    unittest.main()

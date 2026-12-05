import json
import tempfile
import unittest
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

            worker = StreamTelemetryWorker(stream_bus=bus)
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


if __name__ == "__main__":
    unittest.main()

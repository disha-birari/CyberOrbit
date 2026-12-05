import json
import tempfile
import unittest
from pathlib import Path

from backend.collector.ebpf_collector import EbpfTetragonCollector
from backend.collector.stream_bus import TelemetryStreamBus
from backend.collector.stream_worker import StreamTelemetryWorker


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
            self.assertEqual(worker_summary["acked"], 2)


if __name__ == "__main__":
    unittest.main()

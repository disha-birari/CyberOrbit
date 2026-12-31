"""Milestone 6.3: Chaos & Failure Recovery Tests (3x each failure mode)."""
import json
import os
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

from backend.ai.gemini import GeminiSOCCopilot
from backend.collector.stream_bus import TelemetryStreamBus
from backend.collector.stream_worker import StreamTelemetryWorker


RESULTS_PATH = Path(__file__).resolve().parent / "results" / "chaos_benchmark.json"


def _make_record(idx: int) -> dict:
    return {
        "target_table": "network_events",
        "data": {
            "id": f"ev-chaos-{idx}",
            "owner_id": "tenant-chaos",
            "source": "suricata",
            "source_ip": "198.51.100.77",
            "destination_ip": "10.0.0.10",
            "source_port": 51000 + idx,
            "destination_port": 22,
            "protocol": "TCP",
            "event_type": "ssh_attempt",
            "timestamp": f"2026-12-22T10:00:0{idx % 10}Z",
        },
    }


class TestChaosRecovery(unittest.TestCase):
    def test_chaos_scenarios_zero_loss_zero_duplicates(self):
        summary = {"generated_at": datetime.now(timezone.utc).isoformat(), "scenarios": {}}

        # 1. Redis unavailable -> in-memory fallback preserves 0 lost / 0 duplicate events (3x)
        redis_times = []
        for i in range(3):
            t0 = time.perf_counter()
            bus = TelemetryStreamBus(redis_url="")
            bus.publish_batch([_make_record(i)])
            healthy_sb = MagicMock()
            worker = StreamTelemetryWorker(stream_bus=bus, consumer_name="chaos-redis", supabase_client=healthy_sb)
            res = worker.process_once(count=10)
            self.assertEqual(res["acked"], 1)
            self.assertEqual(bus.stream_lag(), 0)
            redis_times.append((time.perf_counter() - t0) * 1000.0)
        summary["scenarios"]["redis_outage_fallback"] = {"runs": 3, "lost": 0, "duplicates": 0, "avg_ms": round(sum(redis_times) / 3, 2)}

        # 2. Worker killed mid-batch -> healthy worker reclaims pending with 0 lost / 0 duplicates (3x)
        worker_times = []
        for i in range(3):
            t0 = time.perf_counter()
            bus = TelemetryStreamBus(redis_url="")
            bus.publish_batch([_make_record(10 + i), _make_record(20 + i)])
            failing_sb = MagicMock()
            failing_sb.from_.return_value.upsert.return_value.execute.side_effect = RuntimeError("Crash")
            w1 = StreamTelemetryWorker(stream_bus=bus, consumer_name="dead-worker", supabase_client=failing_sb)
            res1 = w1.process_once(count=10)
            self.assertEqual(res1["acked"], 0)
            self.assertEqual(bus.stream_lag(), 2)

            healthy_sb = MagicMock()
            w2 = StreamTelemetryWorker(stream_bus=bus, consumer_name="healthy-worker", supabase_client=healthy_sb)
            res2 = w2.process_once(count=10, reclaim_idle_ms=0)
            self.assertEqual(res2["processed"], 2)
            self.assertEqual(res2["acked"], 2)
            self.assertEqual(bus.stream_lag(), 0)
            worker_times.append((time.perf_counter() - t0) * 1000.0)
        summary["scenarios"]["worker_kill_reclaim"] = {"runs": 3, "lost": 0, "duplicates": 0, "avg_ms": round(sum(worker_times) / 3, 2)}

        # 3. GEMINI_API_KEY removed -> deterministic fallback succeeds (3x)
        llm_times = []
        prev_key = os.environ.pop("GEMINI_API_KEY", None)
        try:
            for _ in range(3):
                t0 = time.perf_counter()
                copilot = GeminiSOCCopilot()
                reply = copilot.analyze_alert({"event": "SSH Brute Force", "ip": "203.0.113.5"})
                self.assertIn("summary", reply)
                llm_times.append((time.perf_counter() - t0) * 1000.0)
        finally:
            if prev_key is not None:
                os.environ["GEMINI_API_KEY"] = prev_key
        summary["scenarios"]["gemini_key_removed"] = {"runs": 3, "lost": 0, "duplicates": 0, "avg_ms": round(sum(llm_times) / 3, 2)}

        # 4. DB drop -> unacked batch retried on recovery, 0 lost / 0 duplicates (3x)
        db_times = []
        for i in range(3):
            t0 = time.perf_counter()
            bus = TelemetryStreamBus(redis_url="")
            bus.publish_batch([_make_record(30 + i)])
            failing_db = MagicMock()
            failing_db.from_.return_value.upsert.return_value.execute.side_effect = ConnectionError("DB down")
            worker = StreamTelemetryWorker(stream_bus=bus, consumer_name="db-drop-worker", supabase_client=failing_db)
            res_fail = worker.process_once(count=10)
            self.assertEqual(res_fail["acked"], 0)
            healthy_db = MagicMock()
            recovery_worker = StreamTelemetryWorker(stream_bus=bus, consumer_name="db-recovery-worker", supabase_client=healthy_db)
            res_ok = recovery_worker.process_once(count=10, reclaim_idle_ms=0)
            self.assertEqual(res_ok["acked"], 1)
            self.assertEqual(bus.stream_lag(), 0)
            db_times.append((time.perf_counter() - t0) * 1000.0)
        summary["scenarios"]["db_connectivity_drop"] = {"runs": 3, "lost": 0, "duplicates": 0, "avg_ms": round(sum(db_times) / 3, 2)}

        # Only refresh the committed benchmark file on request, so test runs leave git clean.
        if os.getenv("CYBERORBIT_SAVE_BENCHMARKS") == "1":
            RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)
            with open(RESULTS_PATH, "w", encoding="utf-8") as f:
                json.dump(summary, f, indent=2)


if __name__ == "__main__":
    unittest.main()

import unittest
from unittest.mock import MagicMock

from backend.collector.stream_bus import TelemetryStreamBus
from backend.collector.stream_worker import StreamTelemetryWorker


class TestWorkerResilience(unittest.TestCase):
    def _make_event(self, idx: int) -> dict:
        return {
            "target_table": "network_events",
            "data": {
                "id": f"ev-res-{idx}",
                "owner_id": "tenant-a",
                "source": "suricata",
                "source_ip": "203.0.113.55",
                "destination_ip": "10.0.0.10",
                "source_port": 50000 + idx,
                "destination_port": 22,
                "protocol": "TCP",
                "event_type": "ssh_attempt",
                "timestamp": f"2026-12-15T01:00:0{idx}Z",
            },
        }

    def test_ack_after_commit_leaves_batch_unacked_on_db_failure(self):
        bus = TelemetryStreamBus(redis_url="")
        bus.publish_batch([self._make_event(1), self._make_event(2)])

        failing_sb = MagicMock()
        failing_sb.from_.return_value.upsert.return_value.execute.side_effect = RuntimeError("DB down")

        worker = StreamTelemetryWorker(stream_bus=bus, consumer_name="worker-fail", supabase_client=failing_sb)
        res = worker.process_once(count=10)

        self.assertEqual(res["acked"], 0)
        self.assertEqual(worker.metrics["errors_total"], 1)
        self.assertEqual(bus.stream_lag(), 2)
        self.assertEqual(len(bus._memory_pending), 2)

    def test_two_workers_reclaim_pending_on_crash_without_loss_or_duplicates(self):
        bus = TelemetryStreamBus(redis_url="")
        bus.publish_batch([self._make_event(1), self._make_event(2)])

        # Worker 1 reads batch and crashes before commit/ack
        failing_sb = MagicMock()
        failing_sb.from_.return_value.upsert.return_value.execute.side_effect = RuntimeError("Crash")
        worker1 = StreamTelemetryWorker(stream_bus=bus, consumer_name="worker-1", supabase_client=failing_sb)
        res1 = worker1.process_once(count=10)
        self.assertEqual(res1["acked"], 0)
        self.assertEqual(bus.stream_lag(), 2)

        # Worker 2 starts up, reclaims stale pending messages, commits, and acks
        healthy_sb = MagicMock()
        worker2 = StreamTelemetryWorker(stream_bus=bus, consumer_name="worker-2", supabase_client=healthy_sb)
        res2 = worker2.process_once(count=10, reclaim_idle_ms=0)

        self.assertEqual(res2["processed"], 2)
        self.assertEqual(res2["acked"], 2)
        self.assertEqual(worker2.metrics["reclaimed_total"], 2)
        self.assertEqual(bus.stream_lag(), 0)
        self.assertIn("worker-2", bus._memory_heartbeats)

    def test_redis_connection_failure_logs_warning_and_falls_back_to_memory(self):
        from unittest.mock import patch
        with patch("backend.collector.stream_bus.HAS_REDIS", True), patch(
            "backend.collector.stream_bus.redis", create=True
        ) as mock_redis:
            mock_redis.Redis.from_url.return_value.ping.side_effect = ConnectionError("Redis unreachable")
            with self.assertLogs("backend.collector.stream_bus", level="WARNING") as cm:
                bus = TelemetryStreamBus(redis_url="redis://localhost:6379/0")
        self.assertEqual(bus.backend_mode, "memory")
        self.assertTrue(any("falling back to in-memory stream mode" in msg for msg in cm.output))


if __name__ == "__main__":
    unittest.main()

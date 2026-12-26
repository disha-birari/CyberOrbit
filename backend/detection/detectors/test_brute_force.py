import unittest
from unittest.mock import MagicMock

from backend.collector.stream_bus import TelemetryStreamBus
from backend.collector.stream_worker import StreamTelemetryWorker
from backend.detection.detectors.brute_force import BruteForceDetector
from backend.detection.detectors.window_store import SlidingWindowStore


class TestBruteForceDetection(unittest.TestCase):
    def test_1_normal_failed_logins_do_not_trigger_false_positives(self):
        detector = BruteForceDetector(SlidingWindowStore(), fail_threshold=5, window_sec=120)
        # Legitimate user has 1 typo, then succeeds
        fail_res = detector.evaluate(
            {
                "id": "auth-1",
                "source_ip": "10.0.1.50",
                "destination_ip": "10.0.0.10",
                "service": "web-auth",
                "username": "alice@company.com",
                "event_type": "auth_failed",
                "payload_snippet": "401 Unauthorized for alice@company.com",
            },
            ts=1000.0,
        )
        self.assertIsNone(fail_res)

        succ_res = detector.evaluate(
            {
                "id": "auth-2",
                "source_ip": "10.0.1.50",
                "destination_ip": "10.0.0.10",
                "service": "web-auth",
                "username": "alice@company.com",
                "event_type": "auth_success",
                "payload_snippet": "Accepted password for alice@company.com",
            },
            ts=1005.0,
        )
        self.assertIsNone(succ_res)

    def test_2_repeated_failures_from_single_ip_detects_t1110(self):
        detector = BruteForceDetector(SlidingWindowStore(), fail_threshold=5, window_sec=120)
        alert = None
        for idx in range(5):
            alert = detector.evaluate(
                {
                    "id": f"rep-{idx}",
                    "source_ip": "198.51.100.33",
                    "destination_ip": "10.0.0.15",
                    "service": "ssh",
                    "event_type": "ssh_failed_auth",
                    "payload_snippet": "Failed password for invalid user admin",
                },
                ts=2000.0 + idx,
            )
        self.assertIsNotNone(alert)
        self.assertEqual(alert["rule_id"], "BEHAV-BRUTE-001")
        self.assertEqual(alert["source_ip"], "198.51.100.33")
        self.assertEqual(alert["target_account"], "admin")
        self.assertEqual(alert["failed_attempt_count"], 5)
        self.assertEqual(alert["time_window"], 120)
        self.assertEqual(alert["mitre_technique_id"], "T1110")
        self.assertIn(alert["severity"], {"HIGH", "CRITICAL"})
        self.assertGreaterEqual(alert["confidence"], 80)
        self.assertTrue(bool(alert["reason"]))
        self.assertTrue(bool(alert["recommended_action"]))

    def test_3_multiple_targeted_accounts_password_spraying(self):
        detector = BruteForceDetector(
            SlidingWindowStore(),
            fail_threshold=10,
            account_threshold=3,
            window_sec=120,
        )
        alert = None
        for idx, user in enumerate(["alice", "bob", "charlie"]):
            alert = detector.evaluate(
                {
                    "id": f"spray-{idx}",
                    "source_ip": "203.0.113.77",
                    "destination_ip": "10.0.0.20",
                    "service": "sso",
                    "username": user,
                    "event_type": "login_failed",
                    "payload_snippet": f"Authentication failure for {user}",
                },
                ts=3000.0 + idx * 2,
            )
        self.assertIsNotNone(alert)
        self.assertEqual(alert["rule_id"], "BEHAV-BRUTE-003")
        self.assertEqual(alert["source_ip"], "203.0.113.77")
        self.assertEqual(alert["mitre_technique_id"], "T1110")
        self.assertIn("distinct accounts", alert["reason"])

    def test_4_distributed_attempts_from_multiple_ips(self):
        detector = BruteForceDetector(
            SlidingWindowStore(),
            fail_threshold=5,
            account_threshold=5,
            distributed_ip_threshold=4,
            window_sec=120,
        )
        alert = None
        for idx, ip in enumerate(["198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"]):
            alert = detector.evaluate(
                {
                    "id": f"dist-{idx}",
                    "source_ip": ip,
                    "asset": "auth-gateway-01",
                    "service": "oauth",
                    "target_account": "svc-deploy",
                    "event_type": "auth_failure",
                    "payload_snippet": "401 Unauthorized",
                },
                ts=4000.0 + idx,
            )
        self.assertIsNotNone(alert)
        self.assertEqual(alert["rule_id"], "BEHAV-BRUTE-004")
        self.assertEqual(alert["target_account"], "svc-deploy")
        self.assertEqual(alert["mitre_technique_id"], "T1110")
        self.assertIn("Distributed brute-force", alert["reason"])

    def test_5_stream_worker_end_to_end_processes_brute_force_to_alerts(self):
        bus = TelemetryStreamBus(redis_url="")
        mock_sb = MagicMock()
        mock_sb.from_.return_value.select.return_value.order.return_value.limit.return_value.execute.return_value.data = []
        mock_sb.from_.return_value.select.return_value.eq.return_value.order.return_value.limit.return_value.execute.return_value.data = []
        mock_sb.from_.return_value.select.return_value.eq.return_value.gt.return_value.execute.return_value.data = []
        mock_sb.from_.return_value.upsert.return_value.execute.return_value.data = []

        worker = StreamTelemetryWorker(stream_bus=bus, supabase_client=mock_sb)
        batch = [
            {
                "target_table": "network_events",
                "data": {
                    "id": f"bf-ev-{idx}",
                    "owner_id": "tenant-bf",
                    "source": "wazuh",
                    "event_type": "ssh_failed_auth",
                    "timestamp": f"2026-12-26T12:10:{idx:02d}Z",
                    "source_ip": "198.51.100.33",
                    "destination_ip": "10.0.0.15",
                    "destination_port": 22,
                    "protocol": "TCP",
                    "payload_snippet": "Failed password for root",
                },
            }
            for idx in range(5)
        ]
        bus.publish_batch(batch)
        summary = worker.process_once(count=10)
        self.assertEqual(summary["acked"], 5)
        self.assertGreaterEqual(summary["alerts_generated"], 1)


if __name__ == "__main__":
    unittest.main()

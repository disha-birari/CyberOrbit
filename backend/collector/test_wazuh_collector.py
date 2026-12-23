import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from backend.collector.wazuh_collector import WazuhCollector


SAMPLE_WAZUH_ALERTS = [
    {
        "timestamp": "2026-12-23T19:00:00.000+0000",
        "id": "1734980400.1001",
        "rule": {
            "level": 12,
            "id": "5763",
            "description": "SSHD brute force trying to get access to the system.",
            "groups": ["syslog", "sshd", "authentication_failures"],
            "mitre": {"id": ["T1110"], "tactic": ["Credential Access"]},
        },
        "agent": {"id": "001", "name": "prod-bastion-01", "ip": "10.0.0.5"},
        "decoder": {"name": "sshd"},
        "data": {"srcip": "203.0.113.45", "dstip": "10.0.0.5", "dstport": "22", "protocol": "tcp"},
        "full_log": "Dec 23 19:00:00 prod-bastion-01 sshd[1234]: Failed password for root from 203.0.113.45 port 54321 ssh2",
    },
    {
        "timestamp": "2026-12-23T19:00:05.000Z",
        "id": "1734980405.1002",
        "rule": {
            "level": 6,
            "id": "31101",
            "description": "Web server 400 error code.",
            "groups": ["web", "accesslog"],
        },
        "agent": {"id": "002", "name": "web-edge-02", "ip": "10.0.0.12"},
        "data": {"srcip": "198.51.100.19", "dstport": "443"},
        "full_log": "GET /admin HTTP/1.1 404",
    },
]


class TestWazuhCollector(unittest.TestCase):
    def test_normalize_wazuh_alert_maps_severity_mitre_and_endpoints(self):
        collector = WazuhCollector()
        norm = collector.normalize_alert(SAMPLE_WAZUH_ALERTS[0])
        self.assertIsNotNone(norm)
        alert = norm["alert"]
        self.assertEqual(alert["severity"], "CRITICAL")
        self.assertEqual(alert["source"], "wazuh")
        self.assertEqual(alert["ip"], "203.0.113.45")
        self.assertEqual(alert["dest_ip"], "10.0.0.5")
        self.assertEqual(alert["destination_port"], 22)
        self.assertEqual(alert["asset"], "prod-bastion-01")
        self.assertIn("T1110", alert["attack_vector"])

    def test_run_once_deduplicates_and_tolerates_malformed_lines(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "alerts.json"
            lines = [
                "{corrupt-json",
                json.dumps(SAMPLE_WAZUH_ALERTS[0]),
                json.dumps(SAMPLE_WAZUH_ALERTS[0]),  # duplicate
                json.dumps(SAMPLE_WAZUH_ALERTS[1]),
            ]
            log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

            collector = WazuhCollector(log_path=log_file)
            stats = collector.run_once()
            self.assertEqual(stats["total_lines"], 4)
            self.assertEqual(stats["malformed"], 1)
            self.assertEqual(stats["skipped_duplicates"], 1)
            self.assertEqual(stats["ingested"], 2)

    def test_dispatch_batch_posts_to_ingest_url_with_collector_token(self):
        mock_resp = MagicMock(status_code=200)
        mock_resp.json.return_value = {"ingested": {"alerts": 1, "network_events": 1}}
        with patch("requests.post", return_value=mock_resp) as post_mock:
            collector = WazuhCollector(
                ingest_url="http://127.0.0.1:3000/api/ingest/telemetry",
                collector_token="tok-wazuh-123",
            )
            norm = collector.normalize_alert(SAMPLE_WAZUH_ALERTS[0])
            res = collector.dispatch_batch([norm])
            self.assertEqual(res["alerts"], 1)
            self.assertEqual(res["errors"], 0)
            post_mock.assert_called_once()
            _, kwargs = post_mock.call_args
            self.assertEqual(kwargs["headers"]["X-Collector-Token"], "tok-wazuh-123")

    def test_replay_is_idempotent_and_deterministic(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "alerts.json"
            log_file.write_text(json.dumps(SAMPLE_WAZUH_ALERTS[0]) + "\n", encoding="utf-8")

            collector = WazuhCollector(log_path=log_file)
            first_norm = collector.normalize_alert(SAMPLE_WAZUH_ALERTS[0])
            res1 = collector.replay_file()
            res2 = collector.replay_file()
            second_norm = collector.normalize_alert(SAMPLE_WAZUH_ALERTS[0])

            self.assertEqual(res1["ingested"], 1)
            self.assertEqual(res2["ingested"], 1)
            self.assertEqual(first_norm["alert"]["id"], second_norm["alert"]["id"])
            self.assertEqual(first_norm["alert"]["event_hash"], second_norm["alert"]["event_hash"])
            self.assertEqual(first_norm["network_event"]["event_hash"], second_norm["network_event"]["event_hash"])


if __name__ == "__main__":
    unittest.main()

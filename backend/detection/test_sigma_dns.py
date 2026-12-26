import unittest
from pathlib import Path

from backend.detection.sigma_runner import SigmaRunner


class TestSigmaDnsLongLabel(unittest.TestCase):
    def setUp(self) -> None:
        rules_dir = Path(__file__).resolve().parent / "sigma_rules"
        self.runner = SigmaRunner(rules_dir=rules_dir)

    def test_long_dns_label_triggers_sigma_rule(self) -> None:
        long_subdomain = "a9f8e7d6c5b4a39281706f5e4d3c2b1a0987654321.tunnel.example.com"
        alerts = self.runner.evaluate_event(
            {
                "event_type": "dns",
                "source_ip": "10.0.1.25",
                "destination_ip": "8.8.8.8",
                "destination_port": 53,
                "protocol": "UDP",
                "query": long_subdomain,
            }
        )
        matched_ids = [a.get("rule_id") for a in alerts]
        self.assertIn("sigma-dns-long-label-001", matched_ids)

    def test_normal_dns_query_does_not_trigger(self) -> None:
        alerts = self.runner.evaluate_event(
            {
                "event_type": "dns",
                "source_ip": "10.0.1.25",
                "destination_ip": "8.8.8.8",
                "destination_port": 53,
                "protocol": "UDP",
                "query": "api.github.com",
            }
        )
        matched_ids = [a.get("rule_id") for a in alerts]
        self.assertNotIn("sigma-dns-long-label-001", matched_ids)


if __name__ == "__main__":
    unittest.main()

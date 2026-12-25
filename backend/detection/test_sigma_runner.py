import unittest

from backend.detection.correlation import EventCorrelator
from backend.detection.detectors import BehavioralDetectorSuite
from backend.detection.scoring import RiskScorer
from backend.detection.sigma_runner import SigmaRunner


class TestSigmaRunnerAndGrouping(unittest.TestCase):
    def test_sigma_runner_loads_default_rules_and_matches_modifiers(self):
        runner = SigmaRunner()
        self.assertGreaterEqual(len(runner.rules), 3)

        # Matches SQLi rule (selection and not filter_health)
        sqli_ev = {
            "event_id": "ev-sqli-1",
            "source_ip": "203.0.113.50",
            "destination_ip": "10.0.0.10",
            "event_type": "http",
            "uri": "/api/users?id=1",
            "payload_snippet": "GET /api/users?id=1 UNION SELECT password FROM users",
        }
        hits = runner.evaluate_event(sqli_ev)
        self.assertTrue(any(h["rule_id"] == "sigma-sqli-uri-001" for h in hits))
        self.assertEqual(hits[0]["mitre_attack"], "T1190")

        # Filter excludes /healthz
        health_ev = {
            "event_id": "ev-health-1",
            "source_ip": "10.0.0.2",
            "destination_ip": "10.0.0.10",
            "uri": "/healthz?q=union%20select",
            "payload_snippet": "union select",
        }
        self.assertEqual(runner.evaluate_event(health_ev), [])

    def test_sigma_plus_behavioral_detectors_group_into_one_prioritized_incident(self):
        runner = SigmaRunner()
        behavioral = BehavioralDetectorSuite()
        scorer = RiskScorer()
        correlator = EventCorrelator()

        attacker = "198.51.100.66"
        raw_alerts = []

        # 1. Trigger PortScan behavioral detector
        for p in range(20, 32):
            raw_alerts.extend(
                behavioral.evaluate_event(
                    {
                        "event_id": f"ps-{p}",
                        "source_ip": attacker,
                        "destination_ip": "10.0.0.5",
                        "destination_port": p,
                        "protocol": "TCP",
                        "conn_state": "S0",
                        "event_type": "conn",
                        "timestamp": "2026-12-23T21:00:00Z",
                    }
                )
            )

        # 2. Trigger Sigma SSH brute force rule from same attacker
        raw_alerts.extend(
            runner.evaluate_event(
                {
                    "event_id": "ssh-sigma-1",
                    "source_ip": attacker,
                    "destination_ip": "10.0.0.5",
                    "event_type": "ssh_failed",
                    "payload_snippet": "Failed password for root from 198.51.100.66",
                }
            )
        )

        self.assertGreaterEqual(len(raw_alerts), 2)
        scored = [scorer.score_alert(a, asset="bastion-01") for a in raw_alerts]
        incidents = correlator.correlate_alerts(scored)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["source_ip"], attacker)

    def test_eval_condition_recursive_descent_without_eval(self):
        from backend.detection.sigma_runner import _eval_condition

        env = {"sel_a": True, "sel_b": False, "filter_ok": True, "selection_1": False, "selection_2": True}
        self.assertTrue(_eval_condition("sel_a and not sel_b", env))
        self.assertFalse(_eval_condition("sel_a and (sel_b or not filter_ok)", env))
        self.assertTrue(_eval_condition("not (sel_b and filter_ok) and (sel_a or sel_b)", env))
        self.assertTrue(_eval_condition("1 of selection* and not sel_b", env))
        self.assertFalse(_eval_condition("all of selection*", env))
        # Precedence: `and` binds tighter than `or`
        self.assertTrue(_eval_condition("sel_a or sel_b and filter_ok", {"sel_a": True, "sel_b": False, "filter_ok": False}))
        # Malformed conditions fail closed
        self.assertFalse(_eval_condition("(sel_a and sel_b", env))
        self.assertFalse(_eval_condition("sel_a sel_b", env))


if __name__ == "__main__":
    unittest.main()

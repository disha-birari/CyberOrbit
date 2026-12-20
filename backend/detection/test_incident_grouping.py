import unittest

from backend.detection.correlation import IncidentCorrelator
from backend.detection.scoring import RiskScorer


class TestIncidentGroupingAndPriority(unittest.TestCase):
    def test_scan_plus_brute_force_collapses_into_one_ordered_incident(self):
        correlator = IncidentCorrelator(time_window_seconds=300)
        alerts = []

        # 5 Port Scan alerts (Reconnaissance T1046)
        for i in range(5):
            alerts.append({
                "id": f"al-scan-{i}",
                "rule_id": "BEHAV-SCAN-001",
                "rule_name": "Behavioral Port Scan",
                "mitre_technique_id": "T1046",
                "severity": "MEDIUM",
                "confidence": 82,
                "risk_score": 55,
                "source_ip": "203.0.113.44",
                "destination_ip": "10.0.0.10",
                "timestamp": f"2026-12-16T01:00:0{i}Z",
                "evidence": f"Scan probe {i}",
            })

        # 3 Brute Force alerts (Credential Access T1110)
        for i in range(3):
            alerts.append({
                "id": f"al-bf-{i}",
                "rule_id": "BEHAV-BRUTE-001",
                "rule_name": "Behavioral Credential Brute Force",
                "mitre_technique_id": "T1110",
                "severity": "HIGH",
                "confidence": 90,
                "risk_score": 76,
                "source_ip": "203.0.113.44",
                "destination_ip": "10.0.0.10",
                "timestamp": f"2026-12-16T01:01:0{i}Z",
                "evidence": f"Failed SSH {i}",
            })

        incidents = correlator.process_alerts(alerts)
        self.assertEqual(len(incidents), 1)
        inc = incidents[0]
        self.assertEqual(inc["alert_count"], 8)
        self.assertIn("BEHAV-SCAN-001", inc["rule_ids"])
        self.assertIn("BEHAV-BRUTE-001", inc["rule_ids"])
        self.assertEqual(inc["alerts"][0]["mitre_technique_id"], "T1046")
        self.assertEqual(inc["alerts"][-1]["mitre_technique_id"], "T1110")
        self.assertIn("priority_score", inc)
        self.assertIn("priority_breakdown", inc)
        self.assertGreater(inc["priority_score"], 45.0)

    def test_priority_score_ranks_critical_ioc_above_medium_alert(self):
        low_inc = {"severity": "MEDIUM", "destination_ip": "10.0.0.50", "alerts": [{"confidence": 70}]}
        high_inc = {
            "severity": "CRITICAL",
            "destination_ip": "db-cluster-primary",
            "alerts": [{"confidence": 95, "ioc_matches": [{"indicator": "185.220.101.5"}]}],
        }
        p_low = RiskScorer.compute_incident_priority(low_inc)
        p_high = RiskScorer.compute_incident_priority(high_inc)
        self.assertGreater(p_high["priority_score"], p_low["priority_score"])
        self.assertEqual(p_high["priority_breakdown"]["ioc_pts"], 15.0)


if __name__ == "__main__":
    unittest.main()

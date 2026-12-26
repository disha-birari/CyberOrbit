import unittest
from unittest.mock import MagicMock, patch

from backend.threat_intel.matcher import AbuseIPDBProvider, ThreatIntelMatcher, VirusTotalProvider


class TestReputationEnrichment(unittest.TestCase):
    def test_1_ip_and_domain_enrichment_with_caching(self):
        abuse = AbuseIPDBProvider(api_key="test-abuse-key")
        vt = VirusTotalProvider(api_key="test-vt-key")
        matcher = ThreatIntelMatcher(providers=[abuse, vt])

        abuse_resp = MagicMock(ok=True, status_code=200)
        abuse_resp.json.return_value = {
            "data": {"abuseConfidenceScore": 91, "totalReports": 18, "usageType": "Hosting"}
        }
        vt_clean_resp = MagicMock(ok=True, status_code=200)
        vt_clean_resp.json.return_value = {
            "data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 70}}}
        }

        with patch("requests.get", side_effect=[abuse_resp, vt_clean_resp, vt_clean_resp]) as get_mock:
            ip_rep = matcher.enrich_reputation("185.220.101.99", "IP")
            self.assertEqual(ip_rep["reputation_status"], "malicious")
            self.assertEqual(ip_rep["provider"], "AbuseIPDB")
            self.assertEqual(ip_rep["confidence_score"], 91)
            self.assertIn("abuseipdb.com", ip_rep["reference"])
            self.assertFalse(ip_rep["cached"])

            # Second lookup hits cache without calling requests.get again
            ip_rep_cached = matcher.enrich_reputation("185.220.101.99", "IP")
            self.assertTrue(ip_rep_cached["cached"])
            self.assertEqual(get_mock.call_count, 2)

            # Clean domain
            dom_rep = matcher.enrich_reputation("example.com", "DOMAIN")
            self.assertEqual(dom_rep["reputation_status"], "clean")
            self.assertEqual(dom_rep["provider"], "VirusTotal")
            self.assertEqual(dom_rep["confidence_score"], 0)

    def test_2_rate_limit_and_timeout_return_unknown_never_malicious(self):
        abuse = AbuseIPDBProvider(api_key="test-abuse-key")
        vt = VirusTotalProvider(api_key="test-vt-key")
        matcher = ThreatIntelMatcher(providers=[abuse, vt])

        rate_resp = MagicMock(ok=False, status_code=429)
        with patch("requests.get", side_effect=[rate_resp, TimeoutError("request timeout")]):
            rep = matcher.enrich_reputation("45.33.32.156", "IP")
            self.assertEqual(rep["reputation_status"], "unknown")
            self.assertIsNone(rep["confidence_score"])
            self.assertEqual(len(rep["provider_errors"]), 2)


if __name__ == "__main__":
    unittest.main()

import unittest
from backend.ml.lgbm.train import CalibratedStackDetector


def _make_sample_flows():
    benign = [
        {
            "duration": 0.25 + i * 0.02,
            "orig_bytes": 400 + i * 10,
            "resp_bytes": 1800 + i * 25,
            "orig_pkts": 6,
            "resp_pkts": 8,
            "id.resp_p": 443,
            "conn_state": "SF",
            "proto": "tcp",
        }
        for i in range(60)
    ]
    attacks = [
        {
            "duration": 0.02 + i * 0.005,
            "orig_bytes": 48000 + i * 500,
            "resp_bytes": 120,
            "orig_pkts": 90 + i,
            "resp_pkts": 2,
            "id.resp_p": 22,
            "conn_state": "S0",
            "proto": "tcp",
        }
        for i in range(60)
    ]
    return benign + attacks, [0] * 60 + [1] * 60


class TestLgbmIsotonicAndShap(unittest.TestCase):
    def test_isotonic_calibration_and_brier_score(self):
        flows, labels = _make_sample_flows()
        detector = CalibratedStackDetector(calibration_method="isotonic")
        summary = detector.fit(flows, labels)

        self.assertEqual(summary["calibration_method"], "isotonic")
        self.assertLess(summary["brier_score"], 0.15)
        self.assertGreaterEqual(summary["pr_auc"], 0.9)

        probs, lgbm_probs, _ = detector.predict_proba([flows[0], flows[-1]])
        self.assertLess(probs[0], 0.45)
        self.assertGreater(probs[1], 0.7)
        self.assertGreater(lgbm_probs[1], lgbm_probs[0])

    def test_explain_flow_returns_real_shap_attributions_and_sentences(self):
        flows, labels = _make_sample_flows()
        detector = CalibratedStackDetector(calibration_method="isotonic")
        detector.fit(flows, labels)

        exp = detector.explain_flow(flows[-1], top_k=3)
        self.assertEqual(exp["calibration_method"], "isotonic")
        self.assertGreater(exp["calibrated_probability"], 0.7)
        self.assertEqual(len(exp["top_explanations"]), 3)
        for item in exp["top_explanations"]:
            self.assertIn("feature", item)
            self.assertIn("shap_value", item)
            self.assertIn("plain_language", item)
            self.assertTrue(len(item["plain_language"]) > 10)


if __name__ == "__main__":
    unittest.main()

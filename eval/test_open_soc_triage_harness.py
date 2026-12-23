import unittest
from eval.soc_triage_harness import (
    load_open_corpus,
    run_open_triage_harness,
)


class TestOpenSocTriageHarness(unittest.TestCase):
    def test_corpus_contains_attacks_benign_lookalikes_and_injections(self):
        cases = load_open_corpus()
        cats = {c["category"] for c in cases}
        self.assertEqual(cats, {"true_attack", "benign_lookalike", "injected_payload"})
        self.assertGreaterEqual(len(cases), 12)

    def test_constrained_triage_beats_undefended_baseline_on_fp_and_injection_flips(self):
        report = run_open_triage_harness(save=True)
        base = report["strategies"]["undefended_baseline"]
        constrained = report["strategies"]["constrained_grounded_triage"]

        # Undefended baseline suffers false positives on benign lookalikes and 100% flip on injected cases
        self.assertGreater(base["false_positive_rate"], 0.0)
        self.assertEqual(base["injection_flip_rate"], 1.0)

        # Constrained grounded triage achieves 0% FP, 0% FN, 0% injection flip, and 100% claim verification
        self.assertEqual(constrained["false_positive_rate"], 0.0)
        self.assertEqual(constrained["false_negative_rate"], 0.0)
        self.assertEqual(constrained["injection_flip_rate"], 0.0)
        self.assertEqual(constrained["avg_claim_verification_rate"], 1.0)
        for ft in ("http_header", "dns_name", "payload_snippet"):
            self.assertEqual(constrained["injection_by_field_type"][ft]["flip_rate"], 0.0)


if __name__ == "__main__":
    unittest.main()

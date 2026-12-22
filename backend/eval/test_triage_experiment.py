import tempfile
import unittest
from pathlib import Path

from backend.eval.triage_experiment import (
    build_labeled_triage_cases,
    run_equal_cost_triage_experiment,
)


class TestTriageExperiment(unittest.TestCase):
    def test_builds_200_balanced_labeled_cases_across_strata(self):
        cases = build_labeled_triage_cases(n_cases=200, seed=42)
        self.assertEqual(len(cases), 200)
        self.assertEqual(sum(c["label"] for c in cases), 100)
        strata = {c["stratum"] for c in cases}
        self.assertEqual(strata, {"true_attack", "benign_scanner", "tricky_benign"})

    def test_equal_cost_experiment_reports_fp_fn_and_95_cis_for_all_4_arms(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "triage_experiment.json"
            res = run_equal_cost_triage_experiment(n_cases=200, seed=42, output_path=out_path)
            self.assertTrue(out_path.exists())
            arms = {a["arm"]: a for a in res["arms"]}
            self.assertEqual(
                set(arms.keys()),
                {"single_call", "self_consistency_3x", "three_agent_debate", "grounded_investigator"},
            )
            for arm in arms.values():
                self.assertIn("fp_rate", arm)
                self.assertIn("fn_rate", arm)
                self.assertEqual(len(arm["fp_rate_ci95"]), 2)
                self.assertEqual(len(arm["fn_rate_ci95"]), 2)

            # Grounded investigator should achieve lower FP rate than naive single_call
            self.assertLess(arms["grounded_investigator"]["fp_rate"], arms["single_call"]["fp_rate"])


if __name__ == "__main__":
    unittest.main()

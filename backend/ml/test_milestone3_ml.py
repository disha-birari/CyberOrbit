import tempfile
import unittest
from pathlib import Path

from backend.detection.scoring import RiskScorer
from backend.ml.detector import MLDetector
from backend.ml.lgbm.features import ZEEK_FEATURE_NAMES, extract_zeek_features
from backend.ml.lgbm.train import (
    CalibratedStackDetector,
    compare_vs_isolation_forest,
    select_alert_budget_threshold,
)
from backend.ml.registry import ModelRegistry
from backend.ml.xai import explain_with_treeshap, format_feature_sentence


def _make_flow(attack: bool, idx: int) -> dict:
    if attack:
        return {
            "id.orig_h": f"203.0.113.{(idx % 20) + 1}",
            "id.resp_h": f"10.0.0.{(idx % 5) + 10}",
            "id.resp_p": 22 if idx % 2 == 0 else 4444,
            "proto": "tcp",
            "conn_state": "S0" if idx % 2 == 0 else "REJ",
            "duration": 0.02 + (idx % 5) * 0.01,
            "orig_bytes": 18000 + idx * 120,
            "resp_bytes": 40,
            "orig_pkts": 90 + idx,
            "resp_pkts": 1,
        }
    return {
        "id.orig_h": f"10.0.1.{(idx % 30) + 1}",
        "id.resp_h": "93.184.216.34",
        "id.resp_p": 443,
        "proto": "tcp",
        "conn_state": "SF",
        "duration": 1.5 + (idx % 4) * 0.3,
        "orig_bytes": 450 + (idx % 10) * 25,
        "resp_bytes": 3200 + (idx % 10) * 100,
        "orig_pkts": 6,
        "resp_pkts": 12,
    }


class TestMilestone3MLAndRegistry(unittest.TestCase):
    def test_zeek_feature_extraction_is_leakage_free(self):
        feats = extract_zeek_features(_make_flow(True, 1))
        self.assertEqual(len(feats), len(ZEEK_FEATURE_NAMES))
        self.assertEqual(feats[10], 1.0)  # is_syn_only_or_rej

    def test_calibrated_stack_beats_or_matches_isolation_forest_and_respects_budget(self):
        train_flows = [_make_flow(i % 4 == 0, i) for i in range(80)]
        train_labels = [1 if i % 4 == 0 else 0 for i in range(80)]
        test_flows = [_make_flow(i % 5 == 0, i + 100) for i in range(60)]
        test_labels = [1 if i % 5 == 0 else 0 for i in range(60)]

        comp = compare_vs_isolation_forest(
            train_flows, train_labels, test_flows, test_labels, max_false_alerts_per_day=20.0
        )
        self.assertGreaterEqual(
            comp["calibrated_stack"]["pr_auc"],
            comp["isolation_forest_only"]["pr_auc"],
        )
        budget = select_alert_budget_threshold(
            test_labels, [0.95 if y == 1 else 0.05 for y in test_labels], max_false_alerts_per_day=20.0
        )
        self.assertLessEqual(budget["expected_false_alerts_per_day"], 20.0)

    def test_treeshap_and_plain_language_sentences(self):
        sentence = format_feature_sentence("bytes_ratio", 12.5, 0.24)
        self.assertIn("12.50x", sentence)
        self.assertIn("+0.240", sentence)

        with tempfile.TemporaryDirectory() as tmpdir:
            det = MLDetector(model_dir=Path(tmpdir))
            res = det.detect_anomaly(
                {
                    "bytes_in": 200000,
                    "bytes_out": 500,
                    "packets_in": 800,
                    "packets_out": 4,
                    "duration": 0.2,
                    "failed_login_count": 12,
                }
            )
            self.assertGreater(len(res["top_contributing_features"]), 0)
            self.assertIn("plain_language", res["top_contributing_features"][0])

    def test_risk_scorer_blends_lgbm_prob(self):
        scorer = RiskScorer()
        score_low, _ = scorer.calculate_score(rule_severity="MEDIUM", rule_confidence=70, ml_anomaly_score=0.2, lgbm_prob=0.1)
        score_high, _ = scorer.calculate_score(rule_severity="MEDIUM", rule_confidence=70, ml_anomaly_score=0.2, lgbm_prob=0.95)
        self.assertGreater(score_high, score_low)

    def test_model_registry_shadow_gate_rejects_poisoned_and_supports_rollback(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            reg = ModelRegistry(registry_path=Path(tmpdir) / "registry.json")
            baseline = reg.get_active_model()
            self.assertIsNotNone(baseline)

            # Poisoned candidate: recall collapsed because real attacks were labeled FP
            poisoned = reg.register_shadow(
                version="1.0.2-poison",
                metrics_json={"pr_auc": 0.60, "recall": 0.45, "sanity_fp_rate": 0.01},
            )
            res_poison = reg.attempt_promote(poisoned["id"], actor="test")
            self.assertFalse(res_poison["promoted"])
            self.assertEqual(res_poison["candidate"]["status"], "rejected")

            # Clean improved candidate: passes gate -> active
            clean = reg.register_shadow(
                version="1.0.3-clean",
                metrics_json={"pr_auc": 0.89, "recall": 0.92, "sanity_fp_rate": 0.01},
            )
            res_clean = reg.attempt_promote(clean["id"], actor="test")
            self.assertTrue(res_clean["promoted"])
            self.assertEqual(reg.get_active_model()["version"], "1.0.3-clean")

            # Rollback restores 1.0.0
            rb = reg.rollback_to_previous(actor="test")
            self.assertTrue(rb["ok"])
            self.assertEqual(reg.get_active_model()["version"], "1.0.0")

    def test_rollback_prefers_most_recently_promoted_archived_model(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            reg_path = Path(tmpdir) / "registry.json"
            reg = ModelRegistry(registry_path=reg_path)
            records = [
                {
                    "id": "m-old-created-recent-promoted",
                    "version": "1.0.0",
                    "status": "archived",
                    "created_at": "2026-01-01T00:00:00+00:00",
                    "promoted_at": "2026-03-01T00:00:00+00:00",
                },
                {
                    "id": "m-new-created-old-promoted",
                    "version": "1.1.0",
                    "status": "archived",
                    "created_at": "2026-02-01T00:00:00+00:00",
                    "promoted_at": "2026-02-02T00:00:00+00:00",
                },
                {
                    "id": "m-current-active",
                    "version": "1.2.0",
                    "status": "active",
                    "created_at": "2026-04-01T00:00:00+00:00",
                    "promoted_at": "2026-04-01T00:00:00+00:00",
                },
            ]
            reg._save_records(records)

            rb = reg.rollback_to_previous(actor="test")
            self.assertTrue(rb["ok"])
            self.assertEqual(reg.get_active_model()["version"], "1.0.0")


if __name__ == "__main__":
    unittest.main()

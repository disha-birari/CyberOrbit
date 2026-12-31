import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend.ml import feedback_retrain as fr
from backend.ml import registry as reg_mod


def _make_verdicts(n_per_class: int = 20):
    records = []
    for i in range(n_per_class):
        records.append({
            "verdict": "FALSE_POSITIVE",
            "flow": {
                "bytes_in": 400 + i * 5,
                "bytes_out": 3200 + i * 10,
                "packets_in": 6,
                "packets_out": 12,
                "duration": 1.5,
                "destination_port": 443,
            },
        })
        records.append({
            "verdict": "TRUE_POSITIVE",
            "flow": {
                "bytes_in": 14000 + i * 20,
                "bytes_out": 40,
                "packets_in": 80,
                "packets_out": 1,
                "duration": 0.02,
                "destination_port": 22,
            },
        })
    return records


class FeedbackRetrainGateTests(unittest.TestCase):
    def test_clean_verdicts_promote_through_gate_per_tenant(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(reg_mod.settings, "MODEL_DIR", Path(tmp)):
                reg_a = reg_mod.ModelRegistry(tenant_id="team-a")
                reg_b = reg_mod.ModelRegistry(tenant_id="team-b")

                res = fr.retrain_from_verdicts(
                    _make_verdicts(20),
                    registry=reg_a,
                    actor="alice@team.sec",
                    version="2.0.0-feedback",
                )
                self.assertTrue(res["ok"])
                self.assertTrue(res["promoted"])
                self.assertEqual(reg_a.get_active_model()["version"], "2.0.0-feedback")
                # Tenant B remains on baseline 1.0.0
                self.assertEqual(reg_b.get_active_model()["version"], "1.0.0")

    def test_poisoned_recall_drop_is_rejected_by_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(reg_mod.settings, "MODEL_DIR", Path(tmp)):
                reg = reg_mod.ModelRegistry(tenant_id="team-poison")
                # All metrics indistinguishable -> model cannot hit high recall/PR-AUC
                noisy = []
                for i in range(40):
                    noisy.append({
                        "verdict": "TRUE_POSITIVE" if i % 2 == 0 else "FALSE_POSITIVE",
                        "flow": {
                            "bytes_in": 500,
                            "bytes_out": 500,
                            "packets_in": 5,
                            "packets_out": 5,
                            "duration": 1.0,
                            "destination_port": 80,
                        },
                    })
                res = fr.retrain_from_verdicts(noisy, registry=reg, actor="mallory@team.sec")
                self.assertTrue(res["ok"])
                self.assertFalse(res["promoted"])
                self.assertEqual(reg.get_active_model()["version"], "1.0.0")

    def test_insufficient_verdicts_refused(self):
        res = fr.retrain_from_verdicts([{"verdict": "FALSE_POSITIVE", "flow": {}}], min_samples=10)
        self.assertFalse(res["ok"])
        self.assertFalse(res["promoted"])


if __name__ == "__main__":
    unittest.main()

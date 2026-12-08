import tempfile
import unittest
from pathlib import Path

from backend.ml.detector import MLDetector
from backend.ml.drift import ConceptDriftDetector, compute_ks_stat, compute_psi
from backend.ml.train import ModelTrainer


class TestConceptDriftAndShap(unittest.TestCase):
    def test_psi_and_ks_detect_distribution_shift(self):
        baseline = [10.0, 12.0, 11.0, 13.0, 9.5, 10.5] * 10
        same = [10.2, 11.8, 10.9, 12.7, 9.8, 10.6] * 5
        shifted = [500.0, 620.0, 710.0, 580.0, 640.0] * 5

        self.assertLess(compute_psi(baseline, same), 0.1)
        self.assertGreater(compute_psi(baseline, shifted), 0.25)
        self.assertGreater(compute_ks_stat(baseline, shifted), 0.8)

    def test_detector_returns_shap_attributions_and_drift_detector_flags_shift(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            trainer = ModelTrainer(model_dir=tmp_path)
            self.assertTrue(trainer.train_and_save(num_samples=200))

            drift_det = ConceptDriftDetector(model_dir=tmp_path)
            self.assertTrue(drift_det.baseline_path.exists())

            shifted_events = [
                {
                    "bytes_in": 250_000,
                    "bytes_out": 120_000,
                    "packets_in": 1500,
                    "packets_out": 1200,
                    "duration": 0.3,
                    "destination_port": 31337,
                }
                for _ in range(15)
            ]
            report = drift_det.evaluate_events(shifted_events)
            self.assertEqual(report["status"], "DRIFTED")
            self.assertGreater(report["overall_psi"], 0.25)
            self.assertTrue(len(report["drifted_features"]) >= 1)

            ml_det = MLDetector(model_dir=tmp_path)
            res = ml_det.detect_anomaly(shifted_events[0])
            self.assertIn("shap_attributions", res)
            self.assertEqual(len(res["shap_attributions"]), 7)
            self.assertGreaterEqual(res["shap_attributions"][0]["shap_value"], 0.0)


if __name__ == "__main__":
    unittest.main()

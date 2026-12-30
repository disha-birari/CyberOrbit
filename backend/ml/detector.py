import os
import sys
import json
import tempfile
from pathlib import Path
from typing import List, Dict, Any, Tuple, Optional, Union
from backend.config.settings import settings
from backend.ml.features import FEATURE_NAMES, FeatureExtractor
from backend.ml.train import MODEL_VERSION, ModelTrainer
from backend.ml.xai import explain_with_treeshap, format_feature_sentence

try:
    import numpy as np
    import joblib
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False


class MLDetector:
    """
    CyberOrbit Anomaly Detector powered by Isolation Forest.
    Identifies statistical network anomalies without claiming specific attack types.

    Returns:
    {
        "anomaly_score": float (0.0 to 1.0),
        "is_anomaly": bool,
        "model_version": str,
        "description": "Anomalous network behavior detected"
    }
    """

    def __init__(self, model_dir: Optional[Path] = None):
        self.model_dir = Path(model_dir) if model_dir else settings.MODEL_DIR
        self.model_path = self.model_dir / "isolation_forest.pkl"
        self.scaler_path = self.model_dir / "scaler.pkl"
        self.meta_path = self.model_dir / "model_meta.json"

        self.model = None
        self.scaler = None
        self.model_version = MODEL_VERSION

        self._ensure_and_load_artifacts()

    def _load_artifacts(self) -> None:
        self.model = joblib.load(self.model_path)
        self.scaler = joblib.load(self.scaler_path)
        if self.meta_path.exists():
            with open(self.meta_path, "r") as f:
                meta = json.load(f)
                self.model_version = meta.get("model_version", MODEL_VERSION)

    def _ensure_and_load_artifacts(self):
        """Loads model artifacts from disk, training a fresh model if missing."""
        if not HAS_SKLEARN:
            print("[MLDetector Warning] scikit-learn or joblib not installed. Using statistical fallback.", file=sys.stderr)
            return

        # Train model if missing
        if not self.model_path.exists() or not self.scaler_path.exists():
            print("[MLDetector] Model artifacts not found. Initiating auto-training pipeline...", file=sys.stderr)
            trainer = ModelTrainer(model_dir=self.model_dir)
            trainer.train_and_save()

        if self.model_path.exists() and self.scaler_path.exists():
            try:
                self._load_artifacts()
                print(f"[MLDetector] Loaded IsolationForest model {self.model_version} from {self.model_path}", file=sys.stderr)
            except Exception as err:
                is_default_dir = self.model_dir.resolve() == Path(settings.MODEL_DIR).resolve()
                fallback_dir = (
                    Path(os.getenv("ML_FALLBACK_DIR", Path(tempfile.gettempdir()) / "cyberorbit_ml_fallback"))
                    if is_default_dir
                    else self.model_dir
                )
                print(
                    f"[MLDetector Warning] Failed to load ML artifacts from {self.model_dir} ({err}); "
                    f"retraining runtime fallback in {fallback_dir} without overwriting committed models...",
                    file=sys.stderr,
                )
                try:
                    if is_default_dir:
                        self.model_dir = fallback_dir
                        self.model_path = self.model_dir / "isolation_forest.pkl"
                        self.scaler_path = self.model_dir / "scaler.pkl"
                        self.meta_path = self.model_dir / "model_meta.json"
                    trainer = ModelTrainer(model_dir=self.model_dir)
                    trainer.train_and_save()
                    self._load_artifacts()
                    print(f"[MLDetector] Retrained and loaded IsolationForest model {self.model_version} from {self.model_dir}", file=sys.stderr)
                except Exception as retrain_err:
                    print(f"[MLDetector Warning] Retrain fallback failed: {retrain_err}", file=sys.stderr)

    def detect_anomaly(
        self,
        event: Dict[str, Any],
        context_stats: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Predicts if a network telemetry event represents anomalous behavior.

        Returns dictionary strictly containing:
        - anomaly_score: float (0.0 to 1.0)
        - is_anomaly: bool
        - model_version: str
        """
        features = FeatureExtractor.extract_features(event, context_stats=context_stats)

        if self.model and self.scaler and HAS_SKLEARN:
            try:
                X_scaled = self.scaler.transform([features])
                # Isolation Forest decision_function: lower/negative values indicate anomalies
                raw_decision = float(self.model.decision_function(X_scaled)[0])
                prediction = self.model.predict(X_scaled)[0]  # -1 = anomaly, 1 = normal

                is_anomaly = bool(prediction == -1)

                # Normalize decision function score into 0.0 to 1.0 anomaly score range
                # decision_function ranges roughly -0.5 (extreme anomaly) to +0.5 (normal)
                anomaly_score = float(max(0.0, min(1.0, round(0.5 - raw_decision, 4))))
                scaled_row = [float(v) for v in X_scaled[0]]
                contributions = []
                if is_anomaly:
                    treeshap_top = explain_with_treeshap(
                        self.model, X_scaled[0], FEATURE_NAMES, top_k=len(FEATURE_NAMES)
                    )
                    shap_by_feat = {item["feature"]: item for item in treeshap_top}
                    for i in range(len(FEATURE_NAMES)):
                        fname = FEATURE_NAMES[i]
                        s_item = shap_by_feat.get(fname, {})
                        sval = float(s_item.get("shap_value", 0.0))
                        contributions.append(
                            {
                                "feature": fname,
                                "value": round(float(features[i]), 4),
                                "z_score": round(scaled_row[i], 3),
                                "shap_value": round(sval, 4),
                                "method": s_item.get("method", "perturbation"),
                                "plain_language": format_feature_sentence(fname, float(features[i]), sval),
                            }
                        )
                    contributions.sort(key=lambda c: abs(c["shap_value"]) + abs(c["z_score"]) * 0.01, reverse=True)

                return {
                    "anomaly_score": anomaly_score,
                    "is_anomaly": is_anomaly,
                    "model_version": self.model_version,
                    "description": "Anomalous network behavior detected" if is_anomaly else "Normal network behavior",
                    "top_contributing_features": contributions[:3],
                    "shap_attributions": contributions,
                }
            except Exception as err:
                print(f"[MLDetector Error] Model prediction failed: {err}", file=sys.stderr)

        # Statistical heuristic fallback when sklearn is absent
        pps = features[0]
        bps = features[1]
        failed_cnt = features[5]

        heuristic_score = 0.0
        if pps > 500 or bps > 100000:
            heuristic_score += 0.5
        if failed_cnt >= 5:
            heuristic_score += 0.4

        anomaly_score = min(1.0, heuristic_score)
        is_anomaly = anomaly_score >= 0.5

        fallback_contribs = [
            {
                "feature": FEATURE_NAMES[i],
                "value": round(float(features[i]), 4),
                "z_score": 0.0,
                "shap_value": round(anomaly_score / max(1, len(FEATURE_NAMES)), 4),
                "method": "heuristic",
                "plain_language": format_feature_sentence(
                    FEATURE_NAMES[i],
                    float(features[i]),
                    anomaly_score / max(1, len(FEATURE_NAMES)),
                ),
            }
            for i in range(len(FEATURE_NAMES))
        ]
        return {
            "anomaly_score": float(round(anomaly_score, 4)),
            "is_anomaly": is_anomaly,
            "model_version": f"{self.model_version}-fallback",
            "description": "Anomalous network behavior detected" if is_anomaly else "Normal network behavior",
            "top_contributing_features": fallback_contribs[:3],
            "shap_attributions": fallback_contribs,
        }

    def predict_batch(
        self,
        events: List[Dict[str, Any]],
        context_stats: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Runs anomaly detection on a batch of telemetry events.
        """
        return [self.detect_anomaly(e, context_stats=context_stats) for e in events]


# Global instance helper
_detector_instance: Optional[MLDetector] = None


def detect_anomaly(
    event: Dict[str, Any],
    context_stats: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Convenience function returning {anomaly_score, is_anomaly, model_version}.
    """
    global _detector_instance
    if _detector_instance is None:
        _detector_instance = MLDetector()
    return _detector_instance.detect_anomaly(event, context_stats=context_stats)

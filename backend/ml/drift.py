import json
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from backend.config.settings import settings
from backend.ml.features import FEATURE_NAMES, FeatureExtractor

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False


def compute_psi(expected: Sequence[float], actual: Sequence[float], bins: int = 10) -> float:
    """
    Population Stability Index (PSI) between baseline (expected) and live (actual) values.
    PSI < 0.10: HEALTHY, 0.10-0.25: MODERATE drift, > 0.25: DRIFTED.
    """
    if not expected or not actual:
        return 0.0

    exp_vals = sorted(float(x) for x in expected)
    act_vals = [float(x) for x in actual]
    min_v = exp_vals[0]
    max_v = exp_vals[-1]
    if math.isclose(min_v, max_v) and math.isclose(min(act_vals), max(act_vals)) and math.isclose(min_v, min(act_vals)):
        return 0.0

    # Quantile bin edges on expected distribution (standard PSI)
    unique_vals = sorted(set(exp_vals))
    unique_count = len(unique_vals)
    edges = []
    if unique_count <= 20:
        n_bins = max(2, min(bins, unique_count // 2 if unique_count >= 4 else unique_count))
        for b in range(1, n_bins):
            pos = min(unique_count - 2, max(0, int(b * unique_count / n_bins)))
            edges.append((unique_vals[pos] + unique_vals[pos + 1]) / 2.0)
    else:
        n_bins = bins
        for b in range(1, n_bins):
            pos = min(len(exp_vals) - 2, max(0, int(b * len(exp_vals) / n_bins)))
            edges.append((exp_vals[pos] + exp_vals[pos + 1]) / 2.0)
    # Deduplicate monotonic edges
    unique_edges: List[float] = []
    for e in edges:
        if not unique_edges or e > unique_edges[-1]:
            unique_edges.append(e)

    num_buckets = len(unique_edges) + 1
    exp_counts = [0] * num_buckets
    act_counts = [0] * num_buckets

    def _bucket(val: float) -> int:
        for idx, edge in enumerate(unique_edges):
            if val <= edge:
                return idx
        return num_buckets - 1

    for v in exp_vals:
        exp_counts[_bucket(v)] += 1
    for v in act_vals:
        act_counts[_bucket(v)] += 1

    eps = 1e-4
    n_exp = len(exp_vals)
    n_act = len(act_vals)
    psi = 0.0
    for ec, ac in zip(exp_counts, act_counts):
        p_exp = max(eps, ec / n_exp)
        p_act = max(eps, ac / n_act)
        psi += (p_act - p_exp) * math.log(p_act / p_exp)
    return round(float(max(0.0, psi)), 4)


def compute_ks_stat(expected: Sequence[float], actual: Sequence[float]) -> float:
    """
    Two-sample Kolmogorov-Smirnov (KS) statistic D = max |F_exp(x) - F_act(x)|.
    Pure-Python/NumPy implementation (no SciPy required).
    """
    if not expected or not actual:
        return 0.0

    exp_sorted = sorted(float(x) for x in expected)
    act_sorted = sorted(float(x) for x in actual)
    n1 = len(exp_sorted)
    n2 = len(act_sorted)

    i = 0
    j = 0
    d_max = 0.0
    while i < n1 and j < n2:
        if exp_sorted[i] <= act_sorted[j]:
            v = exp_sorted[i]
            while i < n1 and exp_sorted[i] == v:
                i += 1
        else:
            v = act_sorted[j]
            while j < n2 and act_sorted[j] == v:
                j += 1
        d = abs((i / n1) - (j / n2))
        if d > d_max:
            d_max = d
    return round(float(d_max), 4)


class ConceptDriftDetector:
    """
    Monitors statistical concept drift between the IsolationForest training baseline
    and live network telemetry using PSI and two-sample KS tests per feature.
    """

    def __init__(self, model_dir: Optional[Path] = None):
        self.model_dir = Path(model_dir) if model_dir else settings.MODEL_DIR
        self.baseline_path = self.model_dir / "baseline_stats.json"

    def save_baseline(self, vectors: Sequence[Sequence[float]], model_version: str = "v1.0.0") -> Path:
        self.model_dir.mkdir(parents=True, exist_ok=True)
        columns: Dict[str, List[float]] = {name: [] for name in FEATURE_NAMES}
        for row in vectors:
            for idx, name in enumerate(FEATURE_NAMES):
                if idx < len(row):
                    columns[name].append(round(float(row[idx]), 4))

        payload = {
            "model_version": model_version,
            "sample_count": len(vectors),
            "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "features": columns,
        }
        with open(self.baseline_path, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        return self.baseline_path

    def load_baseline(self) -> Dict[str, Any]:
        if not self.baseline_path.exists():
            return {}
        try:
            with open(self.baseline_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    def evaluate_events(
        self,
        events: List[Dict[str, Any]],
        baseline_override: Optional[Dict[str, List[float]]] = None,
        psi_drift_threshold: float = 0.25,
        ks_drift_threshold: float = 0.30,
    ) -> Dict[str, Any]:
        baseline_data = self.load_baseline()
        baseline_features: Dict[str, List[float]] = baseline_override or baseline_data.get("features", {})

        live_vectors = [
            FeatureExtractor.extract_features(ev)
            for ev in events
            if isinstance(ev, dict)
        ]

        if not baseline_features or not live_vectors:
            return {
                "model_version": baseline_data.get("model_version", "v1.0.0"),
                "status": "HEALTHY",
                "overall_psi": 0.0,
                "overall_ks": 0.0,
                "sample_count": len(live_vectors),
                "baseline_sample_count": baseline_data.get("sample_count", 0),
                "drifted_features": [],
                "per_feature": [],
                "evaluated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }

        per_feature: List[Dict[str, Any]] = []
        drifted_features: List[str] = []

        for idx, feat_name in enumerate(FEATURE_NAMES):
            exp_col = baseline_features.get(feat_name, [])
            act_col = [float(vec[idx]) for vec in live_vectors if idx < len(vec)]
            psi = compute_psi(exp_col, act_col)
            ks = compute_ks_stat(exp_col, act_col)
            is_drifted = psi >= psi_drift_threshold or ks >= ks_drift_threshold
            if is_drifted:
                drifted_features.append(feat_name)

            exp_mean = sum(exp_col) / len(exp_col) if exp_col else 0.0
            act_mean = sum(act_col) / len(act_col) if act_col else 0.0
            per_feature.append({
                "feature": feat_name,
                "psi": psi,
                "ks_stat": ks,
                "baseline_mean": round(exp_mean, 3),
                "live_mean": round(act_mean, 3),
                "drifted": is_drifted,
            })

        overall_psi = round(max((f["psi"] for f in per_feature), default=0.0), 4)
        overall_ks = round(max((f["ks_stat"] for f in per_feature), default=0.0), 4)

        if overall_psi >= psi_drift_threshold or len(drifted_features) > 0:
            status = "DRIFTED"
        elif overall_psi >= 0.10 or overall_ks >= 0.20:
            status = "MODERATE"
        else:
            status = "HEALTHY"

        return {
            "model_version": baseline_data.get("model_version", "v1.0.0"),
            "status": status,
            "overall_psi": overall_psi,
            "overall_ks": overall_ks,
            "sample_count": len(live_vectors),
            "baseline_sample_count": baseline_data.get("sample_count", 0),
            "drifted_features": drifted_features,
            "per_feature": per_feature,
            "evaluated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }

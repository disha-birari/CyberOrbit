"""Calibrated LightGBM/HistGBDT stage, stacking, and alert-budget operating point."""
from typing import Any, Dict, List, Optional, Sequence, Tuple
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, brier_score_loss, precision_recall_curve

from backend.ml.lgbm.features import ZEEK_FEATURE_NAMES, extract_zeek_feature_matrix
from backend.ml.xai import explain_with_treeshap, format_feature_sentence

try:
    from lightgbm import LGBMClassifier
    HAS_LIGHTGBM = True
except ImportError:
    HAS_LIGHTGBM = False


def select_alert_budget_threshold(
    y_true: Sequence[int],
    scores: Sequence[float],
    max_false_alerts_per_day: float = 20.0,
    benign_flows_per_day: float = 10000.0,
) -> Dict[str, float]:
    """
    Tune score threshold tau on a validation window so expected false alerts/day
    does not exceed max_false_alerts_per_day.
    """
    y = np.asarray(y_true, dtype=int)
    s = np.asarray(scores, dtype=float)
    neg_scores = s[y == 0]
    pos_scores = s[y == 1]

    max_fpr = min(1.0, max(0.0, float(max_false_alerts_per_day) / max(1.0, float(benign_flows_per_day))))
    if len(neg_scores) == 0:
        tau = 0.5
    else:
        # Quantile (1 - max_fpr) keeps FPR <= max_fpr; handle tied negative scores cleanly
        tau = float(np.quantile(neg_scores, max(0.0, min(1.0, 1.0 - max_fpr))))
        if float(np.mean(neg_scores >= tau)) > max_fpr:
            higher = neg_scores[neg_scores > tau]
            tau = float(np.min(higher)) if len(higher) > 0 else float(np.max(neg_scores)) + 1e-4
        tau = min(1.0, max(0.0, tau))

    preds = (s >= tau).astype(int)
    fp = int(np.sum((preds == 1) & (y == 0)))
    tp = int(np.sum((preds == 1) & (y == 1)))
    fn = int(np.sum((preds == 0) & (y == 1)))

    actual_fpr = float(fp / max(1, len(neg_scores)))
    achieved_recall = float(tp / max(1, tp + fn)) if len(pos_scores) > 0 else 0.0
    achieved_precision = float(tp / max(1, tp + fp)) if (tp + fp) > 0 else 0.0
    expected_fa_day = actual_fpr * float(benign_flows_per_day)

    return {
        "threshold": round(tau, 4),
        "max_fpr_target": round(max_fpr, 6),
        "actual_fpr": round(actual_fpr, 6),
        "expected_false_alerts_per_day": round(expected_fa_day, 2),
        "achieved_recall": round(achieved_recall, 4),
        "achieved_precision": round(achieved_precision, 4),
    }


class CalibratedStackDetector:
    """
    Two-stage calibrated detector:
      1) Calibrated LightGBM (or HistGradientBoostingClassifier fallback) on Zeek features
      2) Unsupervised IsolationForest anomaly score
      3) Logistic meta-stacker combining (rule_score, lgbm_prob, if_score)
    """

    def __init__(self, random_state: int = 42, calibration_method: str = "isotonic"):
        self.random_state = random_state
        self.calibration_method = calibration_method
        self.base_gbdt = None
        self.tree_explainer_model = None
        self.calibrated_gbdt: Optional[CalibratedClassifierCV] = None
        self.iso_forest: Optional[IsolationForest] = None
        self.stacker: Optional[LogisticRegression] = None
        self._benign_baseline: Optional[np.ndarray] = None
        self.threshold: float = 0.5
        self.backend_name: str = "lightgbm" if HAS_LIGHTGBM else "hist_gbdt"

    def _make_gbdt(self):
        if HAS_LIGHTGBM:
            return LGBMClassifier(
                n_estimators=80,
                learning_rate=0.08,
                num_leaves=31,
                min_child_samples=5,
                random_state=self.random_state,
                verbose=-1,
            )
        return HistGradientBoostingClassifier(
            max_iter=80,
            learning_rate=0.08,
            max_leaf_nodes=31,
            min_samples_leaf=5,
            random_state=self.random_state,
        )

    def fit(
        self,
        flows: Sequence[Dict[str, Any]],
        y_true: Sequence[int],
        rule_scores: Optional[Sequence[float]] = None,
        max_false_alerts_per_day: float = 20.0,
    ) -> Dict[str, Any]:
        X = extract_zeek_feature_matrix(flows)
        y = np.asarray(y_true, dtype=int)
        r_scores = (
            np.asarray(rule_scores, dtype=float)
            if rule_scores is not None
            else np.zeros(len(y), dtype=float)
        )

        self.base_gbdt = self._make_gbdt()
        min_class_count = int(min(np.sum(y == 0), np.sum(y == 1)))
        cv_folds = 3 if min_class_count >= 3 else 2
        effective_method = (
            self.calibration_method
            if (self.calibration_method == "sigmoid" or min_class_count >= 5)
            else "sigmoid"
        )
        # Fit final calibrated GBDT on full training data for inference
        self.calibration_method = effective_method
        self.calibrated_gbdt = CalibratedClassifierCV(
            estimator=self.base_gbdt,
            method=effective_method,
            cv=cv_folds,
        )
        self.calibrated_gbdt.fit(X, y)

        # Reuse a fitted fold estimator from calibrated_gbdt for TreeSHAP when available
        # (falls back to fitting an uncalibrated model only if unavailable)
        cal_clfs = getattr(self.calibrated_gbdt, "calibrated_classifiers_", None)
        if cal_clfs and getattr(cal_clfs[0], "estimator", None) is not None:
            self.tree_explainer_model = cal_clfs[0].estimator
        else:
            self.tree_explainer_model = self._make_gbdt()
            self.tree_explainer_model.fit(X, y)

        # Fit unsupervised IsolationForest on benign subset (or all if no benign)
        X_benign = X[y == 0] if np.any(y == 0) else X
        self._benign_baseline = np.median(X_benign, axis=0)
        self.iso_forest = IsolationForest(
            n_estimators=100,
            contamination=0.05,
            random_state=self.random_state,
        )
        self.iso_forest.fit(X_benign)

        # Compute out-of-fold (OOF) predictions to avoid in-sample leakage when training stacker & choosing threshold
        from sklearn.model_selection import StratifiedKFold
        lgbm_oof = np.zeros(len(y), dtype=float)
        if_oof = np.zeros(len(y), dtype=float)
        can_oof = cv_folds >= 2 and min_class_count >= 2
        if can_oof:
            skf = StratifiedKFold(n_splits=cv_folds, shuffle=True, random_state=self.random_state)
            for tr_idx, va_idx in skf.split(X, y):
                X_tr, y_tr = X[tr_idx], y[tr_idx]
                X_va = X[va_idx]

                fold_gbdt = self._make_gbdt()
                fold_gbdt.fit(X_tr, y_tr)
                lgbm_oof[va_idx] = fold_gbdt.predict_proba(X_va)[:, 1]

                X_tr_benign = X_tr[y_tr == 0] if np.any(y_tr == 0) else X_tr
                fold_iso = IsolationForest(
                    n_estimators=100,
                    contamination=0.05,
                    random_state=self.random_state,
                )
                fold_iso.fit(X_tr_benign)
                if_oof[va_idx] = np.clip(0.5 - fold_iso.decision_function(X_va), 0.0, 1.0)
        else:
            lgbm_oof = self.calibrated_gbdt.predict_proba(X)[:, 1]
            if_oof = self._iso_scores(X)

        meta_X = np.column_stack([r_scores, lgbm_oof, if_oof])
        self.stacker = LogisticRegression(random_state=self.random_state)
        self.stacker.fit(meta_X, y)

        if can_oof:
            stacked_oof = np.zeros(len(y), dtype=float)
            for tr_idx, va_idx in skf.split(meta_X, y):
                fold_stacker = LogisticRegression(random_state=self.random_state)
                fold_stacker.fit(meta_X[tr_idx], y[tr_idx])
                stacked_oof[va_idx] = fold_stacker.predict_proba(meta_X[va_idx])[:, 1]
            stacked_probs = stacked_oof
        else:
            stacked_probs = self.stacker.predict_proba(meta_X)[:, 1]

        budget = select_alert_budget_threshold(
            y, stacked_probs, max_false_alerts_per_day=max_false_alerts_per_day
        )
        self.threshold = budget["threshold"]

        return {
            "backend": self.backend_name,
            "calibration_method": self.calibration_method,
            "brier_score": round(float(brier_score_loss(y, stacked_probs)), 4),
            "samples": len(y),
            "budget": budget,
            "pr_auc": round(float(average_precision_score(y, stacked_probs)), 4),
            "oof_evaluated": can_oof,
        }

    def _iso_scores(self, X: np.ndarray) -> np.ndarray:
        if self.iso_forest is None:
            return np.zeros(len(X), dtype=float)
        raw = self.iso_forest.decision_function(X)
        return np.clip(0.5 - raw, 0.0, 1.0)

    def predict_proba(
        self,
        flows: Sequence[Dict[str, Any]],
        rule_scores: Optional[Sequence[float]] = None,
    ) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        """Returns (stacked_prob, lgbm_prob, iso_score)."""
        X = extract_zeek_feature_matrix(flows)
        r_scores = (
            np.asarray(rule_scores, dtype=float)
            if rule_scores is not None
            else np.zeros(len(flows), dtype=float)
        )
        lgbm_probs = self.calibrated_gbdt.predict_proba(X)[:, 1]
        if_scores = self._iso_scores(X)
        meta_X = np.column_stack([r_scores, lgbm_probs, if_scores])
        stacked = self.stacker.predict_proba(meta_X)[:, 1]
        return stacked, lgbm_probs, if_scores

    def explain_flow(
        self,
        flow: Dict[str, Any],
        rule_score: float = 0.0,
        top_k: int = 3,
    ) -> Dict[str, Any]:
        """Return calibrated probability plus real TreeSHAP/SHAP feature explanations."""
        stacked, lgbm_probs, if_scores = self.predict_proba([flow], rule_scores=[rule_score])
        X_row = extract_zeek_feature_matrix([flow])[0]
        attributions = explain_with_treeshap(
            self.tree_explainer_model,
            X_row,
            ZEEK_FEATURE_NAMES,
            baseline_row=self._benign_baseline,
            top_k=top_k,
        )
        for item in attributions:
            if "plain_language" not in item:
                item["plain_language"] = format_feature_sentence(
                    item["feature"], item["value"], item["shap_value"]
                )
        return {
            "calibrated_probability": round(float(stacked[0]), 4),
            "lgbm_isotonic_probability": round(float(lgbm_probs[0]), 4),
            "isolation_forest_score": round(float(if_scores[0]), 4),
            "calibration_method": self.calibration_method,
            "top_explanations": attributions,
        }


def compare_vs_isolation_forest(
    train_flows: Sequence[Dict[str, Any]],
    train_labels: Sequence[int],
    test_flows: Sequence[Dict[str, Any]],
    test_labels: Sequence[int],
    max_false_alerts_per_day: float = 20.0,
) -> Dict[str, Any]:
    """Benchmark CalibratedStackDetector vs IsolationForest alone on a time-split test set."""
    detector = CalibratedStackDetector()
    train_summary = detector.fit(
        train_flows, train_labels, max_false_alerts_per_day=max_false_alerts_per_day
    )
    stacked_probs, lgbm_probs, if_scores = detector.predict_proba(test_flows)
    y_test = np.asarray(test_labels, dtype=int)

    stack_pr_auc = float(average_precision_score(y_test, stacked_probs))
    if_pr_auc = float(average_precision_score(y_test, if_scores))
    stack_budget = select_alert_budget_threshold(
        y_test, stacked_probs, max_false_alerts_per_day=max_false_alerts_per_day
    )
    if_budget = select_alert_budget_threshold(
        y_test, if_scores, max_false_alerts_per_day=max_false_alerts_per_day
    )

    return {
        "backend": detector.backend_name,
        "train_summary": train_summary,
        "calibrated_stack": {
            "pr_auc": round(stack_pr_auc, 4),
            **stack_budget,
        },
        "isolation_forest_only": {
            "pr_auc": round(if_pr_auc, 4),
            **if_budget,
        },
        "pr_auc_gain": round(stack_pr_auc - if_pr_auc, 4),
    }

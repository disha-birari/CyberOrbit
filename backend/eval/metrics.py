import math
import random
from typing import Any, Dict, List, Optional, Sequence, Tuple

from sklearn.metrics import average_precision_score, precision_recall_curve, roc_auc_score


def bayes_adjusted_precision(tpr: float, fpr: float, prevalence: float) -> float:
    """Computes precision = TPR*pi / (TPR*pi + FPR*(1-pi)) at target attack prevalence."""
    if prevalence <= 0.0 or prevalence >= 1.0:
        return 0.0
    denom = tpr * prevalence + fpr * (1.0 - prevalence)
    if denom <= 0.0:
        return 0.0
    return round((tpr * prevalence) / denom, 4)


def precision_at_target_recall(
    y_true: Sequence[int],
    y_scores: Sequence[float],
    target_recall: float = 0.90,
) -> Dict[str, float]:
    """Finds the operating threshold achieving >= target_recall with highest precision."""
    n_pos = sum(1 for y in y_true if y == 1)
    n_neg = sum(1 for y in y_true if y == 0)
    if n_pos == 0 or n_neg == 0:
        return {"precision": 0.0, "recall": 0.0, "fpr": 0.0, "threshold": 0.5}

    precisions, recalls, thresholds = precision_recall_curve(y_true, y_scores)
    best_idx = 0
    best_prec = -1.0
    for idx, rec in enumerate(recalls):
        if rec >= target_recall and precisions[idx] >= best_prec:
            best_prec = float(precisions[idx])
            best_idx = idx

    thresh = float(thresholds[best_idx]) if best_idx < len(thresholds) else 0.0
    preds = [1 if s >= thresh else 0 for s in y_scores]
    tp = sum(1 for yt, yp in zip(y_true, preds) if yt == 1 and yp == 1)
    fp = sum(1 for yt, yp in zip(y_true, preds) if yt == 0 and yp == 1)
    achieved_recall = tp / n_pos
    achieved_prec = tp / max(1, tp + fp)
    fpr = fp / n_neg

    return {
        "precision": round(achieved_prec, 4),
        "recall": round(achieved_recall, 4),
        "fpr": round(fpr, 6),
        "threshold": round(thresh, 6),
    }


def compute_binary_metrics(
    y_true: Sequence[int],
    y_scores: Sequence[float],
    target_recall: float = 0.90,
    events_per_day: int = 100_000,
) -> Dict[str, Any]:
    n_pos = sum(1 for y in y_true if y == 1)
    n_neg = sum(1 for y in y_true if y == 0)
    prevalence = n_pos / max(1, len(y_true))

    if n_pos == 0 or n_neg == 0:
        return {
            "count": len(y_true),
            "positives": n_pos,
            "negatives": n_neg,
            "prevalence": round(prevalence, 6),
            "pr_auc": 0.0,
            "roc_auc": 0.0,
            "precision_at_recall_90": 0.0,
            "achieved_recall": 0.0,
            "fpr_at_recall_90": 0.0,
            "false_alerts_per_day": 0.0,
            "threshold": 0.5,
        }

    pr_auc = float(average_precision_score(y_true, y_scores))
    roc_auc = float(roc_auc_score(y_true, y_scores))
    op = precision_at_target_recall(y_true, y_scores, target_recall=target_recall)

    return {
        "count": len(y_true),
        "positives": n_pos,
        "negatives": n_neg,
        "prevalence": round(prevalence, 6),
        "pr_auc": round(pr_auc, 4),
        "roc_auc": round(roc_auc, 4),
        "precision_at_recall_90": op["precision"],
        "achieved_recall": op["recall"],
        "fpr_at_recall_90": op["fpr"],
        "false_alerts_per_day": round(op["fpr"] * events_per_day, 2),
        "threshold": op["threshold"],
    }


def subsample_to_prevalence(
    y_true: Sequence[int],
    y_scores: Sequence[float],
    target_prevalence: float,
    seed: int = 42,
) -> Tuple[List[int], List[float], bool]:
    """
    Subsamples positive (attack) flows without replacement to achieve target_prevalence.
    Never synthesizes flows. Returns (y_true_sub, y_scores_sub, resampled_flag).
    """
    pos_idx = [i for i, y in enumerate(y_true) if y == 1]
    neg_idx = [i for i, y in enumerate(y_true) if y == 0]
    if not pos_idx or not neg_idx:
        return list(y_true), list(y_scores), False

    current_prev = len(pos_idx) / len(y_true)
    if current_prev <= target_prevalence:
        return list(y_true), list(y_scores), False

    desired_pos = max(1, int(math.floor((target_prevalence * len(neg_idx)) / (1.0 - target_prevalence))))
    rng = random.Random(seed)
    chosen_pos = rng.sample(pos_idx, min(desired_pos, len(pos_idx)))
    combined = sorted(neg_idx + chosen_pos)
    return [y_true[i] for i in combined], [y_scores[i] for i in combined], True


def bootstrap_ci(
    y_true: Sequence[int],
    y_scores: Sequence[float],
    metric_fn,
    n_boot: int = 200,
    seed: int = 42,
) -> Tuple[float, float]:
    """Computes 95% bootstrap confidence interval (2.5th, 97.5th percentile)."""
    n = len(y_true)
    if n < 10 or sum(y_true) == 0 or sum(y_true) == n:
        val = float(metric_fn(y_true, y_scores))
        return round(val, 4), round(val, 4)

    rng = random.Random(seed)
    vals: List[float] = []
    for _ in range(n_boot):
        idxs = [rng.randrange(n) for _ in range(n)]
        yt = [y_true[i] for i in idxs]
        ys = [y_scores[i] for i in idxs]
        if sum(yt) == 0 or sum(yt) == len(yt):
            continue
        vals.append(float(metric_fn(yt, ys)))

    if not vals:
        val = float(metric_fn(y_true, y_scores))
        return round(val, 4), round(val, 4)

    vals.sort()
    lo = vals[max(0, int(0.025 * len(vals)))]
    hi = vals[min(len(vals) - 1, int(0.975 * len(vals)))]
    return round(lo, 4), round(hi, 4)


def evaluate_at_prevalences(
    y_true: Sequence[int],
    y_scores: Sequence[float],
    prevalences: Sequence[Optional[float]] = (None, 0.01, 0.001),
    seed: int = 42,
    n_boot: int = 200,
) -> Dict[str, Any]:
    """
    Evaluates detector scores at original prevalence and resampled 1% / 0.1% prevalences,
    including analytical Bayes precision adjustment and 95% bootstrap CIs on PR-AUC.
    """
    base = compute_binary_metrics(y_true, y_scores)
    pr_lo, pr_hi = bootstrap_ci(
        y_true,
        y_scores,
        lambda yt, ys: average_precision_score(yt, ys),
        n_boot=n_boot,
        seed=seed,
    )
    base["pr_auc_ci95"] = [pr_lo, pr_hi]

    results: Dict[str, Any] = {"original": base}
    for prev in prevalences:
        if prev is None:
            continue
        key = f"{prev * 100:.1f}%"
        yt_sub, ys_sub, did_resample = subsample_to_prevalence(y_true, y_scores, prev, seed=seed)
        sub_metrics = compute_binary_metrics(yt_sub, ys_sub)
        sub_metrics["resampled"] = did_resample
        sub_metrics["bayes_adjusted_precision_at_recall_90"] = bayes_adjusted_precision(
            base["achieved_recall"], base["fpr_at_recall_90"], prev
        )
        results[key] = sub_metrics

    return results

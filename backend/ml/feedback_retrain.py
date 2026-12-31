"""Feed analyst verdicts into retraining through the existing ModelRegistry promotion gate.

Usage:
    python -m backend.ml.feedback_retrain --verdicts path/to/verdicts.json --tenant-id team-a --actor alice@team.sec
"""
from __future__ import annotations

import argparse
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from sklearn.metrics import average_precision_score, recall_score
from sklearn.model_selection import train_test_split

from backend.ml.lgbm.train import CalibratedStackDetector
from backend.ml.registry import ModelRegistry

POSITIVE_VERDICTS = {"TRUE_POSITIVE", "CONFIRMED", "MITIGATED", "ATTACK", "ESCALATE", "1"}
NEGATIVE_VERDICTS = {"FALSE_POSITIVE", "DISMISSED", "BENIGN", "FALSE_ALARM", "0"}


def parse_verdict_label(raw_verdict: Any) -> Optional[int]:
    """Map an analyst alert verdict string to a binary label (1=attack, 0=benign)."""
    v = str(raw_verdict or "").strip().upper()
    if v in POSITIVE_VERDICTS:
        return 1
    if v in NEGATIVE_VERDICTS:
        return 0
    return None


def prepare_verdict_dataset(records: Sequence[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[int]]:
    flows: List[Dict[str, Any]] = []
    labels: List[int] = []
    for rec in records:
        label = parse_verdict_label(rec.get("verdict") or rec.get("status"))
        if label is None:
            continue
        flow = rec.get("flow") if isinstance(rec.get("flow"), dict) else rec
        flows.append({
            "bytes_in": float(flow.get("bytes_in", 0.0) or 0.0),
            "bytes_out": float(flow.get("bytes_out", 0.0) or 0.0),
            "packets_in": float(flow.get("packets_in", 0.0) or 0.0),
            "packets_out": float(flow.get("packets_out", 0.0) or 0.0),
            "duration": float(flow.get("duration", 0.0) or 0.0),
            "destination_port": int(flow.get("destination_port", 0) or 0),
            "conn_state": str(flow.get("conn_state") or "SF"),
        })
        labels.append(label)
    return flows, labels


def retrain_from_verdicts(
    verdict_records: Sequence[Dict[str, Any]],
    *,
    registry: Optional[ModelRegistry] = None,
    tenant_id: Optional[str] = None,
    actor: str = "analyst-feedback",
    version: Optional[str] = None,
    min_samples: int = 20,
    benign_sanity_flows: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Train a candidate model from analyst verdicts and gate promotion through ModelRegistry."""
    flows, labels = prepare_verdict_dataset(verdict_records)
    if len(flows) < min_samples:
        return {
            "ok": False,
            "promoted": False,
            "reason": f"Need at least {min_samples} labeled verdicts (got {len(flows)}).",
        }
    if len(set(labels)) < 2:
        return {
            "ok": False,
            "promoted": False,
            "reason": "Need both positive (TRUE_POSITIVE) and negative (FALSE_POSITIVE) verdicts.",
        }

    reg = registry or ModelRegistry(tenant_id=tenant_id)
    cand_version = version or f"feedback-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"

    x_train, x_eval, y_train, y_eval = train_test_split(
        flows, labels, test_size=0.3, random_state=42, stratify=labels
    )

    model = CalibratedStackDetector()
    model.fit(x_train, y_train)
    stacked_probs, _lgbm_probs, _iso_scores = model.predict_proba(x_eval)
    scores = [float(s) for s in stacked_probs]
    preds = [1 if s >= model.threshold else 0 for s in scores]

    pr_auc = float(average_precision_score(y_eval, scores))
    recall = float(recall_score(y_eval, preds, zero_division=0))

    if benign_sanity_flows:
        sanity_probs, _, _ = model.predict_proba(list(benign_sanity_flows))
        sanity_fp = sum(1 for s in sanity_probs if float(s) >= model.threshold) / max(1, len(sanity_probs))
    else:
        neg_indices = [i for i, y in enumerate(y_eval) if y == 0]
        sanity_fp = (
            sum(1 for i in neg_indices if preds[i] == 1) / max(1, len(neg_indices))
            if neg_indices
            else 0.0
        )

    metrics = {
        "pr_auc": round(pr_auc, 4),
        "recall": round(recall, 4),
        "sanity_fp_rate": round(float(sanity_fp), 4),
        "labeled_verdicts": len(flows),
        "eval_samples": len(y_eval),
    }

    cand_artifact = str(reg.model_dir / "candidates" / f"{cand_version}.pkl")
    candidate = reg.register_shadow(
        version=cand_version,
        metrics_json=metrics,
        model_type="calibrated_stack_feedback",
        threshold=float(model.threshold),
        artifact_path=cand_artifact,
    )
    gate_result = reg.attempt_promote(candidate["id"], actor=actor)
    return {
        "ok": True,
        "version": cand_version,
        "metrics": metrics,
        "promoted": bool(gate_result.get("promoted")),
        "gate": gate_result.get("gate"),
        "candidate_id": candidate["id"],
        "registry_path": str(reg.registry_path),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Retrain from analyst verdicts through the promotion gate")
    parser.add_argument("--verdicts", required=True, help="JSON file containing list of verdict records")
    parser.add_argument("--tenant-id", default="", help="Optional tenant ID for isolated registry")
    parser.add_argument("--actor", default="analyst-feedback", help="Actor recorded on promotion")
    args = parser.parse_args()

    records = json.loads(Path(args.verdicts).read_text(encoding="utf-8"))
    result = retrain_from_verdicts(
        records,
        tenant_id=args.tenant_id or None,
        actor=args.actor,
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

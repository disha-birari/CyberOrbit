"""Evaluate CyberOrbit detectors on public labelled CSV datasets (CIC-IDS2017 or UNSW-NB15).

Usage:
    python -m backend.eval.eval_public_csv --csv path/to/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
    python -m backend.eval.eval_public_csv --csv path/to/UNSW_NB15_testing-set.csv --events-per-day 100000
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split

from backend.ml.lgbm.train import CalibratedStackDetector


def _to_float(val: Any, default: float = 0.0) -> float:
    try:
        x = float(str(val).strip())
        if x != x or x in (float("inf"), float("-inf")):
            return default
        return x
    except (TypeError, ValueError):
        return default


def _detect_schema(headers: List[str]) -> str:
    norm = {h.strip().lower() for h in headers}
    if "flow duration" in norm and "label" in norm:
        return "cicids2017"
    if "sbytes" in norm and "dbytes" in norm and "label" in norm:
        return "unsw_nb15"
    raise ValueError(
        f"Unrecognized CSV schema. Expected CIC-IDS2017 ('Flow Duration', 'Label') "
        f"or UNSW-NB15 ('sbytes', 'dbytes', 'label'). Found: {sorted(list(norm))[:12]}"
    )


def load_public_csv(csv_path: Path, max_rows: int = 50_000) -> Tuple[str, List[Dict[str, Any]], List[int]]:
    flows: List[Dict[str, Any]] = []
    labels: List[int] = []
    with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise ValueError(f"Empty CSV header: {csv_path}")
        schema = _detect_schema(reader.fieldnames)
        for row in reader:
            if len(flows) >= max_rows:
                break
            clean = {k.strip().lower(): v for k, v in row.items() if k is not None}
            if schema == "cicids2017":
                raw_label = str(clean.get("label", "")).strip().upper()
                if not raw_label:
                    continue
                y = 0 if raw_label == "BENIGN" else 1
                dur_us = _to_float(clean.get("flow duration"))
                dur_s = max(0.0, dur_us / 1_000_000.0)
                flows.append({
                    "bytes_in": max(0.0, _to_float(clean.get("total length of fwd packets"))),
                    "bytes_out": max(0.0, _to_float(clean.get("total length of bwd packets"))),
                    "packets_in": max(0.0, _to_float(clean.get("total fwd packets"))),
                    "packets_out": max(0.0, _to_float(clean.get("total backward packets"))),
                    "duration": dur_s,
                    "destination_port": int(_to_float(clean.get("destination port"))),
                    "conn_state": "SF",
                })
            else:
                raw_label = str(clean.get("label", "")).strip()
                if raw_label not in {"0", "1"}:
                    continue
                y = int(raw_label)
                flows.append({
                    "bytes_in": max(0.0, _to_float(clean.get("sbytes"))),
                    "bytes_out": max(0.0, _to_float(clean.get("dbytes"))),
                    "packets_in": max(0.0, _to_float(clean.get("spkts"))),
                    "packets_out": max(0.0, _to_float(clean.get("dpkts"))),
                    "duration": max(0.0, _to_float(clean.get("dur"))),
                    "destination_port": int(_to_float(clean.get("dsport", 0))),
                    "conn_state": str(clean.get("state") or "SF"),
                })
            labels.append(y)
    return schema, flows, labels


def evaluate(csv_path: Path, max_rows: int = 50_000, events_per_day: int = 100_000) -> Dict[str, Any]:
    schema, flows, labels = load_public_csv(csv_path, max_rows=max_rows)
    if len(set(labels)) < 2:
        raise ValueError("Dataset slice must contain both benign (0) and attack (1) rows.")

    x_train, x_tmp, y_train, y_tmp = train_test_split(
        flows, labels, test_size=0.4, random_state=42, stratify=labels
    )
    x_val, x_test, y_val, y_test = train_test_split(
        x_tmp, y_tmp, test_size=0.5, random_state=42, stratify=y_tmp
    )

    model = CalibratedStackDetector()
    model.fit(x_train, y_train)
    stacked_probs, _lgbm_probs, _iso_scores = model.predict_proba(x_test)
    scores = [float(s) for s in stacked_probs]
    preds = [1 if s >= model.threshold else 0 for s in scores]

    tn = sum(1 for yt, yp in zip(y_test, preds) if yt == 0 and yp == 0)
    fp = sum(1 for yt, yp in zip(y_test, preds) if yt == 0 and yp == 1)
    fn = sum(1 for yt, yp in zip(y_test, preds) if yt == 1 and yp == 0)
    tp = sum(1 for yt, yp in zip(y_test, preds) if yt == 1 and yp == 1)
    fpr = fp / max(1, fp + tn)

    return {
        "schema": schema,
        "csv": str(csv_path),
        "total_rows_loaded": len(flows),
        "split": {"train": len(x_train), "val": len(x_val), "test": len(x_test)},
        "confusion_matrix": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "threshold": round(float(model.threshold), 6),
        "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y_test, preds, zero_division=0)), 4),
        "pr_auc": round(float(average_precision_score(y_test, scores)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, scores)), 4),
        "fpr": round(float(fpr), 6),
        "events_per_day_assumed": events_per_day,
        "false_alerts_per_day": round(float(fpr * events_per_day), 2),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate CyberOrbit on CIC-IDS2017 or UNSW-NB15 CSV")
    parser.add_argument("--csv", required=True, help="Path to CIC-IDS2017 or UNSW-NB15 CSV file")
    parser.add_argument("--max-rows", type=int, default=50_000, help="Maximum rows to load (default: 50000)")
    parser.add_argument("--events-per-day", type=int, default=100_000, help="Traffic rate for FA/day calculation")
    parser.add_argument("--out", default="", help="Optional JSON output path")
    args = parser.parse_args()

    report = evaluate(Path(args.csv), max_rows=args.max_rows, events_per_day=args.events_per_day)
    rendered = json.dumps(report, indent=2)
    print(rendered)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

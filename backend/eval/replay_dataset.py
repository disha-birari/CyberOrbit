import argparse
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from backend.eval.label_zeek import (
    AttackWindow,
    CICIDS2017_PROVENANCE,
    label_zeek_flows,
    parse_zeek_conn_log,
    time_split_flows,
    verify_no_split_leakage,
)
from backend.eval.metrics import evaluate_at_prevalences
from backend.ml.detector import MLDetector

RESULTS_DIR = Path(__file__).resolve().parent / "results"


def run_zeek_on_pcap(pcap_path: Path, output_dir: Path, zeek_image: str = "zeek/zeek:latest") -> Path:
    """
    Runs Zeek in offline pcap mode via Docker (`zeek -r`) and returns path to conn.log.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{pcap_path.resolve().parent}:/pcaps:ro",
        "-v",
        f"{output_dir.resolve()}:/out",
        "-w",
        "/out",
        zeek_image,
        "zeek",
        "-r",
        f"/pcaps/{pcap_path.name}",
    ]
    subprocess.run(cmd, check=True, timeout=300)
    return output_dir / "conn.log"


def score_flows_with_isolation_forest(
    flows: Sequence[Dict[str, Any]],
    detector: Optional[MLDetector] = None,
) -> List[float]:
    """
    Scores flows using ONLY Zeek-derivable numeric features (no IP, timestamp, or uid leakage).
    Returns anomaly scores normalized to [0, 1] where higher means more anomalous.
    """
    det = detector or MLDetector()
    scores: List[float] = []
    for flow in flows:
        # Explicitly drop identifiers (source_ip, destination_ip, ts, uid, flow_hash)
        feature_input = {
            "bytes_in": float(flow.get("bytes_in", 0.0)),
            "bytes_out": float(flow.get("bytes_out", 0.0)),
            "packets_in": float(flow.get("packets_in", 0.0)),
            "packets_out": float(flow.get("packets_out", 0.0)),
            "duration": float(flow.get("duration", 0.0)),
            "destination_port": int(flow.get("destination_port", 0)),
        }
        pred = det.detect_anomaly(feature_input)
        scores.append(round(float(pred.get("anomaly_score", 0.0)), 6))
    return scores


def evaluate_zeek_log(
    conn_log_path: Path,
    attack_windows: Sequence[AttackWindow],
    dataset_name: str = "CIC-IDS2017 (Corrected Labels)",
    output_path: Optional[Path] = None,
    seed: int = 42,
    detector: Optional[MLDetector] = None,
) -> Dict[str, Any]:
    """
    End-to-end leakage-safe evaluation on a Zeek conn.log:
    1. Parse Zeek TSV flows
    2. Label strictly via documented AttackWindow specs
    3. Chronological time-split (60% train / 20% val / 20% test)
    4. Run leakage audit (temporal order, zero duplicate flow_hashes, attacker-IP check)
    5. Evaluate IsolationForest on test split at original, 1%, and 0.1% prevalences
    """
    flows = parse_zeek_conn_log(conn_log_path)
    labeled = label_zeek_flows(flows, attack_windows)
    train_flows, val_flows, test_flows = time_split_flows(labeled, train_frac=0.6, val_frac=0.2)

    leakage_audit = verify_no_split_leakage(train_flows, test_flows, require_disjoint_attackers=False)

    y_true_test = [int(r["label"]) for r in test_flows]
    y_scores_test = score_flows_with_isolation_forest(test_flows, detector=detector)
    prevalence_metrics = evaluate_at_prevalences(y_true_test, y_scores_test, seed=seed)

    git_commit = _get_git_short_commit()
    scorecard = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "git_commit": git_commit,
        "dataset": dataset_name,
        "provenance": CICIDS2017_PROVENANCE if "CIC-IDS2017" in dataset_name else {"dataset": dataset_name},
        "conn_log": str(conn_log_path),
        "split": {
            "method": "chronological_time_split",
            "train_count": len(train_flows),
            "val_count": len(val_flows),
            "test_count": len(test_flows),
            "seed": seed,
        },
        "leakage_audit": leakage_audit,
        "models": {
            "isolation_forest_v1": prevalence_metrics,
        },
    }

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(scorecard, indent=2), encoding="utf-8")

    return scorecard


def _get_git_short_commit() -> str:
    try:
        out = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], text=True, timeout=5)
        return out.strip()
    except Exception:
        return "unknown"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CyberOrbit Leakage-Safe Zeek Evaluation Harness")
    parser.add_argument("--conn-log", required=True, help="Path to Zeek conn.log")
    parser.add_argument("--dataset", default="CIC-IDS2017 (Corrected Labels)", help="Dataset name")
    parser.add_argument("--out", default="", help="Optional output JSON path")
    args = parser.parse_args()

    out_file = Path(args.out) if args.out else RESULTS_DIR / f"{datetime.now(timezone.utc).strftime('%Y%m%d')}_eval.json"
    res = evaluate_zeek_log(
        conn_log_path=Path(args.conn_log),
        attack_windows=[],
        dataset_name=args.dataset,
        output_path=out_file,
    )
    print(json.dumps(res, indent=2))

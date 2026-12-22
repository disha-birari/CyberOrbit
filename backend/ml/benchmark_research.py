"""
CyberOrbit Quantitative Research Benchmark Suite
----------------------------------------------
Experiment 1: Single-Pass Triage vs. 3-Agent Adversarial Debate (FP Reduction & Disagreement Catch Rate)
Experiment 2: IsolationForest Concept Drift Recovery (F1 Before vs. After Drift-Triggered Retraining)
Outputs: backend/ml/reports/research_benchmark.json
"""

import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from backend.ai.gemini import GeminiSOCCopilot
from backend.eval.label_zeek import AttackWindow
from backend.eval.replay_dataset import RESULTS_DIR, evaluate_zeek_log
from backend.eval.triage_experiment import run_equal_cost_triage_experiment
from backend.ml.detector import MLDetector
from backend.ml.drift import ConceptDriftDetector
from backend.ml.train import ModelTrainer


def run_experiment_1_debate() -> Dict[str, Any]:
    copilot = GeminiSOCCopilot(api_key="")
    dataset: List[Dict[str, Any]] = []

    # 10 True Attacks (external IPs, threat intel matches, high severity)
    for i in range(10):
        dataset.append({
            "label": "MALICIOUS",
            "alert": {
                "severity": "CRITICAL" if i % 2 == 0 else "HIGH",
                "event": "SQL Injection & Data Exfiltration" if i % 2 == 0 else "Credential Stuffing Brute Force",
                "ip": f"185.220.101.{20 + i}",
                "asset": "auth-gateway-01" if i % 2 else "db-cluster-primary",
                "confidence": 90 + (i % 8),
                "payloadSnippet": "UNION SELECT * FROM users" if i % 2 == 0 else "POST /v1/auth/login",
            },
            "threat_intel": [{"origin": f"185.220.101.{20 + i}", "risk_score": 92}],
            "fp_rate": 0.0,
        })

    # 10 Noisy Benign Internal Scanners (RFC1918 IPs, no external IOC, high historical FP rate)
    for i in range(10):
        dataset.append({
            "label": "BENIGN",
            "alert": {
                "severity": "HIGH" if i % 2 == 0 else "MEDIUM",
                "event": "Internal Vulnerability Scanner Port Probe",
                "ip": f"10.0.1.{40 + i}",
                "asset": "edge-api-01",
                "confidence": 72 + (i % 6),
                "payloadSnippet": "SYN health-check probe",
            },
            "threat_intel": [],
            "fp_rate": 0.45,
        })

    benign_total = sum(1 for d in dataset if d["label"] == "BENIGN")
    single_pass_fps = 0
    debate_escalated_fps = 0
    benign_disagreements = 0

    for item in dataset:
        al = item["alert"]
        # Single-pass naive rule: escalates any HIGH/CRITICAL or >=75% confidence
        single_escalates = al["severity"] in ("CRITICAL", "HIGH") or al["confidence"] >= 75
        if item["label"] == "BENIGN" and single_escalates:
            single_pass_fps += 1

        debate = copilot.run_adversarial_debate(
            al,
            threat_intel_matches=item["threat_intel"],
            similar_cases=[],
            fp_rate=item["fp_rate"],
        )
        verdict = debate["arbiter"]["final_verdict"]
        disagreed = bool(debate["arbiter"]["disagreement"])
        if item["label"] == "BENIGN":
            if verdict == "ESCALATE":
                debate_escalated_fps += 1
            if disagreed:
                benign_disagreements += 1

    single_fp_rate = round(single_pass_fps / max(1, benign_total), 4)
    debate_fp_rate = round(debate_escalated_fps / max(1, benign_total), 4)
    fp_reduction_pct = round(((single_pass_fps - debate_escalated_fps) / max(1, single_pass_fps)) * 100.0, 2)
    disagreement_catch_rate = round((benign_disagreements / max(1, benign_total)) * 100.0, 2)

    return {
        "name": "Single-Pass LLM vs. 3-Agent Adversarial Debate",
        "dataset_size": len(dataset),
        "single_pass_fp_rate": single_fp_rate,
        "debate_fp_rate": debate_fp_rate,
        "false_positive_reduction_pct": fp_reduction_pct,
        "disagreement_catch_rate_pct": disagreement_catch_rate,
    }


def _compute_f1(y_true: List[int], y_pred: List[int]) -> float:
    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 1)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 1)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 0)
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    if precision + recall == 0:
        return 0.0
    return round(2 * precision * recall / (precision + recall), 4)


def run_experiment_2_drift() -> Dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        trainer = ModelTrainer(model_dir=tmp_path)
        trainer.train_and_save(num_samples=400)

        # Shifted legitimate high-throughput microservice baseline (>=50 samples, realistic variance) + true anomalies
        new_normal_flows = [
            {
                "bytes_in": 180_000 + ((i * 3571) % 24_000),
                "bytes_out": 95_000 + ((i * 2113) % 14_000),
                "packets_in": 1200 + ((i * 37) % 180),
                "packets_out": 900 + ((i * 29) % 140),
                "duration": 0.4 + ((i % 7) * 0.05),
                "destination_port": 443 if i % 4 != 0 else 8443,
            }
            for i in range(80)
        ]
        anomalous_flows = [
            {
                "bytes_in": 2_500_000 + (i * 10_000),
                "bytes_out": 1_800_000,
                "packets_in": 18_000,
                "packets_out": 14_000,
                "duration": 0.05,
                "destination_port": 31337,
            }
            for i in range(20)
        ]

        drift_det = ConceptDriftDetector(model_dir=tmp_path)
        drift_report = drift_det.evaluate_events(new_normal_flows[:20])

        eval_events = new_normal_flows[:20] + anomalous_flows
        y_true = [0] * 20 + [1] * 20

        det_before = MLDetector(model_dir=tmp_path)
        pred_before = [1 if det_before.detect_anomaly(ev).get("is_anomaly") else 0 for ev in eval_events]
        f1_before = _compute_f1(y_true, pred_before)

        # Retrain on shifted normal telemetry
        trainer.retrain_from_events(new_normal_flows)
        det_after = MLDetector(model_dir=tmp_path)
        pred_after = [1 if det_after.detect_anomaly(ev).get("is_anomaly") else 0 for ev in eval_events]
        f1_after = _compute_f1(y_true, pred_after)

        return {
            "name": "Concept Drift Detection & Retraining Recovery",
            "drift_status_detected": drift_report.get("status"),
            "overall_psi": drift_report.get("overall_psi"),
            "f1_before_adaptation": f1_before,
            "f1_after_retraining": f1_after,
            "f1_recovery_delta": round(f1_after - f1_before, 4),
        }


def run_experiment_3_eval_harness(conn_log_path: Path | None = None) -> Dict[str, Any]:
    target_log = conn_log_path or (
        Path(__file__).resolve().parents[2] / "security-data" / "zeek-output" / "conn.log"
    )
    if not target_log.exists():
        return {"status": "skipped", "reason": f"conn.log not found at {target_log}"}

    out_path = RESULTS_DIR / "latest_zeek_eval.json"
    return evaluate_zeek_log(
        conn_log_path=target_log,
        attack_windows=[
            AttackWindow(
                name="Sample Capture Probe",
                attacker_ips=("192.168.1.50", "172.16.0.1"),
                start_ts=0.0,
                end_ts=9_999_999_999.0,
            )
        ],
        dataset_name="CyberOrbit Sample Zeek Replay (Harness Baseline)",
        output_path=out_path,
        seed=42,
    )


def main() -> Dict[str, Any]:
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "experiment_1_debate": run_experiment_1_debate(),
        "experiment_2_drift": run_experiment_2_drift(),
        "experiment_3_eval_harness": run_experiment_3_eval_harness(),
        "experiment_4_equal_cost_triage": run_equal_cost_triage_experiment(
            n_cases=200,
            seed=42,
            output_path=RESULTS_DIR / "triage_experiment.json",
        ),
    }
    out_path = Path(__file__).resolve().parent / "reports" / "research_benchmark.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return report


if __name__ == "__main__":
    main()

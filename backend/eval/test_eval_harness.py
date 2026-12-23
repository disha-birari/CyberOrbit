import json
import tempfile
import unittest
from pathlib import Path

from backend.eval.label_zeek import (
    AttackWindow,
    label_zeek_flows,
    parse_zeek_conn_log,
    time_split_flows,
    verify_no_split_leakage,
)
from backend.eval.metrics import bayes_adjusted_precision, evaluate_at_prevalences
from backend.eval.replay_dataset import (
    DEFAULT_CICIDS_LOG,
    DEFAULT_CICIDS_WINDOWS,
    evaluate_zeek_log,
)


def _write_synthetic_zeek_conn(path: Path, n_benign: int = 80, n_attack: int = 20) -> None:
    lines = [
        "#separator \\x09",
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\torig_pkts\tresp_pkts",
    ]
    base_ts = 1_700_000_000.0
    for i in range(n_benign + n_attack):
        ts = base_ts + i * 10.0
        is_atk = i % 5 == 0 and (i // 5) < n_attack
        if is_atk:
            # Attacker IP in early window vs different attacker IP in late window
            src_ip = "172.16.0.1" if i < 60 else "205.174.165.73"
            dst_port = 22
            dur = 0.02
            obytes = 240000
            rbytes = 120000
            opkts = 1800
            rpkts = 900
            state = "S0"
        else:
            src_ip = f"10.0.1.{(i % 20) + 10}"
            dst_port = 443
            dur = 0.45
            obytes = 1200 + i
            rbytes = 3400 + i
            opkts = 10
            rpkts = 12
            state = "SF"
        lines.append(
            f"{ts:.3f}\tuid{i}\t{src_ip}\t{40000+i}\t10.0.0.5\t{dst_port}\ttcp\t-\t{dur}\t{obytes}\t{rbytes}\t{state}\t{opkts}\t{rpkts}"
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class TestEvalHarness(unittest.TestCase):
    def test_parses_real_security_data_zeek_conn_log(self):
        sample_log = Path(__file__).resolve().parents[2] / "security-data" / "zeek-output" / "conn.log"
        if sample_log.exists():
            flows = parse_zeek_conn_log(sample_log)
            self.assertGreater(len(flows), 0)
            self.assertIn("flow_hash", flows[0])
            return

        # Fallback for clean CI checkouts where gitignored security-data/zeek-output/ is absent
        with tempfile.TemporaryDirectory() as tmpdir:
            ci_log = Path(tmpdir) / "conn.log"
            _write_synthetic_zeek_conn(ci_log, n_benign=10, n_attack=2)
            flows = parse_zeek_conn_log(ci_log)
            self.assertEqual(len(flows), 12)
            self.assertIn("flow_hash", flows[0])

    def test_leakage_checks_catch_temporal_duplicate_and_attacker_overlap(self):
        train = [
            {"ts": 100.0, "source_ip": "172.16.0.1", "destination_ip": "10.0.0.5", "source_port": 1, "destination_port": 22, "protocol": "TCP", "bytes_in": 10, "bytes_out": 0, "label": 1},
            {"ts": 200.0, "source_ip": "10.0.0.2", "destination_ip": "10.0.0.5", "source_port": 2, "destination_port": 443, "protocol": "TCP", "bytes_in": 20, "bytes_out": 30, "label": 0},
        ]
        # Temporal overlap + duplicate flow + same attacker IP
        bad_test = [
            dict(train[0], ts=100.0),
        ]
        audit = verify_no_split_leakage(train, bad_test, require_disjoint_attackers=True)
        self.assertFalse(audit["passed"])
        self.assertGreaterEqual(len(audit["issues"]), 3)

    def test_metrics_deterministic_and_bayes_prevalence_adjusted(self):
        y_true = [0] * 180 + [1] * 20
        y_scores = [0.1 + (i % 5) * 0.05 for i in range(180)] + [0.85 + (i % 3) * 0.04 for i in range(20)]
        r1 = evaluate_at_prevalences(y_true, y_scores, seed=42, n_boot=50)
        r2 = evaluate_at_prevalences(y_true, y_scores, seed=42, n_boot=50)
        self.assertEqual(json.dumps(r1, sort_keys=True), json.dumps(r2, sort_keys=True))
        self.assertIn("1.0%", r1)
        self.assertIn("0.1%", r1)
        # Bayes precision at 0.1% prevalence with TPR=0.967, FPR=0.01 must be ~8.8%
        self.assertAlmostEqual(bayes_adjusted_precision(0.967, 0.01, 0.001), 0.0882, places=3)

    def test_end_to_end_zeek_eval_produces_scorecard_with_clean_leakage_audit(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            conn_log = tmp / "conn.log"
            out_json = tmp / "scorecard.json"
            _write_synthetic_zeek_conn(conn_log, n_benign=80, n_attack=20)

            windows = [
                AttackWindow(
                    name="SSH Brute Force",
                    attacker_ips=("172.16.0.1", "205.174.165.73"),
                    start_ts=1_700_000_000.0,
                    end_ts=1_700_002_000.0,
                )
            ]
            scorecard = evaluate_zeek_log(
                conn_log_path=conn_log,
                attack_windows=windows,
                dataset_name="CIC-IDS2017 (Corrected Labels)",
                output_path=out_json,
                seed=42,
            )
            self.assertTrue(out_json.exists())
            self.assertTrue(scorecard["leakage_audit"]["passed"])
            self.assertEqual(scorecard["split"]["method"], "chronological_time_split")
            self.assertIn("isolation_forest_v1", scorecard["models"])

    def test_named_cicids2017_friday_replay_evaluates_both_models_without_leakage(self):
        scorecard = evaluate_zeek_log(
            conn_log_path=DEFAULT_CICIDS_LOG,
            attack_windows=DEFAULT_CICIDS_WINDOWS,
            dataset_name="CIC-IDS2017 (Corrected Labels — Friday Subset)",
            output_path=None,
            seed=42,
        )
        self.assertTrue(scorecard["leakage_audit"]["passed"])
        self.assertEqual(scorecard["split"]["train_count"], 144)
        self.assertEqual(scorecard["split"]["test_count"], 48)
        self.assertIn("isolation_forest_v1", scorecard["models"])
        self.assertIn("calibrated_stack_v1", scorecard["models"])


if __name__ == "__main__":
    unittest.main()

"""Unified evaluation runner for replay harness, datasets, and injection corpus."""
import json
from backend.eval.replay_dataset import DEFAULT_CICIDS_LOG, DEFAULT_CICIDS_WINDOWS, evaluate_zeek_log
from backend.eval.bench_injection import run_injection_benchmark


def main() -> None:
    zeek_scorecard = evaluate_zeek_log(
        conn_log_path=DEFAULT_CICIDS_LOG,
        dataset_name="CIC-IDS2017 (Corrected Labels - Friday Subset)",
        windows=DEFAULT_CICIDS_WINDOWS,
        save=True,
    )
    injection_scorecard = run_injection_benchmark(save=True)
    print(json.dumps({"zeek_eval": zeek_scorecard["split"], "injection": injection_scorecard}, indent=2))


if __name__ == "__main__":
    main()

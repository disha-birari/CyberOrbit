"""eval: Replay harness, named datasets, and prompt-injection corpus."""
from backend.eval.replay_dataset import evaluate_zeek_log
from backend.eval.bench_injection import run_injection_benchmark

__all__ = ["evaluate_zeek_log", "run_injection_benchmark"]

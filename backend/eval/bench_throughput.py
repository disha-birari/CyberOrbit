"""Milestone 6.1: Throughput & Latency Benchmark across 1, 2, and 4 workers."""
import json
import os
import platform
import statistics
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from backend.detection.engine import DetectionEngine


RESULTS_PATH = Path(__file__).resolve().parent / "results" / "throughput_benchmark.json"


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return round(sorted_vals[idx], 3)


def _make_event(idx: int) -> Dict[str, Any]:
    return {
        "event_id": f"bench-{idx}",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": f"198.51.100.{(idx % 200) + 1}",
        "destination_ip": f"10.0.0.{(idx % 20) + 1}",
        "source_port": 40000 + (idx % 1000),
        "destination_port": 22 if idx % 10 == 0 else 443,
        "protocol": "TCP",
        "bytes_in": 450 + (idx % 500),
        "bytes_out": 1200 + (idx % 800),
        "packets_in": 6,
        "packets_out": 10,
        "duration": 0.12,
        "event_type": "conn",
        "source": "zeek",
    }


def run_single_benchmark(
    target_eps: int,
    workers: int,
    total_events: int = 200,
) -> Dict[str, Any]:
    """Replay events through DetectionEngine across `workers` threads and measure latency."""
    events = [_make_event(i) for i in range(total_events)]
    engines = [DetectionEngine() for _ in range(workers)]
    latencies_ms: List[float] = []

    def _process_slice(worker_idx: int, chunk: List[Dict[str, Any]]) -> List[float]:
        eng = engines[worker_idx]
        local_lat: List[float] = []
        for ev in chunk:
            t0 = time.perf_counter()
            eng.process_raw_events([ev], source_type="zeek")
            local_lat.append((time.perf_counter() - t0) * 1000.0)
        return local_lat

    chunks = [events[i::workers] for i in range(workers)]
    wall_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for res in pool.map(lambda args: _process_slice(*args), enumerate(chunks)):
            latencies_ms.extend(res)
    wall_sec = max(1e-6, time.perf_counter() - wall_start)

    latencies_ms.sort()
    achieved_eps = round(total_events / wall_sec, 1)
    sustainable = achieved_eps >= target_eps

    return {
        "target_eps": target_eps,
        "workers": workers,
        "events": total_events,
        "wall_sec": round(wall_sec, 4),
        "achieved_eps": achieved_eps,
        "sustainable": sustainable,
        "p50_ms": _percentile(latencies_ms, 50),
        "p95_ms": _percentile(latencies_ms, 95),
        "p99_ms": _percentile(latencies_ms, 99),
        "mean_ms": round(statistics.mean(latencies_ms), 3),
    }


def run_throughput_suite(save: bool = True) -> Dict[str, Any]:
    rates = [100, 500, 1000, 2000]
    worker_counts = [1, 2, 4]
    runs_per_cell = 3

    matrix: List[Dict[str, Any]] = []
    for w in worker_counts:
        for rate in rates:
            cell_runs = [run_single_benchmark(rate, w, total_events=120) for _ in range(runs_per_cell)]
            matrix.append(
                {
                    "workers": w,
                    "target_eps": rate,
                    "runs": runs_per_cell,
                    "median_achieved_eps": round(statistics.median(r["achieved_eps"] for r in cell_runs), 1),
                    "p50_ms": round(statistics.median(r["p50_ms"] for r in cell_runs), 3),
                    "p95_ms": round(statistics.median(r["p95_ms"] for r in cell_runs), 3),
                    "p99_ms": round(statistics.median(r["p99_ms"] for r in cell_runs), 3),
                    "sustainable": all(r["sustainable"] for r in cell_runs),
                }
            )

    max_sustainable_eps = max((m["target_eps"] for m in matrix if m["sustainable"]), default=0)
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "machine_specs": {
            "platform": platform.platform(),
            "processor": platform.processor(),
            "python_version": platform.python_version(),
            "cpu_count": os.cpu_count(),
        },
        "max_sustainable_eps": max_sustainable_eps,
        "matrix": matrix,
    }

    if save:
        RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)
        with open(RESULTS_PATH, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
    return report


if __name__ == "__main__":
    out = run_throughput_suite(save=True)
    print(json.dumps({"max_sustainable_eps": out["max_sustainable_eps"], "cells": len(out["matrix"])}, indent=2))

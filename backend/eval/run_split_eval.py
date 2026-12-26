"""Stratified train/test split evaluation for CyberOrbit detection + ML pipeline.

Outputs a 2x2 confusion matrix (TP, FN, FP, TN), Precision, Recall, F1, and FPR
on a held-out test split (never evaluated on training rows) to
backend/eval/results/split_eval_report.json.
"""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
from sklearn.ensemble import IsolationForest

from backend.detection.sigma_runner import SigmaRunner


def _build_labelled_dataset(seed: int = 42) -> List[Tuple[Dict[str, Any], int]]:
    rng = random.Random(seed)
    rows: List[Tuple[Dict[str, Any], int]] = []

    # 120 normal traffic / DNS / HTTP / SSH events (label = 0)
    normal_domains = ["api.github.com", "cdn.cloudflare.com", "updates.ubuntu.com", "auth.internal.local"]
    for i in range(120):
        kind = i % 3
        if kind == 0:
            rows.append((
                {
                    "event_type": "dns",
                    "source_ip": f"10.0.1.{10 + (i % 40)}",
                    "destination_ip": "8.8.8.8",
                    "destination_port": 53,
                    "protocol": "UDP",
                    "query": rng.choice(normal_domains),
                    "bytes_out": rng.randint(60, 240),
                    "bytes_in": rng.randint(120, 480),
                    "packets_out": rng.randint(1, 3),
                    "duration": rng.uniform(0.01, 0.2),
                },
                0,
            ))
        elif kind == 1:
            rows.append((
                {
                    "event_type": "http",
                    "source_ip": f"10.0.2.{10 + (i % 40)}",
                    "destination_ip": "10.0.10.20",
                    "destination_port": 443,
                    "protocol": "TCP",
                    "uri": "/api/v1/healthz",
                    "payload": "GET /api/v1/healthz HTTP/1.1",
                    "bytes_out": rng.randint(200, 900),
                    "bytes_in": rng.randint(400, 2500),
                    "packets_out": rng.randint(4, 12),
                    "duration": rng.uniform(0.02, 0.5),
                },
                0,
            ))
        else:
            rows.append((
                {
                    "event_type": "flow",
                    "source_ip": f"10.0.3.{10 + (i % 30)}",
                    "destination_ip": "10.0.20.15",
                    "destination_port": 22,
                    "protocol": "TCP",
                    "payload": "Accepted publickey for deploy",
                    "bytes_out": rng.randint(500, 3000),
                    "bytes_in": rng.randint(600, 4000),
                    "packets_out": rng.randint(8, 25),
                    "duration": rng.uniform(0.5, 4.0),
                },
                0,
            ))

    # 80 attack events across SQLi, DNS long-label tunneling, SSH brute-force, and high-volume exfil (label = 1)
    for i in range(80):
        kind = i % 4
        if kind == 0:
            rows.append((
                {
                    "event_type": "http",
                    "source_ip": f"198.51.100.{10 + (i % 20)}",
                    "destination_ip": "10.0.10.20",
                    "destination_port": 443,
                    "protocol": "TCP",
                    "uri": "/login?id=1",
                    "payload": "GET /login?id=1 UNION SELECT username,password FROM users",
                    "bytes_out": rng.randint(400, 1200),
                    "bytes_in": rng.randint(500, 3000),
                    "packets_out": rng.randint(6, 15),
                    "duration": rng.uniform(0.05, 0.6),
                },
                1,
            ))
        elif kind == 1:
            token = "".join(rng.choices("0123456789abcdef", k=42))
            rows.append((
                {
                    "event_type": "dns",
                    "source_ip": f"10.0.1.{50 + (i % 10)}",
                    "destination_ip": "8.8.4.4",
                    "destination_port": 53,
                    "protocol": "UDP",
                    "query": f"{token}.exfil.attacker.example",
                    "bytes_out": rng.randint(180, 500),
                    "bytes_in": rng.randint(120, 400),
                    "packets_out": rng.randint(2, 6),
                    "duration": rng.uniform(0.02, 0.3),
                },
                1,
            ))
        elif kind == 2:
            rows.append((
                {
                    "event_type": "ssh",
                    "source_ip": f"203.0.113.{10 + (i % 15)}",
                    "destination_ip": "10.0.20.15",
                    "destination_port": 22,
                    "protocol": "TCP",
                    "payload": "Failed password for invalid user admin from 203.0.113.10",
                    "bytes_out": rng.randint(300, 800),
                    "bytes_in": rng.randint(300, 900),
                    "packets_out": rng.randint(5, 14),
                    "duration": rng.uniform(0.2, 1.5),
                },
                1,
            ))
        else:
            rows.append((
                {
                    "event_type": "flow",
                    "source_ip": "10.0.1.99",
                    "destination_ip": "198.51.100.200",
                    "destination_port": 4444,
                    "protocol": "TCP",
                    "payload": "outbound bulk transfer",
                    "bytes_out": rng.randint(120_000, 500_000),
                    "bytes_in": rng.randint(200, 800),
                    "packets_out": rng.randint(150, 500),
                    "duration": rng.uniform(0.5, 3.0),
                },
                1,
            ))

    rng.shuffle(rows)
    return rows


def _extract_features(ev: Dict[str, Any]) -> List[float]:
    return [
        float(ev.get("bytes_out", 0)),
        float(ev.get("bytes_in", 0)),
        float(ev.get("packets_out", 0)),
        float(ev.get("duration", 0.0)),
        float(ev.get("destination_port", 0)),
    ]


def run_split_evaluation(seed: int = 42, train_ratio: float = 0.7) -> Dict[str, Any]:
    dataset = _build_labelled_dataset(seed=seed)
    normals = [r for r in dataset if r[1] == 0]
    attacks = [r for r in dataset if r[1] == 1]

    n_train = int(len(normals) * train_ratio)
    a_train = int(len(attacks) * train_ratio)

    train_set = normals[:n_train] + attacks[:a_train]
    test_set = normals[n_train:] + attacks[a_train:]

    # Train IsolationForest strictly on normal rows from the training split
    train_normal_x = np.array([_extract_features(ev) for ev, lbl in train_set if lbl == 0], dtype=float)
    iso = IsolationForest(contamination=0.02, random_state=seed)
    iso.fit(train_normal_x)

    rules_dir = Path(__file__).resolve().parents[1] / "detection" / "sigma_rules"
    sigma = SigmaRunner(rules_dir=rules_dir)

    tp = fn = fp = tn = 0
    for ev, actual in test_set:
        sigma_hit = len(sigma.evaluate_event(ev)) > 0
        ml_hit = int(iso.predict(np.array([_extract_features(ev)], dtype=float))[0]) == -1
        predicted = 1 if (sigma_hit or ml_hit) else 0

        if actual == 1 and predicted == 1:
            tp += 1
        elif actual == 1 and predicted == 0:
            fn += 1
        elif actual == 0 and predicted == 1:
            fp += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    report = {
        "split": {
            "seed": seed,
            "train_ratio": train_ratio,
            "train_size": len(train_set),
            "test_size": len(test_set),
        },
        "confusion_matrix": {
            "tp": tp,
            "fn": fn,
            "fp": fp,
            "tn": tn,
        },
        "metrics": {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
        },
    }

    out_path = Path(__file__).resolve().parent / "results" / "split_eval_report.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    result = run_split_evaluation()
    print(json.dumps(result, indent=2))

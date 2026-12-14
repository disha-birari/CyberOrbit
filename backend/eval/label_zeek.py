import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple


@dataclass(frozen=True)
class AttackWindow:
    """Documented attacker IP + time-window ground truth specification."""

    name: str
    attacker_ips: Tuple[str, ...]
    start_ts: float
    end_ts: float
    victim_ips: Tuple[str, ...] = ()
    label: int = 1


# Reference CIC-IDS2017 corrected ground-truth metadata note (Engelen et al. 2021, Lanvin et al. 2022)
CICIDS2017_PROVENANCE = {
    "dataset": "CIC-IDS2017 (Corrected Labels)",
    "references": [
        "Engelen, Rimmer, Joosen (IEEE S&P Workshops 2021)",
        "Lanvin et al. (CRiSIS 2022 / LNCS 13857)",
    ],
    "known_attacker_ips": ["172.16.0.1", "205.174.165.73"],
}

UNSW_NB15_PROVENANCE = {
    "dataset": "UNSW-NB15 (Zeek/Bro Replay)",
    "references": ["Moustafa & Slay (MilCIS 2015)"],
    "known_attacker_ips": ["175.45.176.0", "175.45.176.1", "175.45.176.2", "175.45.176.3"],
}


def parse_zeek_conn_log(log_path: Path) -> List[Dict[str, Any]]:
    """
    Parses a Zeek TSV conn.log into normalized flow dictionaries.
    Handles standard Zeek #separator, #fields, and #close directives.
    """
    if not log_path.exists():
        raise FileNotFoundError(f"Zeek conn.log not found: {log_path}")

    sep = "\t"
    fields: List[str] = []
    rows: List[Dict[str, Any]] = []

    with log_path.open("r", encoding="utf-8", errors="replace") as fh:
        for raw_line in fh:
            line = raw_line.rstrip("\r\n")
            if not line:
                continue
            if line.startswith("#separator"):
                token = line.split(" ", 1)[1].strip()
                sep = "\t" if token == "\\x09" else token
                continue
            if line.startswith("#fields"):
                fields = line.split(sep)[1:]
                continue
            if line.startswith("#"):
                continue
            if not fields:
                continue

            parts = line.split(sep)
            if len(parts) < len(fields):
                continue

            rec = dict(zip(fields, parts))
            orig_bytes = _to_float(rec.get("orig_bytes"), 0.0)
            resp_bytes = _to_float(rec.get("resp_bytes"), 0.0)
            orig_pkts = _to_float(rec.get("orig_pkts"), 0.0)
            resp_pkts = _to_float(rec.get("resp_pkts"), 0.0)
            duration = _to_float(rec.get("duration"), 0.0)
            ts = _to_float(rec.get("ts"), 0.0)

            flow = {
                "uid": rec.get("uid", ""),
                "ts": ts,
                "source_ip": rec.get("id.orig_h", "0.0.0.0"),
                "source_port": _to_int(rec.get("id.orig_p"), 0),
                "destination_ip": rec.get("id.resp_h", "0.0.0.0"),
                "destination_port": _to_int(rec.get("id.resp_p"), 0),
                "protocol": str(rec.get("proto", "tcp")).upper(),
                "service": rec.get("service", "-"),
                "conn_state": rec.get("conn_state", "-"),
                "duration": duration,
                "bytes_in": orig_bytes,
                "bytes_out": resp_bytes,
                "packets_in": orig_pkts,
                "packets_out": resp_pkts,
            }
            flow["flow_hash"] = compute_flow_hash(flow)
            rows.append(flow)

    rows.sort(key=lambda r: float(r.get("ts", 0.0)))
    return rows


def compute_flow_hash(flow: Dict[str, Any]) -> str:
    key = {
        "ts": round(float(flow.get("ts", 0.0)), 6),
        "src_ip": str(flow.get("source_ip", "")),
        "src_port": int(flow.get("source_port", 0)),
        "dst_ip": str(flow.get("destination_ip", "")),
        "dst_port": int(flow.get("destination_port", 0)),
        "proto": str(flow.get("protocol", "")),
        "bytes_in": float(flow.get("bytes_in", 0.0)),
        "bytes_out": float(flow.get("bytes_out", 0.0)),
    }
    return hashlib.sha256(json.dumps(key, sort_keys=True).encode("utf-8")).hexdigest()


def label_zeek_flows(
    flows: Sequence[Dict[str, Any]],
    attack_windows: Sequence[AttackWindow],
) -> List[Dict[str, Any]]:
    """
    Labels Zeek flows strictly from documented attacker IPs and attack time windows.
    """
    labeled: List[Dict[str, Any]] = []
    for flow in flows:
        item = dict(flow)
        ts = float(item.get("ts", 0.0))
        src_ip = str(item.get("source_ip", ""))
        dst_ip = str(item.get("destination_ip", ""))
        label = 0
        attack_name = "BENIGN"

        for win in attack_windows:
            if win.start_ts <= ts <= win.end_ts and src_ip in win.attacker_ips:
                if not win.victim_ips or dst_ip in win.victim_ips:
                    label = int(win.label)
                    attack_name = win.name
                    break

        item["label"] = label
        item["attack_category"] = attack_name
        labeled.append(item)
    return labeled


def time_split_flows(
    flows: Sequence[Dict[str, Any]],
    train_frac: float = 0.6,
    val_frac: float = 0.2,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Splits chronologically sorted flows into (train, validation, test) without shuffling.
    """
    ordered = sorted(flows, key=lambda r: float(r.get("ts", 0.0)))
    n = len(ordered)
    i_train = int(n * train_frac)
    i_val = int(n * (train_frac + val_frac))
    return ordered[:i_train], ordered[i_train:i_val], ordered[i_val:]


def verify_no_split_leakage(
    train_flows: Sequence[Dict[str, Any]],
    test_flows: Sequence[Dict[str, Any]],
    require_disjoint_attackers: bool = False,
) -> Dict[str, Any]:
    """
    Audits train/test splits for common security-ML leakage pitfalls (Arp et al. 2022):
    1. Chronological order (max train ts <= min test ts)
    2. Zero duplicate flow_hashes across splits
    3. Optional attacker-IP disjointness between train and test
    """
    issues: List[str] = []

    if train_flows and test_flows:
        max_train_ts = max(float(r.get("ts", 0.0)) for r in train_flows)
        min_test_ts = min(float(r.get("ts", 0.0)) for r in test_flows)
        if max_train_ts > min_test_ts:
            issues.append(f"Temporal leakage: max(train.ts)={max_train_ts} > min(test.ts)={min_test_ts}")

    train_hashes: Set[str] = {str(r.get("flow_hash") or compute_flow_hash(r)) for r in train_flows}
    test_hashes: Set[str] = {str(r.get("flow_hash") or compute_flow_hash(r)) for r in test_flows}
    dup_hashes = train_hashes & test_hashes
    if dup_hashes:
        issues.append(f"Duplicate flow_hash leakage: {len(dup_hashes)} identical flows across train and test")

    if require_disjoint_attackers:
        train_attackers = {str(r.get("source_ip")) for r in train_flows if int(r.get("label", 0)) == 1}
        test_attackers = {str(r.get("source_ip")) for r in test_flows if int(r.get("label", 0)) == 1}
        overlap = train_attackers & test_attackers
        if overlap:
            issues.append(f"Attacker-IP overlap across splits: {sorted(overlap)}")

    return {
        "passed": len(issues) == 0,
        "issues": issues,
        "train_count": len(train_flows),
        "test_count": len(test_flows),
    }


def _to_float(val: Any, default: float = 0.0) -> float:
    try:
        if val in (None, "", "-", "(empty)"):
            return default
        return float(val)
    except (TypeError, ValueError):
        return default


def _to_int(val: Any, default: int = 0) -> int:
    try:
        if val in (None, "", "-", "(empty)"):
            return default
        return int(float(val))
    except (TypeError, ValueError):
        return default

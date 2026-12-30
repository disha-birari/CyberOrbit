"""Leakage-safe Zeek-derivable feature extraction (excludes IPs, timestamps, and IDs)."""
from typing import Any, Dict, List, Sequence
import math
import numpy as np

ZEEK_FEATURE_NAMES: List[str] = [
    "duration",
    "orig_bytes",
    "resp_bytes",
    "bytes_ratio",
    "orig_pkts",
    "resp_pkts",
    "pkts_per_sec",
    "bytes_per_sec",
    "dst_port_class",
    "is_privileged_port",
    "is_syn_only_or_rej",
    "proto_tcp",
    "proto_udp",
    "proto_icmp",
]


def _safe_float(val: Any, default: float = 0.0) -> float:
    try:
        if val is None or val == "-" or val == "":
            return default
        f = float(val)
        return default if (math.isnan(f) or math.isinf(f)) else f
    except (TypeError, ValueError):
        return default


def extract_zeek_features(flow: Dict[str, Any]) -> List[float]:
    """Extract leakage-free numerical features from a Zeek conn or normalized flow dict."""
    duration = max(0.0, _safe_float(flow.get("duration"), 0.0))
    # Match normalizer.py and label_zeek.py canonical direction:
    # orig_bytes/orig_pkts <-> bytes_in/packets_in, resp_bytes/resp_pkts <-> bytes_out/packets_out
    orig_bytes = max(0.0, _safe_float(flow.get("orig_bytes", flow.get("bytes_in")), 0.0))
    resp_bytes = max(0.0, _safe_float(flow.get("resp_bytes", flow.get("bytes_out")), 0.0))
    orig_pkts = max(0.0, _safe_float(flow.get("orig_pkts", flow.get("packets_in")), 0.0))
    resp_pkts = max(0.0, _safe_float(flow.get("resp_pkts", flow.get("packets_out")), 0.0))

    eff_dur = max(duration, 0.001)
    bytes_ratio = orig_bytes / (resp_bytes + 1.0)
    pkts_per_sec = (orig_pkts + resp_pkts) / eff_dur
    bytes_per_sec = (orig_bytes + resp_bytes) / eff_dur

    dst_port = int(_safe_float(flow.get("id.resp_p", flow.get("destination_port")), 0.0))
    if dst_port <= 0:
        dst_port_class = 0.0
    elif dst_port < 1024:
        dst_port_class = 1.0
    elif dst_port < 49152:
        dst_port_class = 2.0
    else:
        dst_port_class = 3.0
    is_privileged_port = 1.0 if 0 < dst_port < 1024 else 0.0

    conn_state = str(flow.get("conn_state", "")).upper().strip()
    is_syn_only_or_rej = 1.0 if conn_state in {"S0", "REJ", "RSTO", "RSTR", "SH"} else 0.0

    proto = str(flow.get("proto", flow.get("protocol", ""))).lower().strip()
    proto_tcp = 1.0 if proto == "tcp" else 0.0
    proto_udp = 1.0 if proto == "udp" else 0.0
    proto_icmp = 1.0 if proto in {"icmp", "icmpv6"} else 0.0

    return [
        duration,
        orig_bytes,
        resp_bytes,
        bytes_ratio,
        orig_pkts,
        resp_pkts,
        pkts_per_sec,
        bytes_per_sec,
        dst_port_class,
        is_privileged_port,
        is_syn_only_or_rej,
        proto_tcp,
        proto_udp,
        proto_icmp,
    ]


def extract_zeek_feature_matrix(flows: Sequence[Dict[str, Any]]) -> np.ndarray:
    """Convert a sequence of flows into a 2D float64 numpy array."""
    if not flows:
        return np.zeros((0, len(ZEEK_FEATURE_NAMES)), dtype=np.float64)
    return np.asarray([extract_zeek_features(f) for f in flows], dtype=np.float64)

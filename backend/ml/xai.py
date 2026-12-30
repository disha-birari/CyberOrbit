"""TreeSHAP attribution and plain-language explanation templates."""
import weakref
from typing import Any, Callable, Dict, List, Optional, Sequence
import numpy as np

_EXPLAINER_CACHE: "weakref.WeakKeyDictionary[Any, Any]" = weakref.WeakKeyDictionary()

try:
    import shap
    HAS_SHAP = True
except ImportError:
    HAS_SHAP = False


FEATURE_SENTENCE_TEMPLATES: Dict[str, Callable[[float, float], str]] = {
    "duration": lambda v, s: f"Unusual connection duration ({v:.2f}s) shifted risk {s:+.3f}",
    "orig_bytes": lambda v, s: f"Outbound volume ({v:.0f} bytes) shifted score {s:+.3f}",
    "resp_bytes": lambda v, s: f"Inbound response volume ({v:.0f} bytes) shifted score {s:+.3f}",
    "bytes_ratio": lambda v, s: f"Outbound-to-inbound byte ratio ({v:.2f}x) shifted risk {s:+.3f}",
    "orig_pkts": lambda v, s: f"Outbound packet count ({v:.0f} pkts) shifted score {s:+.3f}",
    "resp_pkts": lambda v, s: f"Inbound packet count ({v:.0f} pkts) shifted score {s:+.3f}",
    "pkts_per_sec": lambda v, s: f"High packet burst rate ({v:.1f} pkts/s) shifted risk {s:+.3f}",
    "bytes_per_sec": lambda v, s: f"Throughput rate ({v:.0f} B/s) shifted score {s:+.3f}",
    "bytes_per_second": lambda v, s: f"Throughput rate ({v:.0f} B/s) shifted score {s:+.3f}",
    "dst_port_class": lambda v, s: f"Destination port class ({int(v)}) shifted risk {s:+.3f}",
    "is_privileged_port": lambda v, s: (
        f"Targeted privileged service port (<1024) shifted risk {s:+.3f}"
        if v >= 0.5
        else f"Used unprivileged destination port shifted risk {s:+.3f}"
    ),
    "is_syn_only_or_rej": lambda v, s: (
        f"Rejected/SYN-only connection pattern detected ({s:+.3f})"
        if v >= 0.5
        else f"Normal established connection state ({s:+.3f})"
    ),
    "proto_tcp": lambda v, s: f"TCP transport profile shifted score {s:+.3f}",
    "proto_udp": lambda v, s: f"UDP transport profile shifted score {s:+.3f}",
    "proto_icmp": lambda v, s: f"ICMP transport profile shifted score {s:+.3f}",
    "packets_per_sec": lambda v, s: f"Packet velocity ({v:.1f} pkts/s) shifted risk {s:+.3f}",
    "packets_per_second": lambda v, s: f"Packet velocity ({v:.1f} pkts/s) shifted risk {s:+.3f}",
    "connection_duration": lambda v, s: f"Connection duration ({v:.2f}s) shifted risk {s:+.3f}",
    "destination_port": lambda v, s: f"Destination port ({int(v)}) shifted risk {s:+.3f}",
    "unique_destination_count": lambda v, s: f"Unique destination fan-out ({int(v)} hosts) shifted risk {s:+.3f}",
    "failed_connection_count": lambda v, s: f"Failed connection attempts ({int(v)}) shifted risk {s:+.3f}",
    "dns_request_count": lambda v, s: f"DNS query volume ({int(v)} requests) shifted risk {s:+.3f}",
    "bytes_per_packet": lambda v, s: f"Average packet size ({v:.1f} B/pkt) shifted risk {s:+.3f}",
    "failed_login_count": lambda v, s: f"Repeated failed auth count ({v:.0f}) shifted risk {s:+.3f}",
    "unique_ports_accessed": lambda v, s: f"Port fan-out ({v:.0f} unique ports) shifted risk {s:+.3f}",
    "connection_rate": lambda v, s: f"Connection rate ({v:.1f}/min) shifted risk {s:+.3f}",
}


def format_feature_sentence(feature: str, value: float, shap_value: float) -> str:
    """Render a human-readable explanation sentence for a single feature attribution."""
    tmpl = FEATURE_SENTENCE_TEMPLATES.get(feature)
    if tmpl is not None:
        return tmpl(float(value), float(shap_value))
    return f"Feature '{feature}' (value {float(value):.2f}) shifted score {float(shap_value):+.3f}"


def explain_with_treeshap(
    model: Any,
    X_row: Sequence[float],
    feature_names: Sequence[str],
    baseline_row: Optional[Sequence[float]] = None,
    top_k: int = 3,
) -> List[Dict[str, Any]]:
    """
    Compute per-feature attributions using shap.TreeExplainer when available,
    falling back to exact baseline-substitution perturbation on model.predict_proba/decision_function.
    """
    row = np.asarray(X_row, dtype=float).reshape(1, -1)
    n_features = row.shape[1]
    base = (
        np.asarray(baseline_row, dtype=float).reshape(1, -1)
        if baseline_row is not None
        else np.zeros((1, n_features), dtype=float)
    )

    shap_vals: Optional[np.ndarray] = None
    method = "perturbation"

    if HAS_SHAP and model is not None:
        try:
            explainer = _EXPLAINER_CACHE.get(model)
            if explainer is None:
                explainer = shap.TreeExplainer(model)
                try:
                    _EXPLAINER_CACHE[model] = explainer
                except TypeError:
                    pass
            raw_shap = explainer.shap_values(row)
            if isinstance(raw_shap, list):
                raw_shap = raw_shap[-1]
            shap_vals = np.asarray(raw_shap, dtype=float).reshape(-1)
            method = "treeshap"
        except Exception:
            shap_vals = None

    if shap_vals is None:
        def _score(arr: np.ndarray) -> float:
            if model is None:
                return 0.0
            if hasattr(model, "predict_proba"):
                return float(model.predict_proba(arr)[0, 1])
            if hasattr(model, "decision_function"):
                return float(0.5 - model.decision_function(arr)[0])
            return 0.0

        full_score = _score(row)
        vals = np.zeros(n_features, dtype=float)
        for i in range(n_features):
            masked = row.copy()
            masked[0, i] = base[0, i]
            vals[i] = full_score - _score(masked)
        shap_vals = vals

    attributions: List[Dict[str, Any]] = []
    for i in range(min(n_features, len(feature_names))):
        fname = str(feature_names[i])
        fval = float(row[0, i])
        sval = float(shap_vals[i])
        attributions.append(
            {
                "feature": fname,
                "value": round(fval, 4),
                "shap_value": round(sval, 4),
                "method": method,
                "plain_language": format_feature_sentence(fname, fval, sval),
            }
        )

    attributions.sort(key=lambda item: abs(item["shap_value"]), reverse=True)
    return attributions[: max(1, top_k)]

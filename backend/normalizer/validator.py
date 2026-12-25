import hashlib
import ipaddress
import json
import math
from typing import Any, Dict, Optional

VALID_TARGET_TABLES = {"network_events", "alerts", "traffic_metrics"}
VALID_SOURCES = {
    "suricata",
    "zeek",
    "wazuh",
    "tetragon",
    "ebpf",
    "pcap",
    "pcap-upload",
    "stream-worker-ml",
    "stream-worker-ti",
    "stream-worker-rules",
    "cyberorbit",
}
VALID_SOURCE_PREFIXES = ("zeek-", "suricata-", "wazuh-", "ebpf-")
VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


class TelemetryValidationError(ValueError):
    """Raised when an incoming telemetry envelope fails per-source schema validation."""

    def __init__(self, reason_code: str, message: str):
        self.reason_code = reason_code
        super().__init__(message)


def compute_event_hash(record: Dict[str, Any]) -> str:
    """
    Deterministic SHA-256 hash over normalized event identity fields so
    replayed or redelivered events deduplicate cleanly.
    """
    key_obj = {
        "owner_id": str(record.get("owner_id") or "").strip(),
        "source": str(record.get("source") or "unknown").strip().lower(),
        "ts": str(record.get("timestamp") or record.get("detected_at") or "").strip(),
        "src_ip": str(record.get("source_ip") or record.get("ip") or "").strip(),
        "src_port": record.get("source_port"),
        "dst_ip": str(record.get("destination_ip") or record.get("dest_ip") or "").strip(),
        "dst_port": record.get("destination_port"),
        "event_type": str(
            record.get("event_type") or record.get("event") or record.get("rule_id") or ""
        ).strip(),
    }
    encoded = json.dumps(key_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _validate_ip(val: Any, field_name: str) -> Optional[str]:
    if val is None or val == "":
        return None
    if not isinstance(val, str) or len(val) > 64:
        raise TelemetryValidationError("INVALID_IP", f"{field_name} must be a valid IP string")
    try:
        ipaddress.ip_address(val.strip())
    except ValueError as exc:
        raise TelemetryValidationError("INVALID_IP", f"{field_name} is not a valid IP: {val!r}") from exc
    return val.strip()


def _validate_port(val: Any, field_name: str) -> Optional[int]:
    if val is None or val == "":
        return None
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise TelemetryValidationError("INVALID_PORT", f"{field_name} must be an integer")
    port = int(val)
    if port != val or port < 0 or port > 65535:
        raise TelemetryValidationError("INVALID_PORT", f"{field_name} out of range 0..65535: {val!r}")
    return port


def _validate_non_negative_number(val: Any, field_name: str) -> Optional[float]:
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise TelemetryValidationError("INVALID_NUMBER", f"{field_name} must be numeric")
    num = float(val)
    if math.isnan(num) or math.isinf(num) or num < 0:
        raise TelemetryValidationError("INVALID_NUMBER", f"{field_name} must be finite and >= 0")
    return num


def validate_telemetry_envelope(envelope: Any) -> Dict[str, Any]:
    """
    Validates an incoming stream envelope and attaches a deterministic event_hash.
    Raises TelemetryValidationError with a structured reason_code on malformed input.
    """
    if not isinstance(envelope, dict):
        raise TelemetryValidationError("INVALID_ENVELOPE", "Envelope must be a JSON object")

    target_table = envelope.get("target_table")
    if not isinstance(target_table, str) or target_table not in VALID_TARGET_TABLES:
        raise TelemetryValidationError(
            "INVALID_TARGET_TABLE",
            f"target_table must be one of {sorted(VALID_TARGET_TABLES)}",
        )

    data = envelope.get("data")
    if not isinstance(data, dict) or not data:
        raise TelemetryValidationError("MISSING_DATA", "Envelope data must be a non-empty object")

    source_raw = data.get("source")
    if not isinstance(source_raw, str) or not source_raw.strip():
        raise TelemetryValidationError("MISSING_SOURCE", "data.source is required")
    source_norm = source_raw.strip().lower()
    if len(source_norm) > 64:
        raise TelemetryValidationError("OVERSIZED_SOURCE", "data.source exceeds 64 characters")
    if source_norm not in VALID_SOURCES and not source_norm.startswith(VALID_SOURCE_PREFIXES):
        raise TelemetryValidationError("UNKNOWN_SOURCE", f"Unsupported telemetry source: {source_norm}")

    ts = data.get("timestamp") or data.get("detected_at")
    if not isinstance(ts, str) or not ts.strip() or len(ts) > 64:
        raise TelemetryValidationError("INVALID_TIMESTAMP", "timestamp must be a non-empty string <= 64 chars")

    payload_snippet = data.get("payload_snippet")
    if payload_snippet is not None:
        if not isinstance(payload_snippet, str):
            raise TelemetryValidationError("INVALID_PAYLOAD", "payload_snippet must be a string")
        if len(payload_snippet) > 4096:
            raise TelemetryValidationError("OVERSIZED_PAYLOAD", "payload_snippet exceeds 4096 characters")

    # Validate network fields
    _validate_ip(data.get("source_ip") or data.get("ip"), "source_ip")
    _validate_ip(data.get("destination_ip") or data.get("dest_ip"), "destination_ip")
    _validate_port(data.get("source_port"), "source_port")
    _validate_port(data.get("destination_port"), "destination_port")

    for num_field in ("bytes_in", "bytes_out", "packets_in", "packets_out", "duration"):
        _validate_non_negative_number(data.get(num_field), num_field)

    if target_table == "alerts":
        sev = data.get("severity")
        if not isinstance(sev, str) or sev.upper() not in VALID_SEVERITIES:
            raise TelemetryValidationError("INVALID_SEVERITY", "alert severity must be CRITICAL|HIGH|MEDIUM|LOW|INFO")
        ev_title = data.get("event")
        if not isinstance(ev_title, str) or not ev_title.strip():
            raise TelemetryValidationError("MISSING_ALERT_EVENT", "alert event title is required")
        if len(ev_title) > 512:
            raise TelemetryValidationError("OVERSIZED_ALERT_EVENT", "alert event title exceeds 512 characters")

    normalized_data = dict(data)
    if not normalized_data.get("event_hash"):
        normalized_data["event_hash"] = compute_event_hash(normalized_data)

    return {
        "target_table": target_table,
        "data": normalized_data,
    }

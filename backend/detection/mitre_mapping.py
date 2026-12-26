"""
Standardised Evidence-Based MITRE ATT&CK Enterprise Mapper
----------------------------------------------------------
Loads the updatable MITRE ATT&CK Enterprise catalog (`mitre_attack_catalog.json`)
and maps detection rules / corroborated telemetry evidence to official techniques
and sub-techniques. Never guesses mappings solely from alert names.
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

_CATALOG_PATH = Path(__file__).resolve().parent / "mitre_attack_catalog.json"


def load_mitre_catalog(catalog_path: Optional[Path] = None) -> Dict[str, Any]:
    path = catalog_path or _CATALOG_PATH
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


_CATALOG = load_mitre_catalog()


def get_technique_metadata(technique_id: str) -> Optional[Dict[str, str]]:
    clean_id = str(technique_id or "").strip().upper()
    tech = _CATALOG.get("techniques", {}).get(clean_id)
    if not tech:
        return None
    return dict(tech)


def _format_mapping(technique_id: str, rationale: str) -> Optional[Dict[str, str]]:
    meta = get_technique_metadata(technique_id)
    if not meta:
        return None
    return {
        "technique_id": meta["technique_id"],
        "technique_name": meta["technique_name"],
        "tactic": meta["tactic"],
        "rationale": rationale,
        "url": meta["url"],
    }


def map_alert_to_mitre(record: Dict[str, Any]) -> List[Dict[str, str]]:
    """
    Produces evidence-based MITRE ATT&CK mappings for a rule match or alert dict.
    Supports multiple techniques when evidence justifies them.
    Does NOT infer mappings from alert names/titles alone.
    """
    if not isinstance(record, dict):
        return []

    raw_ev = record.get("raw_event") if isinstance(record.get("raw_event"), dict) else {}
    rule_id = str(record.get("rule_id") or raw_ev.get("rule_id") or "").strip().upper()
    observed = record.get("observed_value") if isinstance(record.get("observed_value"), dict) else {}
    indicators = record.get("indicators") or raw_ev.get("indicators") or []

    mappings: List[Dict[str, str]] = []
    seen_ids = set()

    def _add(tid: str, rationale: str) -> None:
        if tid in seen_ids:
            return
        formatted = _format_mapping(tid, rationale)
        if formatted:
            seen_ids.add(tid)
            mappings.append(formatted)

    # 1. Explicit rule_id mappings from the updatable ATT&CK catalog
    rule_defs = _CATALOG.get("rule_mappings", {}).get(rule_id, [])
    for entry in rule_defs:
        tid = str(entry.get("technique_id") or "").strip().upper()
        rationale = str(entry.get("rationale") or "").strip()
        if tid and rationale:
            _add(tid, rationale)

    # 2. Explicit structured technique IDs attached by Sigma / detection engines (never from title)
    explicit_ids: List[str] = []
    for candidate in (
        record.get("mitre_technique_id"),
        record.get("mitre_attack"),
        raw_ev.get("mitre_technique_id"),
        raw_ev.get("mitre_attack"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            for part in candidate.replace(";", ",").split(","):
                p = part.strip().upper()
                if p.startswith("T"):
                    explicit_ids.append(p)
        elif isinstance(candidate, list):
            for part in candidate:
                p = str(part).strip().upper()
                if p.startswith("T"):
                    explicit_ids.append(p)

    for tid in explicit_ids:
        ev_reason = (
            str(record.get("reason") or record.get("threshold_crossed") or record.get("evidence") or "").strip()
            or f"Explicitly mapped by verified rule {rule_id or 'detection'}."
        )
        _add(tid, ev_reason[:240])

    # 3. Corroborated telemetry evidence (never from alert name/title)
    if observed.get("beaconing_interval_sec"):
        _add(
            "T1071",
            f"Periodic C2 beaconing cadence (~{observed['beaconing_interval_sec']}s) observed in telemetry.",
        )
    if any("dns_data_exfiltration" in str(i) for i in indicators):
        _add("T1048", "Data transfer indicators observed over DNS protocol.")
        _add("T1071.004", "Encoded or high-frequency DNS queries used for covert transport.")

    return mappings

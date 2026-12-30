"""Lightweight Sigma Rule Runner supporting YAML rules, modifiers, and boolean conditions."""
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    import yaml  # type: ignore
    HAS_YAML = True
except ImportError:
    HAS_YAML = False


LEVEL_TO_SEVERITY = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "informational": "LOW",
}


def _parse_simple_yaml(text: str) -> Dict[str, Any]:
    """Minimal indentation-based YAML parser for Sigma rules when PyYAML is absent."""
    if HAS_YAML:
        loaded = yaml.safe_load(text)
        return loaded if isinstance(loaded, dict) else {}

    lines = [
        ln.rstrip()
        for ln in text.splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    ]

    def _scalar(val: str) -> Any:
        v = val.strip()
        if v.startswith('"') and v.endswith('"') and len(v) >= 2:
            inner = v[1:-1]
            # Unescape common YAML double-quoted escape sequences (e.g., \\ -> \, \" -> ")
            return re.sub(
                r'\\(["\\/nrt])',
                lambda m: {"n": "\n", "r": "\r", "t": "\t"}.get(m.group(1), m.group(1)),
                inner,
            )
        if v.startswith("'") and v.endswith("'") and len(v) >= 2:
            return v[1:-1].replace("''", "'")
        if v.startswith("[") and v.endswith("]"):
            inner = v[1:-1].strip()
            return [_scalar(item) for item in inner.split(",") if item.strip()]
        if v.lower() == "true":
            return True
        if v.lower() == "false":
            return False
        if re.fullmatch(r"-?\d+", v):
            return int(v)
        return v

    def _parse_block(idx: int, indent: int) -> Tuple[Any, int]:
        result_dict: Dict[str, Any] = {}
        result_list: List[Any] = []
        mode: Optional[str] = None

        while idx < len(lines):
            ln = lines[idx]
            cur_indent = len(ln) - len(ln.lstrip(" "))
            if cur_indent < indent:
                break
            if cur_indent > indent and mode is None:
                break
            stripped = ln.strip()
            if stripped.startswith("- "):
                if mode is None:
                    mode = "list"
                item_str = stripped[2:].strip()
                result_list.append(_scalar(item_str))
                idx += 1
                continue

            if ":" not in stripped:
                idx += 1
                continue
            if mode is None:
                mode = "dict"
            key, rest = stripped.split(":", 1)
            key = key.strip()
            rest = rest.strip()
            if rest:
                result_dict[key] = _scalar(rest)
                idx += 1
            else:
                idx += 1
                if idx < len(lines):
                    next_indent = len(lines[idx]) - len(lines[idx].lstrip(" "))
                    if next_indent > cur_indent:
                        child, idx = _parse_block(idx, next_indent)
                        result_dict[key] = child
                    else:
                        result_dict[key] = {}
                else:
                    result_dict[key] = {}

        return (result_list if mode == "list" else result_dict), idx

    parsed, _ = _parse_block(0, 0)
    return parsed if isinstance(parsed, dict) else {}


def _match_value(field_val: Any, expected: Any, modifiers: Sequence[str]) -> bool:
    if field_val is None:
        return False
    hay = str(field_val)
    hay_low = hay.lower()

    if isinstance(expected, list):
        if "all" in modifiers:
            return all(_match_value(field_val, item, [m for m in modifiers if m != "all"]) for item in expected)
        return any(_match_value(field_val, item, modifiers) for item in expected)

    needle = str(expected)
    needle_low = needle.lower()
    if "re" in modifiers:
        try:
            return bool(re.search(needle, hay, re.IGNORECASE))
        except re.error:
            return False
    if "contains" in modifiers:
        return needle_low in hay_low
    if "startswith" in modifiers:
        return hay_low.startswith(needle_low)
    if "endswith" in modifiers:
        return hay_low.endswith(needle_low)
    return hay_low == needle_low


def _get_field(event: Dict[str, Any], field_name: str) -> Any:
    if field_name in event:
        return event[field_name]
    raw = event.get("raw_event")
    if isinstance(raw, dict) and field_name in raw:
        return raw[field_name]
    # Common normalized aliases
    aliases = {
        "dst_port": ("destination_port", "dest_port"),
        "src_ip": ("source_ip", "ip"),
        "dst_ip": ("destination_ip", "dest_ip"),
        "payload": ("payload_snippet", "evidence", "full_log"),
        "uri": ("http_uri", "url", "payload_snippet"),
        "query": ("dns_query", "domain", "payload_snippet"),
    }
    for alt in aliases.get(field_name, ()):
        if alt in event and event[alt] is not None:
            return event[alt]
        if isinstance(raw, dict) and alt in raw and raw[alt] is not None:
            return raw[alt]
    return None


def _match_selection(event: Dict[str, Any], selection: Any) -> bool:
    if isinstance(selection, list):
        return any(_match_selection(event, sub) for sub in selection)
    if not isinstance(selection, dict) or not selection:
        return False

    for raw_key, expected in selection.items():
        parts = str(raw_key).split("|")
        field_name = parts[0].strip()
        modifiers = [p.strip().lower() for p in parts[1:]]
        field_val = _get_field(event, field_name)
        if not _match_value(field_val, expected, modifiers):
            return False
    return True


def _eval_condition(condition: str, eval_map: Dict[str, bool]) -> bool:
    expr = condition.strip() or "selection"
    # Support "1 of selection*" / "all of selection*" (including hyphenated names)
    for quant, prefix in re.findall(r"\b(1|all)\s+of\s+([A-Za-z0-9_-]+)\*", expr):
        matched = [v for k, v in eval_map.items() if k.startswith(prefix)]
        val = (any(matched) if quant == "1" else (bool(matched) and all(matched)))
        expr = expr.replace(f"{quant} of {prefix}*", "True" if val else "False", 1)

    tokens = re.findall(r"\(|\)|\band\b|\bor\b|\bnot\b|[A-Za-z0-9_-]+", expr)
    py_tokens: List[str] = []
    for tok in tokens:
        low = tok.lower()
        if tok in ("(", ")") or low in ("and", "or", "not"):
            py_tokens.append(low)
        elif tok in ("True", "False"):
            py_tokens.append(tok)
        else:
            py_tokens.append("True" if eval_map.get(tok, False) else "False")
    try:
        idx = 0

        def parse_or() -> bool:
            nonlocal idx
            val = parse_and()
            while idx < len(py_tokens) and py_tokens[idx] == "or":
                idx += 1
                rhs = parse_and()
                val = val or rhs
            return val

        def parse_and() -> bool:
            nonlocal idx
            val = parse_not()
            while idx < len(py_tokens) and py_tokens[idx] == "and":
                idx += 1
                rhs = parse_not()
                val = val and rhs
            return val

        def parse_not() -> bool:
            nonlocal idx
            if idx < len(py_tokens) and py_tokens[idx] == "not":
                idx += 1
                return not parse_not()
            return parse_primary()

        def parse_primary() -> bool:
            nonlocal idx
            if idx >= len(py_tokens):
                raise ValueError("Unexpected end of condition")
            tok = py_tokens[idx]
            if tok == "(":
                idx += 1
                val = parse_or()
                if idx >= len(py_tokens) or py_tokens[idx] != ")":
                    raise ValueError("Unclosed parenthesis")
                idx += 1
                return val
            if tok in ("True", "False"):
                idx += 1
                return tok == "True"
            raise ValueError(f"Unexpected token: {tok}")

        result = parse_or()
        if idx != len(py_tokens):
            raise ValueError("Trailing tokens in condition")
        return result
    except Exception:
        return False


class SigmaRunner:
    """Loads Sigma YAML rules and evaluates normalized CyberOrbit events."""

    def __init__(self, rules_dir: Optional[Path] = None, rules: Optional[List[Dict[str, Any]]] = None):
        self.rules_dir = Path(rules_dir) if rules_dir else (Path(__file__).resolve().parent / "sigma_rules")
        self.rules: List[Dict[str, Any]] = list(rules) if rules is not None else self._load_rules_from_dir()

    def _load_rules_from_dir(self) -> List[Dict[str, Any]]:
        if not self.rules_dir.exists():
            return []
        loaded: List[Dict[str, Any]] = []
        for path in sorted(self.rules_dir.glob("*.yml")) + sorted(self.rules_dir.glob("*.yaml")):
            try:
                parsed = _parse_simple_yaml(path.read_text(encoding="utf-8"))
                if parsed and "detection" in parsed:
                    loaded.append(parsed)
            except Exception:
                continue
        return loaded

    def evaluate_event(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        hits: List[Dict[str, Any]] = []
        for rule in self.rules:
            detection = rule.get("detection")
            if not isinstance(detection, dict):
                continue
            condition = str(detection.get("condition") or "selection")
            eval_map = {
                key: _match_selection(event, sel)
                for key, sel in detection.items()
                if key != "condition"
            }
            if not _eval_condition(condition, eval_map):
                continue

            level = str(rule.get("level") or "medium").lower()
            severity = LEVEL_TO_SEVERITY.get(level, "MEDIUM")
            tags = rule.get("tags") if isinstance(rule.get("tags"), list) else []
            mitre_ids = [
                str(t).replace("attack.", "").upper()
                for t in tags
                if str(t).lower().startswith("attack.t")
            ]

            hits.append(
                {
                    "rule_id": str(rule.get("id") or "SIGMA-RULE"),
                    "rule_name": f"[Sigma] {rule.get('title', 'Sigma Match')}",
                    "severity": severity,
                    "confidence": 88 if severity in ("CRITICAL", "HIGH") else 76,
                    "source_ip": event.get("source_ip") or event.get("ip") or "0.0.0.0",
                    "destination_ip": event.get("destination_ip") or event.get("dest_ip") or "0.0.0.0",
                    "event_ids": [str(event.get("event_id") or event.get("id") or "")],
                    "mitre_attack": mitre_ids[0] if mitre_ids else "T1071",
                    "evidence": f"Sigma rule '{rule.get('title')}' matched event {event.get('event_type', 'telemetry')}",
                }
            )
        return hits

    def evaluate_batch(self, events: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for ev in events:
            out.extend(self.evaluate_event(ev))
        return out

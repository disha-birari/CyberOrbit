"""Validate and import community Sigma YAML rules (e.g., SigmaHQ) into CyberOrbit.

Usage:
    python -m backend.detection.import_sigma_community --source path/to/sigma/rules/network --dest backend/detection/sigma_rules/community
"""
from __future__ import annotations

import argparse
import re
import shutil
from pathlib import Path
from typing import Any, Dict, List

from backend.detection.sigma_runner import LEVEL_TO_SEVERITY, _parse_simple_yaml

DEFAULT_DEST = Path(__file__).resolve().parent / "sigma_rules" / "community"


def validate_sigma_rule(path: Path) -> Dict[str, Any]:
    """Validate a Sigma YAML file for required fields, level, and regex syntax."""
    text = path.read_text(encoding="utf-8", errors="replace")
    rule = _parse_simple_yaml(text)
    if not isinstance(rule, dict) or not rule:
        raise ValueError("not a YAML mapping")

    title = str(rule.get("title") or "").strip()
    if not title:
        raise ValueError("missing required 'title'")

    level = str(rule.get("level") or "medium").strip().lower()
    if level not in LEVEL_TO_SEVERITY:
        raise ValueError(f"unsupported level '{level}'")

    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise ValueError("missing required 'detection' mapping")

    condition = str(detection.get("condition") or "").strip()
    if not condition:
        raise ValueError("missing required 'detection.condition'")

    selections = {k: v for k, v in detection.items() if k not in {"condition", "timeframe"}}
    if not selections:
        raise ValueError("detection has no selection blocks")

    # Compile any |re modifiers to reject broken regexes at import time
    for sel_val in selections.values():
        if isinstance(sel_val, dict):
            for field_key, pattern in sel_val.items():
                if str(field_key).endswith("|re"):
                    items = pattern if isinstance(pattern, list) else [pattern]
                    for item in items:
                        try:
                            re.compile(str(item))
                        except re.error as err:
                            raise ValueError(f"invalid regex in {field_key}: {err}") from err

    return rule


def import_rules(source: Path, dest: Path = DEFAULT_DEST, overwrite: bool = False) -> Dict[str, Any]:
    """Import valid Sigma YAML rules from a file or directory into dest."""
    source = Path(source)
    dest = Path(dest)
    if not source.exists():
        raise FileNotFoundError(f"Source does not exist: {source}")

    candidates: List[Path] = (
        [source]
        if source.is_file()
        else sorted([p for p in source.rglob("*") if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}])
    )
    dest.mkdir(parents=True, exist_ok=True)

    imported: List[str] = []
    skipped_invalid: List[Dict[str, str]] = []
    skipped_existing: List[str] = []

    for rule_path in candidates:
        try:
            rule = validate_sigma_rule(rule_path)
        except Exception as err:
            skipped_invalid.append({"file": str(rule_path), "reason": str(err)})
            continue

        raw_id = str(rule.get("id") or rule_path.stem)
        safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", raw_id).strip("_") or rule_path.stem
        target = dest / f"{safe_name}.yml"
        if target.exists() and not overwrite:
            skipped_existing.append(str(target))
            continue

        shutil.copy2(rule_path, target)
        imported.append(str(target))

    return {
        "source": str(source),
        "dest": str(dest),
        "imported_count": len(imported),
        "skipped_invalid_count": len(skipped_invalid),
        "skipped_existing_count": len(skipped_existing),
        "imported": imported,
        "skipped_invalid": skipped_invalid,
        "skipped_existing": skipped_existing,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate and import community Sigma rules")
    parser.add_argument("--source", required=True, help="Path to a Sigma YAML file or directory")
    parser.add_argument("--dest", default=str(DEFAULT_DEST), help="Destination directory")
    parser.add_argument("--overwrite", action="store_true", help="Overwrite existing imported rules")
    args = parser.parse_args()

    summary = import_rules(Path(args.source), Path(args.dest), overwrite=args.overwrite)
    print(
        f"Imported {summary['imported_count']} rule(s); "
        f"skipped {summary['skipped_invalid_count']} invalid, "
        f"{summary['skipped_existing_count']} existing."
    )
    for item in summary["skipped_invalid"]:
        print(f"  [invalid] {item['file']}: {item['reason']}")


if __name__ == "__main__":
    main()

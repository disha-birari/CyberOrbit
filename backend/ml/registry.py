"""Model Registry, Shadow Scoring & Promotion Gate (with poison-resistant checks and rollback)."""
import json
import os
import re
import tempfile
import threading
import uuid

_REGISTRY_LOCK = threading.RLock()
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.config.settings import settings


def tenant_model_dir(tenant_id: str) -> Path:
    """Return an isolated model/registry directory for a specific tenant."""
    safe_id = re.sub(r"[^a-zA-Z0-9._-]", "_", str(tenant_id).strip())
    if not safe_id or safe_id in {".", ".."}:
        raise ValueError("tenant_id must contain at least one safe identifier character")
    return settings.MODEL_DIR / "tenants" / safe_id


class ModelRegistry:
    """File-backed model registry (mirrors public.model_registry schema)."""

    def __init__(self, registry_path: Optional[Path] = None, tenant_id: Optional[str] = None):
        self.tenant_id = str(tenant_id).strip() if tenant_id else None
        if registry_path:
            self.registry_path = Path(registry_path)
            self.model_dir = self.registry_path.parent
        elif self.tenant_id:
            self.model_dir = tenant_model_dir(self.tenant_id)
            self.registry_path = self.model_dir / "registry.json"
        else:
            self.model_dir = settings.MODEL_DIR
            self.registry_path = self.model_dir / "registry.json"
        self.registry_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.registry_path.exists():
            self._save_records([
                {
                    "id": str(uuid.uuid4()),
                    "version": "1.0.0",
                    "model_type": "isolation_forest",
                    "status": "active",
                    "metrics_json": {"pr_auc": 0.72, "recall": 0.85, "sanity_fp_rate": 0.01},
                    "threshold": 0.5,
                    "artifact_path": str(self.model_dir / "isolation_forest.pkl"),
                    "gate_reason": "Initial baseline model",
                    "promoted_by": "system",
                    "promoted_at": datetime.now(timezone.utc).isoformat(),
                    "created_at": datetime.now(timezone.utc).isoformat(),
                }
            ])

    def _load_records(self) -> List[Dict[str, Any]]:
        with _REGISTRY_LOCK:
            try:
                with open(self.registry_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    return data if isinstance(data, list) else []
            except Exception:
                return []

    def _save_records(self, records: List[Dict[str, Any]]) -> None:
        with _REGISTRY_LOCK:
            self.registry_path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(
                dir=str(self.registry_path.parent), prefix=".registry-", suffix=".tmp"
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(records, f, indent=2)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, self.registry_path)
            except Exception:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise

    def list_models(self) -> List[Dict[str, Any]]:
        records = self._load_records()
        return sorted(records, key=lambda r: str(r.get("created_at", "")), reverse=True)

    def get_active_model(self) -> Optional[Dict[str, Any]]:
        for r in self.list_models():
            if r.get("status") == "active":
                return r
        return None

    def register_shadow(
        self,
        version: str,
        metrics_json: Dict[str, Any],
        model_type: str = "calibrated_stack",
        threshold: float = 0.5,
        artifact_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        records = self._load_records()
        candidate = {
            "id": str(uuid.uuid4()),
            "version": version,
            "model_type": model_type,
            "status": "shadow",
            "metrics_json": metrics_json,
            "threshold": float(threshold),
            "artifact_path": artifact_path,
            "gate_reason": "Awaiting promotion gate evaluation",
            "promoted_by": None,
            "promoted_at": None,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        records.append(candidate)
        self._save_records(records)
        return candidate

    @staticmethod
    def evaluate_promotion_gate(
        candidate_metrics: Dict[str, Any],
        active_metrics: Optional[Dict[str, Any]],
        max_sanity_fp_rate: float = 0.05,
    ) -> Dict[str, Any]:
        """
        Gate checks:
          1) Fixed benign sanity set FP rate <= max_sanity_fp_rate
          2) Held-out PR-AUC >= active PR-AUC - 0.01
          3) Held-out Recall >= active Recall - 0.05 (blocks poisoned FP-flipping batches)
        """
        sanity_fp = float(candidate_metrics.get("sanity_fp_rate", 0.0))
        if sanity_fp > max_sanity_fp_rate:
            return {
                "approved": False,
                "reason": f"Rejected: benign sanity FP rate {sanity_fp:.3f} exceeds max {max_sanity_fp_rate:.3f}",
            }

        cand_pr_auc = float(candidate_metrics.get("pr_auc", 0.0))
        cand_recall = float(candidate_metrics.get("recall", 0.0))
        if active_metrics:
            act_pr_auc = float(active_metrics.get("pr_auc", 0.0))
            act_recall = float(active_metrics.get("recall", 0.0))
            if cand_pr_auc < act_pr_auc - 0.01:
                return {
                    "approved": False,
                    "reason": f"Rejected: candidate PR-AUC {cand_pr_auc:.3f} regressed below active {act_pr_auc:.3f}",
                }
            if cand_recall < act_recall - 0.05:
                return {
                    "approved": False,
                    "reason": f"Rejected: candidate recall {cand_recall:.3f} dropped >5% below active {act_recall:.3f} (possible label poisoning)",
                }

        return {
            "approved": True,
            "reason": f"Approved: PR-AUC {cand_pr_auc:.3f}, recall {cand_recall:.3f}, sanity FP {sanity_fp:.3f}",
        }

    def attempt_promote(self, candidate_id: str, actor: str = "system") -> Dict[str, Any]:
        records = self._load_records()
        cand = next((r for r in records if r.get("id") == candidate_id), None)
        if not cand:
            return {"ok": False, "error": "Candidate model not found."}

        active = next((r for r in records if r.get("status") == "active"), None)
        gate = self.evaluate_promotion_gate(
            cand.get("metrics_json") or {},
            (active.get("metrics_json") if active else None),
        )
        if not gate["approved"]:
            cand["status"] = "rejected"
            cand["gate_reason"] = gate["reason"]
            self._save_records(records)
            return {"ok": False, "promoted": False, "gate": gate, "candidate": cand}

        if active and active.get("id") != cand.get("id"):
            active["status"] = "archived"
        cand["status"] = "active"
        cand["gate_reason"] = gate["reason"]
        cand["promoted_by"] = actor
        cand["promoted_at"] = datetime.now(timezone.utc).isoformat()
        self._save_records(records)
        return {"ok": True, "promoted": True, "gate": gate, "active": cand}

    def rollback_to_previous(self, actor: str = "system") -> Dict[str, Any]:
        records = self._load_records()
        archived = sorted(
            [r for r in records if r.get("status") == "archived"],
            key=lambda r: (str(r.get("promoted_at") or ""), str(r.get("created_at") or "")),
            reverse=True,
        )
        if not archived:
            return {"ok": False, "error": "No archived model available for rollback."}

        target = archived[0]
        for r in records:
            if r.get("status") == "active":
                r["status"] = "archived"
        target["status"] = "active"
        target["gate_reason"] = f"Rolled back by {actor}"
        target["promoted_by"] = actor
        target["promoted_at"] = datetime.now(timezone.utc).isoformat()
        self._save_records(records)
        return {"ok": True, "active": target}

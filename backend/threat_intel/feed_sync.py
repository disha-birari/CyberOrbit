import json
import os
import re
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

CISA_KEV_FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)


class ThreatFeedSyncer:
    """
    Synchronizes external threat intelligence feeds (e.g., CISA Known Exploited
    Vulnerabilities catalog) into CyberOrbit threat_indicators records.
    """

    def __init__(
        self,
        feed_url: str = CISA_KEV_FEED_URL,
        timeout_sec: int = 10,
        owner_id: Optional[str] = None,
    ):
        self.feed_url = feed_url
        self.timeout_sec = timeout_sec
        self.owner_id = (owner_id or os.getenv("COLLECTOR_OWNER_ID") or "").strip() or None

    def fetch_cisa_kev(self) -> Dict[str, Any]:
        req = urllib.request.Request(
            self.feed_url,
            headers={"User-Agent": "CyberOrbit-ThreatSync/1.0"},
        )
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            return json.loads(resp.read().decode("utf-8"))

    @staticmethod
    def normalize_kev_catalog(
        catalog: Dict[str, Any],
        limit: int = 25,
        owner_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        vulns = catalog.get("vulnerabilities")
        if not isinstance(vulns, list):
            return []

        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        sorted_vulns = sorted(
            [v for v in vulns if isinstance(v, dict)],
            key=lambda v: str(v.get("dateAdded") or ""),
            reverse=True,
        )[:limit]

        indicators: List[Dict[str, Any]] = []
        for v in sorted_vulns:
            cve_id = str(v.get("cveID") or "").strip()
            if not cve_id:
                continue
            vendor = str(v.get("vendorProject") or "External").strip()
            product = str(v.get("product") or "Service").strip()
            ransomware = str(v.get("knownRansomwareCampaignUse") or "Unknown").lower() == "known"

            risk_score = 92 if ransomware else 78
            risk_label = "CRITICAL" if risk_score >= 85 else "HIGH"
            det_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{owner_id or ''}:CISA-KEV:{cve_id}"))

            rec: Dict[str, Any] = {
                "id": det_id,
                "origin": f"CISA-KEV / {cve_id}",
                "target": f"{vendor} {product}"[:120],
                "origin_code": "KEV",
                "target_code": cve_id,
                "risk_score": risk_score,
                "risk_label": risk_label,
                "attack_type": str(v.get("vulnerabilityName") or cve_id)[:160],
                "is_isolated": False,
                "last_updated": now_iso,
            }
            if owner_id:
                rec["owner_id"] = owner_id
            indicators.append(rec)
        return indicators

    def sync_once(
        self,
        supabase_client: Optional[Any] = None,
        catalog_override: Optional[Dict[str, Any]] = None,
        limit: int = 25,
        owner_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        effective_owner = (owner_id or self.owner_id or "").strip() or None
        catalog = catalog_override if catalog_override is not None else self.fetch_cisa_kev()
        records = self.normalize_kev_catalog(catalog, limit=limit, owner_id=effective_owner)

        if supabase_client and records:
            res = (
                supabase_client.table("threat_indicators")
                .upsert(records, on_conflict="id")
                .execute()
            )
            persisted = len(res.data) if getattr(res, "data", None) else len(records)
            return {"mode": "persisted", "count": persisted, "records": records}

        return {"mode": "dry_run", "count": len(records), "records": records}

    @staticmethod
    def normalize_stix_bundle(
        bundle: Dict[str, Any],
        limit: int = 25,
        owner_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Parses STIX 2.1 / TAXII 2.1 indicator objects into CyberOrbit threat_indicators."""
        objects = bundle.get("objects")
        if not isinstance(objects, list):
            return []
        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        results: List[Dict[str, Any]] = []
        for obj in objects:
            if len(results) >= limit or not isinstance(obj, dict):
                break
            if obj.get("type") != "indicator":
                continue
            pattern = str(obj.get("pattern") or "")
            m = re.search(r"value\s*=\s*'([^']+)'", pattern)
            indicator_val = m.group(1).strip() if m else str(obj.get("name") or "").strip()
            if not indicator_val:
                continue
            conf = int(obj.get("confidence") or 80)
            score = min(100, max(10, conf))
            label = "CRITICAL" if score >= 85 else ("HIGH" if score >= 60 else "MEDIUM")
            det_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{owner_id or ''}:TAXII:{indicator_val}"))
            rec: Dict[str, Any] = {
                "id": det_id,
                "origin": indicator_val,
                "target": "STIX/TAXII 2.1 Feed",
                "origin_code": "STIX",
                "target_code": "TAXII",
                "risk_score": score,
                "risk_label": label,
                "attack_type": str(obj.get("name") or obj.get("description") or "STIX 2.1 Indicator")[:160],
                "is_isolated": False,
                "last_updated": now_iso,
            }
            if owner_id:
                rec["owner_id"] = owner_id
            results.append(rec)
        return results

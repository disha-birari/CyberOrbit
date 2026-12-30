import ipaddress
import json
import logging
import re
import time
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("TenantIOCCache")


class TenantIOCCache:
    """
    Per-tenant Redis IOC set cache with TTL expiry for zero-API-call
    enrichment at ingest time. Falls back to an in-memory TTL store when Redis
    is not configured.
    """

    VALID_TYPES = ("ip", "domain", "hash")

    def __init__(self, redis_client: Optional[Any] = None, default_ttl_sec: int = 3600):
        self._redis = redis_client
        self.default_ttl_sec = default_ttl_sec
        # tenant_id -> {ioc_type -> {indicator_lower -> (expires_at, meta_dict)}}
        self._mem: Dict[str, Dict[str, Dict[str, Tuple[float, Dict[str, Any]]]]] = {}

    @staticmethod
    def _set_key(tenant_id: str, ioc_type: str) -> str:
        return f"ioc:{tenant_id}:{ioc_type}"

    @staticmethod
    def _meta_key(tenant_id: str) -> str:
        return f"ioc:{tenant_id}:meta"

    @staticmethod
    def _infer_ioc_type(indicator: str, explicit: Any = None) -> str:
        raw = str(explicit or "").strip().lower()
        if raw in TenantIOCCache.VALID_TYPES:
            return raw
        try:
            ipaddress.ip_address(indicator)
            return "ip"
        except ValueError:
            if re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", indicator):
                return "hash"
            return "domain"

    def sync_indicators(
        self,
        tenant_id: str,
        indicators: List[Dict[str, Any]],
        ttl_seconds: Optional[int] = None,
        now_ts: Optional[float] = None,
    ) -> int:
        if not tenant_id:
            return 0
        ttl = int(ttl_seconds if ttl_seconds is not None else self.default_ttl_sec)
        now = float(now_ts if now_ts is not None else time.time())
        expires_at = now + ttl
        loaded = 0

        if self._redis is not None:
            try:
                pipe = self._redis.pipeline()
                for row in indicators:
                    ind = str(row.get("indicator") or row.get("origin") or "").strip().lower()
                    if not ind:
                        continue
                    ioc_type = self._infer_ioc_type(ind, row.get("indicator_type") or row.get("type"))
                    meta = {
                        "indicator": ind,
                        "indicator_type": ioc_type.upper(),
                        "risk_score": int(row.get("risk_score") or 85),
                        "risk_label": str(row.get("risk_label") or "HIGH"),
                        "attack_type": str(row.get("attack_type") or row.get("attack") or "Threat Intel Match"),
                    }
                    skey = self._set_key(tenant_id, ioc_type)
                    mkey = self._meta_key(tenant_id)
                    pipe.sadd(skey, ind)
                    pipe.expire(skey, ttl)
                    pipe.hset(mkey, ind, json.dumps(meta))
                    pipe.expire(mkey, ttl)
                    loaded += 1
                pipe.execute()
                return loaded
            except Exception as err:
                logger.warning(f"Redis sync_indicators failed for tenant={tenant_id}; falling back to memory: {err}")
                loaded = 0

        tenant_bucket = self._mem.setdefault(tenant_id, {t: {} for t in self.VALID_TYPES})
        for row in indicators:
            ind = str(row.get("indicator") or row.get("origin") or "").strip().lower()
            if not ind:
                continue
            ioc_type = self._infer_ioc_type(ind, row.get("indicator_type") or row.get("type"))
            meta = {
                "indicator": ind,
                "indicator_type": ioc_type.upper(),
                "risk_score": int(row.get("risk_score") or 85),
                "risk_label": str(row.get("risk_label") or "HIGH"),
                "attack_type": str(row.get("attack_type") or row.get("attack") or "Threat Intel Match"),
            }
            tenant_bucket.setdefault(ioc_type, {})[ind] = (expires_at, meta)
            loaded += 1
        return loaded

    def sync_from_supabase(
        self,
        supabase_client: Any,
        tenant_id: str,
        ttl_seconds: Optional[int] = None,
    ) -> int:
        if supabase_client is None or not tenant_id:
            return 0
        try:
            res = (
                supabase_client.from_("threat_indicators")
                .select("origin, risk_score, risk_label, attack_type")
                .eq("owner_id", tenant_id)
                .limit(2000)
                .execute()
            )
            rows = getattr(res, "data", None) or []
            return self.sync_indicators(tenant_id, rows, ttl_seconds=ttl_seconds)
        except Exception as err:
            logger.warning(f"Supabase sync_from_supabase failed for tenant={tenant_id}: {err}")
            return 0

    def _lookup_one(
        self,
        tenant_id: str,
        ioc_type: str,
        value: str,
        now_ts: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        val = value.strip().lower()
        if not val or not tenant_id:
            return None

        if self._redis is not None:
            try:
                if self._redis.sismember(self._set_key(tenant_id, ioc_type), val):
                    raw_meta = self._redis.hget(self._meta_key(tenant_id), val)
                    if raw_meta:
                        return json.loads(raw_meta)
                    return {
                        "indicator": val,
                        "indicator_type": ioc_type.upper(),
                        "risk_score": 85,
                        "risk_label": "HIGH",
                        "attack_type": "Cached IOC Match",
                    }
                return None
            except Exception as err:
                logger.warning(f"Redis _lookup_one failed for tenant={tenant_id} ({ioc_type}); falling back to memory: {err}")

        now = float(now_ts if now_ts is not None else time.time())
        bucket = self._mem.get(tenant_id, {}).get(ioc_type, {})
        entry = bucket.get(val)
        if not entry:
            return None
        expires_at, meta = entry
        if now > expires_at:
            bucket.pop(val, None)
            return None
        return dict(meta)

    def match_event(
        self,
        event: Dict[str, Any],
        tenant_id: Optional[str] = None,
        now_ts: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        tid = str(tenant_id or event.get("owner_id") or "").strip()
        if not tid:
            return []

        candidates: List[Tuple[str, str]] = []
        for ip_key in ("source_ip", "ip", "destination_ip", "dest_ip"):
            v = event.get(ip_key)
            if isinstance(v, str) and v.strip():
                candidates.append(("ip", v))
        for dom_key in ("dns_query", "domain", "hostname"):
            v = event.get(dom_key)
            if isinstance(v, str) and v.strip():
                candidates.append(("domain", v))
        for hash_key in ("file_hash", "sha256", "md5"):
            v = event.get(hash_key)
            if isinstance(v, str) and v.strip():
                candidates.append(("hash", v))

        matches: List[Dict[str, Any]] = []
        seen: set[str] = set()
        for ioc_type, val in candidates:
            hit = self._lookup_one(tid, ioc_type, val, now_ts=now_ts)
            if hit and hit["indicator"] not in seen:
                seen.add(hit["indicator"])
                hit["tenant_id"] = tid
                matches.append(hit)
        return matches

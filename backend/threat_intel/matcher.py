import os
import re
import hashlib
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Set, Tuple

from backend.config.settings import settings
from backend.detection.scoring import RiskScorer

try:
    from supabase import create_client, Client
except ImportError:
    create_client = None
    Client = Any


@dataclass
class ThreatIndicatorMatch:
    """
    Represents a threat intelligence match against an indicator (IP, Domain, or Hash).
    """
    indicator: str
    indicator_type: str  # 'IP' | 'DOMAIN' | 'HASH'
    risk_score: int  # 0 to 100
    risk_label: str  # 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
    attack_type: str  # e.g., 'Malware C2', 'Botnet', 'Phishing'
    provider_name: str  # e.g., 'InternalDatabase'
    evidence: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "indicator": self.indicator,
            "indicator_type": self.indicator_type,
            "risk_score": self.risk_score,
            "risk_label": self.risk_label,
            "attack_type": self.attack_type,
            "provider_name": self.provider_name,
            "evidence": self.evidence,
        }


class ThreatIntelProvider(ABC):
    """
    Abstract Base Class for Threat Intelligence Providers.
    Allows future extension to external APIs (e.g. VirusTotal, AbuseIPDB, AlienVault)
    without querying external public APIs by default.
    """

    @property
    @abstractmethod
    def provider_name(self) -> str:
        pass

    @abstractmethod
    def lookup_ip(self, ip: str) -> Optional[ThreatIndicatorMatch]:
        pass

    @abstractmethod
    def lookup_domain(self, domain: str) -> Optional[ThreatIndicatorMatch]:
        pass

    @abstractmethod
    def lookup_hash(self, file_hash: str) -> Optional[ThreatIndicatorMatch]:
        pass


class InternalDatabaseProvider(ThreatIntelProvider):
    """
    Internal Database Threat Intelligence Provider.
    Queries the internal `threat_indicators` table in Supabase.
    Includes a local seed cache when Supabase is offline.
    """

    DEFAULT_SEED_INDICATORS: Dict[str, Dict[str, Any]] = {
        # Malicious IPs
        "198.51.100.99": {"type": "IP", "risk_score": 92, "risk_label": "CRITICAL", "attack": "Botnet Command & Control (C2)"},
        "185.220.101.5": {"type": "IP", "risk_score": 88, "risk_label": "CRITICAL", "attack": "Tor Exit Node / Anonymizer Proxy"},
        "203.0.113.42": {"type": "IP", "risk_score": 78, "risk_label": "HIGH", "attack": "Known Brute-Force Origin"},

        # Malicious Domains
        "malicious-c2.example.com": {"type": "DOMAIN", "risk_score": 95, "risk_label": "CRITICAL", "attack": "C2 Infrastructure Domain"},
        "phishing-login.net": {"type": "DOMAIN", "risk_score": 85, "risk_label": "HIGH", "attack": "Credential Harvesting Phishing Domain"},

        # Malicious File Hashes (MD5 / SHA-256)
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {"type": "HASH", "risk_score": 99, "risk_label": "CRITICAL", "attack": "Cobalt Strike Beacon Payload"},
        "44d88612fea8a8f36de82e1278abb02f": {"type": "HASH", "risk_score": 90, "risk_label": "CRITICAL", "attack": "Ransomware Dropper Signature"},
    }

    def __init__(self):
        self.supabase_client: Optional[Client] = None
        disable_seed = os.getenv("CYBERORBIT_DISABLE_DEFAULT_THREAT_SEED", "false").lower() == "true"
        self.local_cache: Dict[str, Dict[str, Any]] = {} if disable_seed else dict(self.DEFAULT_SEED_INDICATORS)

        if getattr(settings, "SUPABASE_URL", None) and getattr(settings, "SUPABASE_KEY", None) and create_client:
            try:
                self.supabase_client = create_client(settings.SUPABASE_URL, settings.SUPABASE_KEY)
                self.sync_from_supabase()
            except Exception as err:
                print(f"[InternalDatabaseProvider Warning] Could not connect to Supabase: {err}")

    @property
    def provider_name(self) -> str:
        return "InternalDatabase"

    def sync_from_supabase(self, owner_id: Optional[str] = None, limit: int = 1000):
        """Fetches indicators from Supabase threat_indicators table into local cache."""
        if not self.supabase_client:
            return
        try:
            q = self.supabase_client.from_("threat_indicators").select("*")
            if owner_id:
                q = q.eq("owner_id", owner_id)
            res = q.limit(max(1, int(limit))).execute()
            # Replace offline seed cache with authoritative database indicators
            self.local_cache = {}
            if res.data:
                for row in res.data:
                    origin = str(row.get("origin") or row.get("indicator") or "").strip()
                    if origin:
                        raw_type = str(row.get("indicator_type") or row.get("type") or "").strip().upper()
                        if raw_type in {"IP", "DOMAIN", "HASH"}:
                            ind_type = raw_type
                        else:
                            try:
                                import ipaddress
                                ipaddress.ip_address(origin)
                                ind_type = "IP"
                            except ValueError:
                                import re
                                ind_type = (
                                    "HASH"
                                    if re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", origin)
                                    else "DOMAIN"
                                )
                        row_owner = row.get("owner_id")
                        previous = self.local_cache.get(origin)
                        # None means visible to everyone (shared row).
                        if not row_owner or (previous and previous.get("owners") is None):
                            owners = None
                        else:
                            owners = set((previous or {}).get("owners") or ()) | {str(row_owner)}
                        self.local_cache[origin] = {
                            "owners": owners,
                            "type": ind_type,
                            "risk_score": row.get("risk_score", 80),
                            "risk_label": row.get("risk_label", "HIGH"),
                            "attack": row.get("attack_type", "Threat Intel Match"),
                        }
        except Exception as err:
            print(f"[InternalDatabaseProvider Warning] Sync error: {err}")

    def visible_to(self, indicator: str, owner_id: Optional[str]) -> bool:
        """False when the indicator belongs only to other tenants than `owner_id`."""
        entry = self.local_cache.get(indicator) or self.local_cache.get(indicator.lower())
        owners = (entry or {}).get("owners")
        return owners is None or not owner_id or str(owner_id) in owners

    def add_indicator(
        self,
        indicator: str,
        indicator_type: str,
        risk_score: int = 80,
        risk_label: str = "HIGH",
        attack_type: str = "Threat Intel Match",
    ):
        """Adds a new indicator to the internal database provider."""
        self.local_cache[indicator] = {
            "type": indicator_type.upper(),
            "risk_score": risk_score,
            "risk_label": risk_label.upper(),
            "attack": attack_type,
        }

    def lookup_ip(self, ip: str) -> Optional[ThreatIndicatorMatch]:
        if not ip or ip in ("0.0.0.0", "127.0.0.1"):
            return None
        if ip in self.local_cache and self.local_cache[ip]["type"] == "IP":
            meta = self.local_cache[ip]
            return ThreatIndicatorMatch(
                indicator=ip,
                indicator_type="IP",
                risk_score=meta["risk_score"],
                risk_label=meta["risk_label"],
                attack_type=meta["attack"],
                provider_name=self.provider_name,
                evidence=f"Internal Threat Intel Match on Source/Target IP {ip}: {meta['attack']} (Risk: {meta['risk_score']}/100)",
            )
        return None

    def lookup_domain(self, domain: str) -> Optional[ThreatIndicatorMatch]:
        if not domain:
            return None
        clean_domain = domain.strip().lower()
        if clean_domain in self.local_cache and self.local_cache[clean_domain]["type"] == "DOMAIN":
            meta = self.local_cache[clean_domain]
            return ThreatIndicatorMatch(
                indicator=clean_domain,
                indicator_type="DOMAIN",
                risk_score=meta["risk_score"],
                risk_label=meta["risk_label"],
                attack_type=meta["attack"],
                provider_name=self.provider_name,
                evidence=f"Internal Threat Intel Match on Domain '{clean_domain}': {meta['attack']} (Risk: {meta['risk_score']}/100)",
            )
        return None

    def lookup_hash(self, file_hash: str) -> Optional[ThreatIndicatorMatch]:
        if not file_hash:
            return None
        clean_hash = file_hash.strip().lower()
        if clean_hash in self.local_cache and self.local_cache[clean_hash]["type"] == "HASH":
            meta = self.local_cache[clean_hash]
            return ThreatIndicatorMatch(
                indicator=clean_hash,
                indicator_type="HASH",
                risk_score=meta["risk_score"],
                risk_label=meta["risk_label"],
                attack_type=meta["attack"],
                provider_name=self.provider_name,
                evidence=f"Internal Threat Intel Match on Payload Hash '{clean_hash[:16]}...': {meta['attack']} (Risk: {meta['risk_score']}/100)",
            )
        return None


class AbuseIPDBProvider(ThreatIntelProvider):
    """Optional AbuseIPDB v2 reputation lookup provider (requires ABUSEIPDB_API_KEY)."""

    def __init__(self, api_key: Optional[str] = None, timeout_sec: int = 6):
        self.api_key = (api_key or os.getenv("ABUSEIPDB_API_KEY") or "").strip()
        self.timeout_sec = timeout_sec

    @property
    def provider_name(self) -> str:
        return "AbuseIPDB"

    def lookup_ip(self, ip: str) -> Optional[ThreatIndicatorMatch]:
        rep = self.check_reputation(ip, "IP")
        if rep["reputation_status"] in {"malicious", "suspicious"} and rep["confidence_score"] is not None:
            score = int(rep["confidence_score"])
            label = "CRITICAL" if score >= 85 else ("HIGH" if score >= 60 else "MEDIUM")
            return ThreatIndicatorMatch(
                indicator=ip,
                indicator_type="IP",
                risk_score=score,
                risk_label=label,
                attack_type=rep["threat_category"] or "AbuseIPDB Reported IP",
                provider_name=self.provider_name,
                evidence=f"AbuseIPDB confidence {score}%",
            )
        return None

    def check_reputation(self, indicator: str, ind_type: str = "IP") -> Dict[str, Any]:
        if not self.api_key or not indicator or ind_type != "IP":
            return {"reputation_status": "unknown", "provider": self.provider_name, "error": "unconfigured_or_unsupported"}
        ref = f"https://www.abuseipdb.com/check/{indicator}"
        try:
            import requests

            resp = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": self.api_key, "Accept": "application/json"},
                params={"ipAddress": indicator, "maxAgeInDays": 90},
                timeout=self.timeout_sec,
            )
            if resp.status_code == 429:
                return {"reputation_status": "unknown", "provider": self.provider_name, "error": "rate_limited"}
            if not resp.ok:
                return {"reputation_status": "unknown", "provider": self.provider_name, "error": f"http_{resp.status_code}"}
            data = resp.json().get("data") or {}
            score = int(data.get("abuseConfidenceScore") or 0)
            if score >= 60:
                status = "malicious"
            elif score >= 25:
                status = "suspicious"
            else:
                status = "clean"
            return {
                "reputation_status": status,
                "provider": self.provider_name,
                "threat_category": (data.get("usageType") or "AbuseIPDB Reported IP") if score >= 25 else None,
                "confidence_score": score,
                "reference": ref,
                "error": None,
            }
        except Exception as err:
            reason = "timeout" if "timeout" in str(err).lower() else "unavailable"
            return {"reputation_status": "unknown", "provider": self.provider_name, "error": reason}

    def lookup_domain(self, domain: str) -> Optional[ThreatIndicatorMatch]:
        return None

    def lookup_hash(self, file_hash: str) -> Optional[ThreatIndicatorMatch]:
        return None


class VirusTotalProvider(ThreatIntelProvider):
    """Optional VirusTotal v3 lookup provider (requires VIRUSTOTAL_API_KEY)."""

    def __init__(self, api_key: Optional[str] = None, timeout_sec: int = 6):
        self.api_key = (api_key or os.getenv("VIRUSTOTAL_API_KEY") or "").strip()
        self.timeout_sec = timeout_sec

    @property
    def provider_name(self) -> str:
        return "VirusTotal"

    def _query_vt(self, path: str, indicator: str, ind_type: str) -> Optional[ThreatIndicatorMatch]:
        rep = self.check_reputation(indicator, ind_type)
        if rep["reputation_status"] in {"malicious", "suspicious"} and rep["confidence_score"] is not None:
            score = int(rep["confidence_score"])
            label = "CRITICAL" if score >= 85 else ("HIGH" if score >= 60 else "MEDIUM")
            return ThreatIndicatorMatch(
                indicator=indicator,
                indicator_type=ind_type,
                risk_score=score,
                risk_label=label,
                attack_type=rep["threat_category"] or "VirusTotal Malicious Detection",
                provider_name=self.provider_name,
                evidence=f"VirusTotal score {score}/100",
            )
        return None

    def check_reputation(self, indicator: str, ind_type: str = "IP") -> Dict[str, Any]:
        if not self.api_key or not indicator:
            return {"reputation_status": "unknown", "provider": self.provider_name, "error": "unconfigured"}
        vt_path = (
            f"ip_addresses/{indicator}"
            if ind_type == "IP"
            else (f"files/{indicator}" if ind_type == "HASH" else f"domains/{indicator}")
        )
        gui_path = vt_path.replace("ip_addresses/", "ip-address/").replace("domains/", "domain/").replace("files/", "file/")
        ref = f"https://www.virustotal.com/gui/{gui_path}"
        try:
            import requests

            resp = requests.get(
                f"https://www.virustotal.com/api/v3/{vt_path}",
                headers={"x-apikey": self.api_key},
                timeout=self.timeout_sec,
            )
            if resp.status_code == 429:
                return {"reputation_status": "unknown", "provider": self.provider_name, "error": "rate_limited"}
            if not resp.ok:
                return {"reputation_status": "unknown", "provider": self.provider_name, "error": f"http_{resp.status_code}"}
            attrs = (resp.json().get("data") or {}).get("attributes") or {}
            stats = attrs.get("last_analysis_stats") or {}
            malicious = int(stats.get("malicious") or 0)
            suspicious = int(stats.get("suspicious") or 0)
            harmless = int(stats.get("harmless") or 0)
            if malicious + suspicious > 0:
                score = min(100, malicious * 15 + suspicious * 5)
                status = "malicious" if score >= 60 or malicious >= 3 else "suspicious"
                cats = attrs.get("categories") or {}
                category = next(iter(cats.values()), None) if isinstance(cats, dict) and cats else "Malicious / Suspicious Indicator"
                return {
                    "reputation_status": status,
                    "provider": self.provider_name,
                    "threat_category": str(category),
                    "confidence_score": score,
                    "reference": ref,
                    "error": None,
                }
            if harmless > 0 or stats:
                return {
                    "reputation_status": "clean",
                    "provider": self.provider_name,
                    "threat_category": None,
                    "confidence_score": 0,
                    "reference": ref,
                    "error": None,
                }
            return {"reputation_status": "unknown", "provider": self.provider_name, "error": "no_analysis_stats"}
        except Exception as err:
            reason = "timeout" if "timeout" in str(err).lower() else "unavailable"
            return {"reputation_status": "unknown", "provider": self.provider_name, "error": reason}

    def lookup_ip(self, ip: str) -> Optional[ThreatIndicatorMatch]:
        return self._query_vt(f"ip_addresses/{ip}", ip, "IP")

    def lookup_domain(self, domain: str) -> Optional[ThreatIndicatorMatch]:
        return self._query_vt(f"domains/{domain}", domain, "DOMAIN")

    def lookup_hash(self, file_hash: str) -> Optional[ThreatIndicatorMatch]:
        return self._query_vt(f"files/{file_hash}", file_hash, "HASH")


class AlienVaultOTXProvider(ThreatIntelProvider):
    """Optional AlienVault OTX v1 pulse lookup provider (requires OTX_API_KEY)."""

    def __init__(self, api_key: Optional[str] = None, timeout_sec: int = 6):
        self.api_key = (api_key or os.getenv("OTX_API_KEY") or "").strip()
        self.timeout_sec = timeout_sec

    @property
    def provider_name(self) -> str:
        return "AlienVaultOTX"

    def _query_otx(self, section: str, indicator: str, ind_type: str) -> Optional[ThreatIndicatorMatch]:
        if not self.api_key or not indicator:
            return None
        try:
            import requests

            resp = requests.get(
                f"https://otx.alienvault.com/api/v1/indicators/{section}/{indicator}/general",
                headers={"X-OTX-API-KEY": self.api_key},
                timeout=self.timeout_sec,
            )
            if not resp.ok:
                return None
            pulses = int(((resp.json().get("pulse_info") or {}).get("count")) or 0)
            if pulses == 0:
                return None
            score = min(100, 45 + pulses * 8)
            label = "CRITICAL" if score >= 85 else ("HIGH" if score >= 60 else "MEDIUM")
            return ThreatIndicatorMatch(
                indicator=indicator,
                indicator_type=ind_type,
                risk_score=score,
                risk_label=label,
                attack_type="AlienVault OTX Pulse Match",
                provider_name=self.provider_name,
                evidence=f"AlienVault OTX matched {pulses} threat intelligence pulse(s)",
            )
        except Exception:
            return None

    def lookup_ip(self, ip: str) -> Optional[ThreatIndicatorMatch]:
        return self._query_otx("IPv4", ip, "IP")

    def lookup_domain(self, domain: str) -> Optional[ThreatIndicatorMatch]:
        return self._query_otx("domain", domain, "DOMAIN")

    def lookup_hash(self, file_hash: str) -> Optional[ThreatIndicatorMatch]:
        return self._query_otx("file", file_hash, "HASH")


class ThreatIntelMatcher:
    """
    CyberOrbit Threat Intelligence Matcher & Abstraction Layer.
    Evaluates canonical telemetry events against internal threat indicators
    (Source IP, Destination IP, Domains, and Hashes).

    When a match occurs:
    1. Increases event risk score.
    2. Attaches threat evidence.
    3. Creates or updates security alert.
    """

    def __init__(self, providers: Optional[List[ThreatIntelProvider]] = None):
        if providers is not None:
            self.providers: List[ThreatIntelProvider] = providers
        else:
            self.providers = [InternalDatabaseProvider()]
            if os.getenv("ABUSEIPDB_API_KEY"):
                self.providers.append(AbuseIPDBProvider())
            if os.getenv("VIRUSTOTAL_API_KEY"):
                self.providers.append(VirusTotalProvider())
            if os.getenv("OTX_API_KEY"):
                self.providers.append(AlienVaultOTXProvider())
        self.scorer = RiskScorer()
        self._reputation_cache: Dict[str, Tuple[float, Dict[str, Any]]] = {}
        self.reputation_cache_ttl_sec: int = 600

    def enrich_reputation(
        self,
        indicator: str,
        indicator_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Enrich an IP or domain with cached reputation intelligence.
        Distinguishes malicious/suspicious/clean/unknown and handles rate limits/timeouts safely.
        """
        import time

        clean_ind = str(indicator or "").strip()
        if not clean_ind:
            return {
                "indicator": "",
                "reputation_status": "unknown",
                "threat_category": None,
                "provider": None,
                "last_checked": datetime.now(timezone.utc).isoformat(),
                "confidence_score": None,
                "reference": None,
                "cached": False,
            }

        ind_type = indicator_type or (
            "IP"
            if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", clean_ind)
            else "DOMAIN"
        )
        cache_key = f"{ind_type}:{clean_ind.lower()}"
        now = time.time()
        cached_entry = self._reputation_cache.get(cache_key)
        if cached_entry and cached_entry[0] > now:
            return {**cached_entry[1], "cached": True}

        last_checked = datetime.now(timezone.utc).isoformat()
        clean_providers: List[str] = []
        clean_ref: Optional[str] = None
        best_hit: Optional[Dict[str, Any]] = None
        provider_errors: List[Dict[str, str]] = []

        for provider in self.providers:
            if hasattr(provider, "check_reputation"):
                rep = provider.check_reputation(clean_ind, ind_type)
                if rep.get("error"):
                    if rep["error"] not in {"unconfigured", "unconfigured_or_unsupported"}:
                        provider_errors.append({"provider": provider.provider_name, "reason": str(rep["error"])})
                    continue
                st = rep.get("reputation_status")
                if st in {"malicious", "suspicious"}:
                    if best_hit is None or int(rep.get("confidence_score") or 0) > int(best_hit.get("confidence_score") or 0):
                        best_hit = rep
                elif st == "clean":
                    clean_providers.append(provider.provider_name)
                    clean_ref = clean_ref or rep.get("reference")
            else:
                m = provider.lookup_ip(clean_ind) if ind_type == "IP" else provider.lookup_domain(clean_ind)
                if m is not None:
                    cand = {
                        "reputation_status": "malicious" if m.risk_score >= 60 else "suspicious",
                        "provider": m.provider_name,
                        "threat_category": m.attack_type,
                        "confidence_score": m.risk_score,
                        "reference": None,
                    }
                    if best_hit is None or cand["confidence_score"] > int(best_hit.get("confidence_score") or 0):
                        best_hit = cand

        if best_hit is not None:
            result = {
                "indicator": clean_ind,
                "reputation_status": best_hit["reputation_status"],
                "threat_category": best_hit.get("threat_category"),
                "provider": best_hit.get("provider"),
                "last_checked": last_checked,
                "confidence_score": best_hit.get("confidence_score"),
                "reference": best_hit.get("reference"),
                "cached": False,
                **({"provider_errors": provider_errors} if provider_errors else {}),
            }
        elif clean_providers and not provider_errors:
            result = {
                "indicator": clean_ind,
                "reputation_status": "clean",
                "threat_category": None,
                "provider": ", ".join(clean_providers),
                "last_checked": last_checked,
                "confidence_score": 0,
                "reference": clean_ref,
                "cached": False,
            }
        else:
            result = {
                "indicator": clean_ind,
                "reputation_status": "unknown",
                "threat_category": None,
                "provider": None,
                "last_checked": last_checked,
                "confidence_score": None,
                "reference": None,
                "cached": False,
                **({"provider_errors": provider_errors} if provider_errors else {}),
            }

        if len(self._reputation_cache) >= 1000:
            self._reputation_cache.pop(next(iter(self._reputation_cache)))
        self._reputation_cache[cache_key] = (now + self.reputation_cache_ttl_sec, result)
        return result

    def register_provider(self, provider: ThreatIntelProvider):
        """Registers an additional threat intelligence provider interface."""
        self.providers.append(provider)

    def extract_domains(self, event: Dict[str, Any]) -> List[str]:
        """Extracts potential domain names from telemetry event fields."""
        domains: Set[str] = set()
        app = str(event.get("application") or "")
        raw = event.get("raw_event") if isinstance(event.get("raw_event"), dict) else {}

        # Look in HTTP host / URL
        if "http" in raw and isinstance(raw["http"], dict):
            h = raw["http"].get("hostname") or raw["http"].get("host")
            if h:
                domains.add(str(h).strip().lower())
        elif raw.get("host"):
            domains.add(str(raw["host"]).strip().lower())

        # Look in DNS query
        if "dns" in raw and isinstance(raw["dns"], dict):
            q = raw["dns"].get("rrname") or raw["dns"].get("query")
            if q:
                domains.add(str(q).strip().lower())
        elif raw.get("query"):
            domains.add(str(raw["query"]).strip().lower())

        # Look in TLS SNI
        if "tls" in raw and isinstance(raw["tls"], dict):
            sni = raw["tls"].get("sni")
            if sni:
                domains.add(str(sni).strip().lower())
        elif raw.get("server_name"):
            domains.add(str(raw["server_name"]).strip().lower())

        # Regex fallback for domains in app string
        domain_matches = re.findall(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b", app)
        for d in domain_matches:
            domains.add(d.lower())

        return list(domains)

    def extract_hashes(self, event: Dict[str, Any]) -> List[str]:
        """Extracts MD5 and SHA-256 hashes from payload or event metadata."""
        hashes: Set[str] = set()
        raw = event.get("raw_event") if isinstance(event.get("raw_event"), dict) else {}
        payload = str(event.get("payloadSnippet") or raw.get("payload_printable") or "")

        # Look for MD5 (32 hex) and SHA-256 (64 hex)
        md5_matches = re.findall(r"\b[a-fA-F0-9]{32}\b", payload)
        sha256_matches = re.findall(r"\b[a-fA-F0-9]{64}\b", payload)

        for m in md5_matches + sha256_matches:
            hashes.add(m.lower())

        return list(hashes)

    def match_event(self, event: Dict[str, Any]) -> Tuple[List[ThreatIndicatorMatch], Dict[str, Any]]:
        """
        Evaluates an event against registered threat intelligence providers.

        Checks:
        - source_ip
        - destination_ip
        - domains
        - hashes

        When matches occur:
        - Increases risk_score
        - Attaches evidence
        - Creates or updates security alert dictionary
        """
        matches: List[ThreatIndicatorMatch] = []

        src_ip = str(event.get("source_ip") or event.get("ip") or "")
        dest_ip = str(event.get("destination_ip") or event.get("dest_ip") or "")
        domains = self.extract_domains(event)
        hashes = self.extract_hashes(event)

        for provider in self.providers:
            # 1. Source IP Lookup
            if src_ip:
                m_src = provider.lookup_ip(src_ip)
                if m_src:
                    matches.append(m_src)

            # 2. Destination IP Lookup
            if dest_ip:
                m_dest = provider.lookup_ip(dest_ip)
                if m_dest:
                    matches.append(m_dest)

            # 3. Domain Lookups
            for domain in domains:
                m_dom = provider.lookup_domain(domain)
                if m_dom:
                    matches.append(m_dom)

            # 4. Hash Lookups
            for h in hashes:
                m_hash = provider.lookup_hash(h)
                if m_hash:
                    matches.append(m_hash)

        # Never apply one tenant's private indicators to another tenant's event.
        event_owner = event.get("owner_id")
        internal = [p for p in self.providers if hasattr(p, "visible_to")]
        matches = [
            m for m in matches
            if all(p.visible_to(m.indicator, event_owner) for p in internal if p.provider_name == m.provider_name)
        ]

        # Build / Update Alert Dictionary
        alert = dict(event)

        if matches:
            top_match = max(matches, key=lambda m: m.risk_score)
            evidence_str = "; ".join(m.evidence for m in matches)

            # 1. Increase Risk Score
            initial_score = int(alert.get("risk_score", 50))
            score_boost = 25 if top_match.risk_score >= 85 else 15
            new_risk_score = min(100, max(initial_score, top_match.risk_score) + score_boost)

            # 2. Update Severity based on boosted score
            if new_risk_score >= 80:
                new_severity = "CRITICAL"
            elif new_risk_score >= 60:
                new_severity = "HIGH"
            else:
                new_severity = "MEDIUM"

            # 3. Attach Evidence & Create/Update Alert Fields
            existing_evidence = str(alert.get("evidence") or alert.get("payloadSnippet") or "")
            combined_evidence = f"[THREAT INTEL MATCH] {evidence_str}"
            if existing_evidence:
                combined_evidence = f"{combined_evidence} | Original Evidence: {existing_evidence}"

            alert["rule_id"] = alert.get("rule_id", "RL-TI-4000")
            alert["rule_name"] = f"Threat Intel Match ({top_match.attack_type})"
            alert["severity"] = new_severity
            alert["confidence"] = max(int(alert.get("confidence", 80)), 90)
            alert["risk_score"] = new_risk_score
            alert["threat_intel_match"] = True
            alert["threat_intel_matches"] = [m.to_dict() for m in matches]
            alert["evidence"] = combined_evidence
            alert["payloadSnippet"] = combined_evidence

        return matches, alert

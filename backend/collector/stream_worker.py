import argparse
import json
import logging
import os
import threading
import time
import uuid
from collections import OrderedDict, deque
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List, Optional

from backend.detection.detectors.bounded import BoundedDict
from backend.collector.stream_bus import TelemetryStreamBus
from backend.collector.zeek_collector import ZeekCollector
from backend.config.settings import settings
from backend.detection.correlation import IncidentCorrelator
from backend.detection.alert_builder import ThreatAlertBuilder
from backend.detection.detectors import BehavioralDetectorSuite
from backend.detection.detectors.network_anomaly import NetworkAnomalyDetector
from backend.detection.mitre_mapping import map_alert_to_mitre
from backend.detection.rules import DetectionRules
from backend.detection.sigma_runner import SigmaRunner
from backend.ml.detector import MLDetector
from backend.normalizer.ocsf import to_ocsf_detection_finding
from backend.normalizer.validator import (
    TelemetryValidationError,
    compute_event_hash,
    validate_telemetry_envelope,
)
from backend.threat_intel.ioc_cache import TenantIOCCache
from backend.threat_intel.matcher import InternalDatabaseProvider, ThreatIntelMatcher

try:
    from supabase import create_client
except ImportError:
    create_client = None

logger = logging.getLogger("StreamTelemetryWorker")


class StreamTelemetryWorker:
    """
    Phase 2 Event-Driven Stream Worker:
    Reads normalized telemetry records from TelemetryStreamBus (Redis Streams or memory),
    evaluates signature rules + explainable ML anomaly detection, attaches OCSF findings,
    and optionally delivers results to CyberOrbit /api/ingest/telemetry.
    """

    def __init__(
        self,
        stream_bus: Optional[TelemetryStreamBus] = None,
        group_name: str = "cyberorbit-detectors",
        consumer_name: str = "worker-01",
        ingest_url: Optional[str] = None,
        collector_token: Optional[str] = None,
        threat_intel: Optional[ThreatIntelMatcher] = None,
        correlator: Optional[IncidentCorrelator] = None,
        supabase_client: Optional[Any] = None,
        sigma_runner: Optional[SigmaRunner] = None,
        require_sink: bool = False,
    ):
        self.stream_bus = stream_bus or TelemetryStreamBus()
        self.group_name = group_name
        self.consumer_name = consumer_name
        self.rules_engine = DetectionRules()
        self.behavioral_detectors = BehavioralDetectorSuite(
            redis_client=getattr(self.stream_bus, "_client", None)
        )
        self.sigma_runner = sigma_runner or SigmaRunner()
        self.network_anomaly_detector = NetworkAnomalyDetector()
        self.ml_detector = MLDetector()
        self.threat_intel = threat_intel or ThreatIntelMatcher(
            providers=[InternalDatabaseProvider()]
        )
        self.ioc_cache = TenantIOCCache(
            redis_client=getattr(self.stream_bus, "_client", None)
        )
        self.correlator = correlator or IncidentCorrelator()
        self.supabase_client = supabase_client
        if (
            self.supabase_client is None
            and create_client is not None
            and getattr(settings, "SUPABASE_URL", None)
            and getattr(settings, "SUPABASE_KEY", None)
        ):
            try:
                self.supabase_client = create_client(
                    settings.SUPABASE_URL, settings.SUPABASE_KEY
                )
            except Exception as err:
                logger.warning(f"Supabase client init failed: {err}")

        if self.supabase_client is not None:
            try:
                hist_resp = (
                    self.supabase_client.from_("network_events")
                    .select("*")
                    .order("timestamp", desc=True)
                    .limit(200)
                    .execute()
                )
                if isinstance(hist_resp.data, list) and hist_resp.data:
                    self.network_anomaly_detector.seed_baseline(list(reversed(hist_resp.data)))
            except Exception as err:
                logger.debug(f"Historical baseline seed skipped: {err}")
        self.ingest_url = (ingest_url or os.getenv("CYBERORBIT_INGEST_URL") or "").strip() or None
        self.collector_token = (
            collector_token or os.getenv("CYBERORBIT_COLLECTOR_TOKEN") or ""
        ).strip() or None
        self.require_sink = require_sink
        self._warned_no_sink = False
        self.metrics: Dict[str, Any] = {
            "started_at": time.time(),
            "processed_total": 0,
            "alerts_generated_total": 0,
            "incidents_correlated_total": 0,
            "quarantined_total": 0,
            "deduplicated_total": 0,
            "reclaimed_total": 0,
            "errors_total": 0,
            "last_batch_timestamp": 0.0,
        }
        self._seen_event_hashes: OrderedDict[str, float] = OrderedDict()
        self.batch_rules_enabled = os.getenv("STREAM_BATCH_RULES", "true").lower() != "false"
        self.batch_window_sec = 60.0
        self._batch_windows = BoundedDict(5_000)  # (owner, source_ip) -> recent events
        self._batch_alerted = BoundedDict(20_000)  # suppresses repeats within one window
        self._reputation_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="reputation")
        self._reputation_pending: Dict[str, Any] = {}
        self.reputation_wait_sec = 0.25
        self._last_rule_sync = 0.0
        self._last_reclaim_check = 0.0
        self._last_suppression_sync = 0.0
        self._suppression_rules: List[Dict[str, Any]] = []
        if self.supabase_client is not None:
            self.rules_engine.sync_from_supabase(self.supabase_client)
            self._last_rule_sync = time.time()

    def _sync_suppression_rules(self) -> None:
        if self.supabase_client is None:
            return
        now_s = time.time()
        if now_s - self._last_suppression_sync < 60.0:
            return
        try:
            now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now_s))
            res = (
                self.supabase_client.from_("alert_suppression_rules")
                .select("*")
                .eq("is_active", True)
                .gt("expires_at", now_iso)
                .execute()
            )
            self._suppression_rules = list(getattr(res, "data", None) or [])
            self._last_suppression_sync = now_s
        except Exception as err:
            logger.debug(f"Suppression rule sync skipped: {err}")

    def _apply_suppression_rules(self, alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not alerts or not self._suppression_rules:
            return alerts
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        out: List[Dict[str, Any]] = []
        for alt in alerts:
            matched_rule = None
            a_owner = str(alt.get("owner_id") or "")
            a_rule = str(alt.get("rule_id") or alt.get("attack_vector") or "").strip().lower()
            a_ip = str(alt.get("ip") or alt.get("source_ip") or "").strip()
            a_asset = str(alt.get("asset") or alt.get("dest_ip") or "").strip().lower()
            for r in self._suppression_rules:
                if r.get("is_active") is False:
                    continue
                exp = str(r.get("expires_at") or "")
                if exp and exp <= now_iso:
                    continue
                r_owner = str(r.get("owner_id") or "")
                r_org = str(r.get("org_id") or "")
                a_org = str(alt.get("org_id") or "")
                if r_owner and a_owner and r_owner != a_owner and not (r_org and a_org and r_org == a_org):
                    continue
                r_rule = str(r.get("rule_id") or "").strip().lower()
                r_ip = str(r.get("source_ip") or "").strip()
                r_asset = str(r.get("asset") or "").strip().lower()
                if not (r_rule or r_ip or r_asset):
                    continue
                if r_rule and a_rule != r_rule:
                    continue
                if r_ip and a_ip != r_ip:
                    continue
                if r_asset and a_asset != r_asset:
                    continue
                matched_rule = r
                break

            if matched_rule:
                raw_ev = dict(alt.get("raw_event") or {})
                raw_ev["suppressed"] = True
                raw_ev["suppression_rule_id"] = matched_rule.get("id")
                raw_ev["suppression_reason"] = matched_rule.get("reason")
                raw_ev["suppression_expires_at"] = matched_rule.get("expires_at")
                out.append({**alt, "status": "DISMISSED", "raw_event": raw_ev})
            else:
                out.append(alt)
        return out

    @staticmethod
    def _incident_to_db_row(incident: Dict[str, Any], owner_id: Optional[str] = None) -> Dict[str, Any]:
        inc_key = str(incident.get("incident_id") or uuid.uuid4().hex)
        scoped_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{owner_id or ''}:{inc_key}"))
        related = []
        for a in incident.get("alerts", [])[-15:]:
            related.append({
                "id": a.get("id") or str(uuid.uuid4()),
                "rule_id": a.get("rule_id") or "CORRELATED",
                "rule_name": a.get("rule_name") or a.get("event") or "Security Alert",
                "severity": a.get("severity") or "MEDIUM",
                "evidence": a.get("evidence") or a.get("payload_snippet") or "",
                "timestamp": a.get("timestamp") or incident.get("updated_at"),
            })
        row: Dict[str, Any] = {
            "id": scoped_uuid,
            "title": incident.get("title") or "Correlated Security Incident",
            "severity": incident.get("severity") or "MEDIUM",
            "status": incident.get("status") or "OPEN",
            "risk_score": int(incident.get("risk_score", 50)),
            "source_ip": incident.get("source_ip") or "0.0.0.0",
            "target_asset": incident.get("destination_ip") or "internal-asset",
            "attack_vector": incident.get("attack_category") or "Correlated Threat",
            "rule_ids": incident.get("rule_ids") or [],
            "alert_count": int(incident.get("alert_count", 1)),
            "evidence_summary": incident.get("evidence_summary") or "",
            "related_alerts": related,
            "first_seen_at": incident.get("created_at"),
            "last_seen_at": incident.get("updated_at"),
            "created_at": incident.get("created_at"),
            "updated_at": incident.get("updated_at"),
        }
        if owner_id:
            row["owner_id"] = owner_id
        return row

    def _enrich_with_threat_intel(self, alert_rec: Dict[str, Any]) -> Dict[str, Any]:
        matches, enriched = self.threat_intel.match_event(alert_rec)
        if matches:
            alert_rec["risk_score"] = enriched.get("risk_score", alert_rec.get("risk_score", 50))
            alert_rec["severity"] = enriched.get("severity", alert_rec.get("severity", "HIGH"))
            alert_rec["confidence"] = enriched.get("confidence", alert_rec.get("confidence", 90))
            alert_rec["payload_snippet"] = enriched.get("payloadSnippet") or alert_rec.get("payload_snippet")
            alert_rec["evidence"] = enriched.get("evidence") or alert_rec.get("evidence")
            if isinstance(alert_rec.get("raw_event"), dict):
                alert_rec["raw_event"]["threat_intel_matches"] = enriched.get("threat_intel_matches", [])
        elif "risk_score" not in alert_rec:
            sev_base = {"CRITICAL": 85, "HIGH": 70, "MEDIUM": 50, "LOW": 25}
            alert_rec["risk_score"] = sev_base.get(str(alert_rec.get("severity", "MEDIUM")).upper(), 50)

        target_ind = str(alert_rec.get("ip") or alert_rec.get("source_ip") or "").strip()
        if target_ind and hasattr(self.threat_intel, "enrich_reputation"):
            is_public_ip = False
            try:
                import ipaddress
                is_public_ip = ipaddress.ip_address(target_ind).is_global
            except ValueError:
                is_public_ip = False
            if is_public_ip:
                rep = self._reputation_without_blocking(target_ind)
                if not isinstance(alert_rec.get("raw_event"), dict):
                    alert_rec["raw_event"] = {}
                alert_rec["raw_event"]["reputation_enrichment"] = rep
        return alert_rec

    def _reputation_without_blocking(self, ip: str) -> Dict[str, Any]:
        """
        Waits only briefly for slow providers. A lookup that is still running is left
        to finish in the background and fills the matcher's cache for the next alert.
        """
        future = self._reputation_pending.get(ip)
        if future is None:
            if len(self._reputation_pending) >= 200:
                return {"indicator": ip, "reputation_status": "unknown", "pending": True}
            future = self._reputation_pool.submit(self.threat_intel.enrich_reputation, ip, "IP")
            self._reputation_pending[ip] = future
            wait = self.reputation_wait_sec
        else:
            wait = 0
        try:
            result = future.result(timeout=wait)
        except FutureTimeout:
            return {"indicator": ip, "reputation_status": "unknown", "pending": True}
        except Exception as err:
            logger.debug(f"Reputation lookup failed for {ip}: {err}")
            result = {"indicator": ip, "reputation_status": "unknown"}
        self._reputation_pending.pop(ip, None)
        return result

    def _aggregate_rule_matches(self, data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Runs the multi-event rules (RL-2003/2004/2006) over this source's recent events."""
        src = str(data.get("source_ip") or "")
        if not self.batch_rules_enabled or not src:
            return []
        now = time.time()
        key = (str(data.get("owner_id") or ""), src)
        window = self._batch_windows.setdefault(key, deque(maxlen=200))
        window.append((now, data))
        while window and now - window[0][0] > self.batch_window_sec:
            window.popleft()
        fresh = []
        for match in self.rules_engine.evaluate_batch_events([ev for _, ev in window], include_single=False):
            dedupe = (*key, match.get("rule_id"), match.get("destination_ip"))
            if now - self._batch_alerted.get(dedupe, 0.0) <= self.batch_window_sec:
                continue
            self._batch_alerted[dedupe] = now
            fresh.append(match)
        return fresh

    def ingest_zeek_logs(
        self, log_dir: Optional[str] = None, owner_id: Optional[str] = None
    ) -> int:
        collector = ZeekCollector(
            log_dir=log_dir,
            owner_id=owner_id,
            stream_bus=self.stream_bus,
        )
        events = collector.run_once()
        return len(events)

    def embed_resolved_incident(self, incident: Dict[str, Any]) -> bool:
        """
        Embeds a resolved incident into public.security_knowledge_embeddings (pgvector)
        when Gemini API key and Supabase client are configured.
        """
        if str(incident.get("status", "")).upper() != "RESOLVED":
            return False
        gemini_key = (getattr(settings, "GEMINI_API_KEY", None) or os.getenv("GEMINI_API_KEY") or "").strip()
        if not gemini_key or self.supabase_client is None:
            return False

        try:
            import requests

            source_id = str(incident.get("id") or incident.get("incident_id") or "")
            if not source_id:
                return False
            title = str(incident.get("title") or f"Resolved Incident {source_id}")
            content = (
                f"Title: {title} | Severity: {incident.get('severity')} | "
                f"Vector: {incident.get('attack_vector') or incident.get('attack_category')} | "
                f"Source IP: {incident.get('source_ip')} | Target: {incident.get('target_asset') or incident.get('destination_ip')} | "
                f"Evidence: {incident.get('evidence_summary') or incident.get('summary') or ''}"
            )
            embedding_model = (os.getenv("GEMINI_EMBEDDING_MODEL") or "gemini-embedding-001").strip()
            emb_resp = requests.post(
                f"https://generativelanguage.googleapis.com/v1beta/models/{embedding_model}:embedContent",
                headers={"x-goog-api-key": gemini_key},
                json={
                    "model": f"models/{embedding_model}",
                    "content": {"parts": [{"text": content}]},
                    "outputDimensionality": 768,
                },
                timeout=10,
            )
            emb_resp.raise_for_status()
            values = emb_resp.json().get("embedding", {}).get("values")
            if not isinstance(values, list) or not values:
                return False

            row: Dict[str, Any] = {
                "source_type": "incident",
                "source_id": source_id,
                "title": title,
                "content": content,
                "metadata": {
                    "severity": incident.get("severity"),
                    "source_ip": incident.get("source_ip"),
                    "rule_ids": incident.get("rule_ids", []),
                },
                "embedding": values,
            }
            if incident.get("owner_id"):
                row["owner_id"] = incident["owner_id"]

            self.supabase_client.from_("security_knowledge_embeddings").upsert(
                [row], on_conflict="owner_id,source_type,source_id"
            ).execute()
            return True
        except Exception as err:
            logger.warning(f"Failed to embed resolved incident: {err}")
            return False

    def process_record(self, envelope: Dict[str, Any]) -> Dict[str, Any]:
        target_table = envelope.get("target_table")
        data = envelope.get("data") if isinstance(envelope.get("data"), dict) else {}

        generated_alerts: List[Dict[str, Any]] = []
        correlated_incidents: Dict[str, Dict[str, Any]] = {}

        if target_table == "alerts" and data:
            enriched_alert = self._enrich_with_threat_intel(dict(data))
            generated_alerts.append(enriched_alert)
        elif target_table == "network_events" and data:
            cached_ioc_matches = self.ioc_cache.match_event(data, tenant_id=data.get("owner_id"))
            if cached_ioc_matches:
                data = dict(data)
                raw_ev = dict(data.get("raw_event") or {})
                raw_ev["ioc_matches"] = cached_ioc_matches
                data["raw_event"] = raw_ev

            ti_matches, ti_alert_base = self.threat_intel.match_event(data)
            rule_matches = self.rules_engine.evaluate_single_event(data)
            behav_matches = self.behavioral_detectors.evaluate_event(data)
            src_ip = str(data.get("source_ip") or "")
            owner_key = str(data.get("owner_id") or "")
            now_ts = time.time()
            has_behav_port_scan = any(
                "port" in str(m.get("rule_id", "") + " " + m.get("rule_name", "") + " " + m.get("alert_type", "")).lower()
                and "scan" in str(m.get("rule_id", "") + " " + m.get("rule_name", "") + " " + m.get("alert_type", "")).lower()
                for m in behav_matches
            )
            if has_behav_port_scan and src_ip:
                self._batch_alerted[(owner_key, src_ip, "BEHAV_PORT_SCAN")] = now_ts
            agg_matches = self._aggregate_rule_matches(data)
            if src_ip and (
                has_behav_port_scan
                or now_ts - self._batch_alerted.get((owner_key, src_ip, "BEHAV_PORT_SCAN"), 0.0) <= self.batch_window_sec
            ):
                agg_matches = [m for m in agg_matches if m.get("rule_id") != "RL-2003"]
            rule_matches = rule_matches + agg_matches
            sigma_matches = self.sigma_runner.evaluate_event(data)
            for match in rule_matches + behav_matches + sigma_matches:
                is_behav = str(match.get("rule_id") or "").startswith("BEHAV-")
                is_sigma = str(match.get("rule_name") or "").startswith("[Sigma]")
                base_conf = int(match.get("confidence", 85))
                boosted_conf = min(100, base_conf + (15 if cached_ioc_matches else 0))
                src_label = (
                    "stream-worker-behavioral"
                    if is_behav
                    else ("stream-worker-rules" if is_sigma else "stream-worker")
                )
                alert_rec = ThreatAlertBuilder.build_alert(
                    {**match, "confidence": boosted_conf},
                    source_event=data,
                    source_label=src_label,
                    ioc_matches=cached_ioc_matches,
                )
                self._enrich_with_threat_intel(alert_rec)
                alert_rec["raw_event"]["ocsf_finding"] = to_ocsf_detection_finding(alert_rec)
                generated_alerts.append(alert_rec)

            net_anomaly = self.network_anomaly_detector.evaluate(data)
            if net_anomaly is not None:
                alert_rec = ThreatAlertBuilder.build_alert(
                    net_anomaly,
                    source_event=data,
                    source_label=net_anomaly.get("source", "stream-worker-network-anomaly"),
                    ioc_matches=cached_ioc_matches,
                )
                self._enrich_with_threat_intel(alert_rec)
                alert_rec["raw_event"]["ocsf_finding"] = to_ocsf_detection_finding(alert_rec)
                generated_alerts.append(alert_rec)

            ml_result = self.ml_detector.detect_anomaly(data)
            ml_score = float(ml_result.get("anomaly_score", 0))
            if ml_result.get("is_anomaly") and ml_score >= 0.7:
                ml_severity = "HIGH" if ml_score >= 0.85 else "MEDIUM"
                drivers = ", ".join(
                    f"{f['feature']}({f['z_score']}σ)"
                    for f in ml_result.get("top_contributing_features", [])
                )
                alert_rec = ThreatAlertBuilder.build_alert(
                    {
                        "rule_id": f"ML-{ml_result.get('model_version', '1.0')}",
                        "rule_name": "IsolationForest Behavioral Outlier",
                        "severity": ml_severity,
                        "confidence": int(round(ml_score * 100)),
                        "source_ip": data.get("source_ip") or "0.0.0.0",
                        "destination_ip": data.get("destination_ip") or "0.0.0.0",
                        "mitre_attack": "T1071",
                        "evidence": f"ML score={ml_result['anomaly_score']} | drivers={drivers}",
                    },
                    source_event=data,
                    source_label="stream-worker-ml",
                    ioc_matches=cached_ioc_matches,
                )
                alert_rec["attack_vector"] = "Behavioral Anomaly (IsolationForest)"
                alert_rec["shap_attributions"] = ml_result.get("shap_attributions", [])
                if not isinstance(alert_rec.get("raw_event"), dict):
                    alert_rec["raw_event"] = {}
                alert_rec["raw_event"]["ml_explanation"] = ml_result
                alert_rec["raw_event"]["shap_attributions"] = ml_result.get("shap_attributions", [])
                alert_rec["raw_event"]["ocsf_finding"] = to_ocsf_detection_finding(alert_rec)
                if data.get("owner_id"):
                    alert_rec["owner_id"] = data["owner_id"]
                self._enrich_with_threat_intel(alert_rec)
                generated_alerts.append(alert_rec)

            if ti_matches and not generated_alerts:
                alert_rec = {
                    "severity": ti_alert_base.get("severity", "HIGH"),
                    "event": ti_alert_base.get("rule_name") or "Threat Intel Match",
                    "ip": data.get("source_ip") or "0.0.0.0",
                    "dest_ip": data.get("destination_ip"),
                    "source_port": data.get("source_port"),
                    "destination_port": data.get("destination_port"),
                    "protocol": data.get("protocol"),
                    "asset": data.get("destination_ip") or "internal-asset",
                    "timestamp": data.get("timestamp"),
                    "detected_at": data.get("timestamp"),
                    "status": "UNREVIEWED",
                    "confidence": int(ti_alert_base.get("confidence", 90)),
                    "risk_score": int(ti_alert_base.get("risk_score", 85)),
                    "payload_snippet": ti_alert_base.get("evidence") or "Threat Intel IOC Match",
                    "attack_vector": "Threat Intelligence Match",
                    "rule_id": ti_alert_base.get("rule_id", "RL-TI-4000"),
                    "rule_name": ti_alert_base.get("rule_name", "Threat Intel Match"),
                    "source": "stream-worker-ti",
                    "raw_event": {
                        "event": data,
                        "threat_intel_matches": ti_alert_base.get("threat_intel_matches", []),
                    },
                }
                if data.get("owner_id"):
                    alert_rec["owner_id"] = data["owner_id"]
                alert_rec["raw_event"]["ocsf_finding"] = to_ocsf_detection_finding(alert_rec)
                generated_alerts.append(alert_rec)

        for alert_rec in generated_alerts:
            if not alert_rec.get("event_hash"):
                alert_rec["event_hash"] = compute_event_hash(alert_rec)
            if not alert_rec.get("id"):
                det_key = f"{alert_rec.get('owner_id') or ''}:{alert_rec.get('rule_id') or ''}:{alert_rec.get('ip') or ''}:{alert_rec.get('timestamp') or ''}"
                alert_rec["id"] = str(uuid.uuid5(uuid.NAMESPACE_DNS, det_key))
            inc = self.correlator.correlate_alert(alert_rec)
            db_inc = self._incident_to_db_row(inc, owner_id=alert_rec.get("owner_id"))
            correlated_incidents[db_inc["id"]] = db_inc

        return {
            "target_table": target_table,
            "data": data,
            "generated_alerts": generated_alerts,
            "correlated_incidents": list(correlated_incidents.values()),
        }

    def process_once(self, count: int = 50, reclaim_idle_ms: int = 30_000) -> Dict[str, int]:
        self.stream_bus.set_heartbeat(self.consumer_name, ttl_seconds=30)
        if self.supabase_client is not None and time.time() - self._last_rule_sync >= 60.0:
            self.rules_engine.sync_from_supabase(self.supabase_client)
            self._last_rule_sync = time.time()

        entries: List[Any] = []
        if time.time() - self._last_reclaim_check >= max(1.0, reclaim_idle_ms / 1000.0):
            reclaimed = self.stream_bus.reclaim_pending(
                self.group_name,
                self.consumer_name,
                min_idle_ms=reclaim_idle_ms,
                count=count,
            )
            self._last_reclaim_check = time.time()
            if reclaimed:
                self.metrics["reclaimed_total"] += len(reclaimed)
                entries.extend(reclaimed)

        if len(entries) < count:
            entries.extend(
                self.stream_bus.read_batch(
                    self.group_name,
                    self.consumer_name,
                    count=count - len(entries),
                    block_ms=200,
                )
            )
        if not entries:
            return {"processed": 0, "alerts_generated": 0, "incidents_correlated": 0, "acked": 0}

        alerts_batch: List[Dict[str, Any]] = []
        events_batch: List[Dict[str, Any]] = []
        incidents_by_id: Dict[str, Dict[str, Any]] = {}
        msg_ids: List[str] = []
        quarantined_ids: List[str] = []
        batch_dedupe_keys: List[str] = []
        batch_dedupe_set: set = set()
        quarantined_count = 0
        deduped_count = 0

        for msg_id, envelope in entries:
            try:
                validated = validate_telemetry_envelope(envelope)
            except TelemetryValidationError as err:
                quarantined_count += 1
                self.metrics["quarantined_total"] += 1
                self.stream_bus.publish_quarantine({
                    "source": str(envelope.get("data", {}).get("source", "unknown")) if isinstance(envelope, dict) and isinstance(envelope.get("data"), dict) else "unknown",
                    "reason": err.reason_code,
                    "message": str(err)[:256],
                    "raw_snippet": json.dumps(envelope, default=str)[:4000],
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                })
                quarantined_ids.append(msg_id)
                continue

            ev_data = validated["data"]
            ev_hash = ev_data.get("event_hash") or compute_event_hash(ev_data)
            dedupe_key = f"{ev_data.get('owner_id') or ''}:{validated['target_table']}:{ev_hash}"
            if dedupe_key in self._seen_event_hashes or dedupe_key in batch_dedupe_set:
                deduped_count += 1
                self.metrics["deduplicated_total"] += 1
                msg_ids.append(msg_id)
                continue
            batch_dedupe_set.add(dedupe_key)
            batch_dedupe_keys.append(dedupe_key)

            msg_ids.append(msg_id)
            res = self.process_record(validated)
            if res["target_table"] == "network_events" and res["data"]:
                events_batch.append(res["data"])
            alerts_batch.extend(res["generated_alerts"])
            for inc in res.get("correlated_incidents", []):
                incidents_by_id[inc["id"]] = inc

        if quarantined_ids:
            self.stream_bus.ack(self.group_name, quarantined_ids)

        if not msg_ids:
            return {
                "processed": 0,
                "alerts_generated": 0,
                "incidents_correlated": 0,
                "quarantined": quarantined_count,
                "deduplicated": deduped_count,
                "acked": len(quarantined_ids),
            }

        incidents_batch = list(incidents_by_id.values())

        if self.ingest_url and self.collector_token and (alerts_batch or events_batch or incidents_batch):
            import requests
            try:
                self._sync_suppression_rules()
                alerts_batch = self._apply_suppression_rules(alerts_batch)
                resp = requests.post(
                    self.ingest_url,
                    headers={
                        "X-Collector-Token": self.collector_token,
                        "Content-Type": "application/json",
                    },
                    json={
                        "alerts": alerts_batch,
                        "network_events": events_batch,
                        "incidents": incidents_batch,
                    },
                    timeout=10,
                )
                resp.raise_for_status()
            except Exception as err:
                self.metrics["errors_total"] += 1
                logger.error(f"Ingest delivery failed, leaving batch unacked: {err}")
                return {
                    "processed": len(entries),
                    "alerts_generated": len(alerts_batch),
                    "incidents_correlated": len(incidents_batch),
                    "acked": 0,
                }
        elif self.supabase_client is not None:
            try:
                self._sync_suppression_rules()
                alerts_batch = self._apply_suppression_rules(alerts_batch)
                if events_batch:
                    self.supabase_client.from_("network_events").upsert(
                        events_batch, on_conflict="id"
                    ).execute()
                if alerts_batch:
                    self.supabase_client.from_("alerts").upsert(
                        alerts_batch, on_conflict="id"
                    ).execute()
                if incidents_batch:
                    self.supabase_client.from_("incidents").upsert(
                        incidents_batch, on_conflict="id"
                    ).execute()
            except Exception as err:
                self.metrics["errors_total"] += 1
                logger.error(f"Supabase commit failed, leaving batch unacked: {err}")
                return {
                    "processed": len(msg_ids),
                    "alerts_generated": len(alerts_batch),
                    "incidents_correlated": len(incidents_batch),
                    "quarantined": quarantined_count,
                    "deduplicated": deduped_count,
                    "acked": len(quarantined_ids),
                }
        else:
            if self.require_sink and (alerts_batch or events_batch or incidents_batch):
                self.metrics["errors_total"] += 1
                logger.error(
                    "No delivery sink configured (set SUPABASE_URL + SUPABASE_SERVICE_ROLE_KEY "
                    "or CYBERORBIT_INGEST_URL + CYBERORBIT_COLLECTOR_TOKEN); leaving batch unacked."
                )
                return {
                    "processed": len(msg_ids),
                    "alerts_generated": len(alerts_batch),
                    "incidents_correlated": len(incidents_batch),
                    "quarantined": quarantined_count,
                    "deduplicated": deduped_count,
                    "acked": len(quarantined_ids),
                }
            if not self._warned_no_sink and (alerts_batch or events_batch or incidents_batch):
                self._warned_no_sink = True
                logger.warning(
                    "StreamTelemetryWorker running with no delivery sink; "
                    "batch results will not be persisted."
                )

        # Record dedupe keys only after HTTP/DB delivery succeeds so failed batches retry cleanly
        now_ts = time.time()
        for dk in batch_dedupe_keys:
            self._seen_event_hashes[dk] = now_ts
            if len(self._seen_event_hashes) > 50_000:
                self._seen_event_hashes.popitem(last=False)

        acked = self.stream_bus.ack(self.group_name, msg_ids)
        self.metrics["processed_total"] += len(entries)
        self.metrics["alerts_generated_total"] += len(alerts_batch)
        self.metrics["incidents_correlated_total"] += len(incidents_batch)
        self.metrics["last_batch_timestamp"] = time.time()
        return {
            "processed": len(msg_ids),
            "alerts_generated": len(alerts_batch),
            "incidents_correlated": len(incidents_batch),
            "quarantined": quarantined_count,
            "deduplicated": deduped_count,
            "acked": acked + len(quarantined_ids),
        }

    def get_health(self) -> Dict[str, Any]:
        return {
            "status": "ok",
            "backend_mode": self.stream_bus.backend_mode,
            "stream_name": self.stream_bus.stream_name,
            "consumer_name": self.consumer_name,
            "uptime_seconds": round(time.time() - self.metrics["started_at"], 1),
            "stream_lag": self.stream_bus.stream_lag(),
            "quarantine_count": self.stream_bus.quarantine_count(),
            "reclaimed_total": self.metrics["reclaimed_total"],
            "active_incidents_cached": len(self.correlator.incidents),
            "custom_rules_loaded": len(self.rules_engine.custom_rules),
        }

    def get_prometheus_metrics(self) -> str:
        uptime = round(time.time() - self.metrics["started_at"], 1)
        lines = [
            "# HELP cyberorbit_worker_uptime_seconds StreamTelemetryWorker uptime in seconds.",
            "# TYPE cyberorbit_worker_uptime_seconds gauge",
            f"cyberorbit_worker_uptime_seconds {uptime}",
            "# HELP cyberorbit_worker_processed_total Total telemetry envelopes processed.",
            "# TYPE cyberorbit_worker_processed_total counter",
            f"cyberorbit_worker_processed_total {self.metrics['processed_total']}",
            "# HELP cyberorbit_worker_alerts_generated_total Total alerts emitted by worker.",
            "# TYPE cyberorbit_worker_alerts_generated_total counter",
            f"cyberorbit_worker_alerts_generated_total {self.metrics['alerts_generated_total']}",
            "# HELP cyberorbit_worker_incidents_correlated_total Total incident updates correlated.",
            "# TYPE cyberorbit_worker_incidents_correlated_total counter",
            f"cyberorbit_worker_incidents_correlated_total {self.metrics['incidents_correlated_total']}",
            "# HELP cyberorbit_worker_quarantined_total Total malformed telemetry envelopes quarantined.",
            "# TYPE cyberorbit_worker_quarantined_total counter",
            f"cyberorbit_worker_quarantined_total {self.metrics['quarantined_total']}",
            "# HELP cyberorbit_worker_reclaimed_total Total stale pending envelopes reclaimed via XAUTOCLAIM.",
            "# TYPE cyberorbit_worker_reclaimed_total counter",
            f"cyberorbit_worker_reclaimed_total {self.metrics['reclaimed_total']}",
            "# HELP cyberorbit_worker_stream_lag Current stream backlog length.",
            "# TYPE cyberorbit_worker_stream_lag gauge",
            f"cyberorbit_worker_stream_lag {self.stream_bus.stream_lag()}",
            "# HELP cyberorbit_worker_errors_total Total worker delivery or persistence errors.",
            "# TYPE cyberorbit_worker_errors_total counter",
            f"cyberorbit_worker_errors_total {self.metrics['errors_total']}",
            "",
        ]
        return "\n".join(lines)

    def start_metrics_server(self, port: int = 9108) -> HTTPServer:
        worker_ref = self

        class WorkerObservabilityHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/healthz" or self.path == "/readyz":
                    body = json.dumps(worker_ref.get_health()).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/metrics":
                    body = worker_ref.get_prometheus_metrics().encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:
                return

        server = HTTPServer(("0.0.0.0", port), WorkerObservabilityHandler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        return server

    def run_forever(self, poll_interval: float = 0.5) -> None:
        logger.info(
            f"StreamTelemetryWorker active ({self.stream_bus.backend_mode} backend) "
            f"on stream '{self.stream_bus.stream_name}'"
        )
        while True:
            try:
                stats = self.process_once()
                if stats["processed"] == 0:
                    time.sleep(poll_interval)
            except Exception as err:
                self.metrics["errors_total"] += 1
                logger.error(f"StreamTelemetryWorker loop error (retrying): {err}")
                time.sleep(poll_interval)


def main() -> None:
    parser = argparse.ArgumentParser(description="CyberOrbit Telemetry Stream Consumer Worker")
    parser.add_argument("--once", action="store_true", help="Drain one batch and exit")
    parser.add_argument("--metrics-port", type=int, default=int(os.getenv("WORKER_METRICS_PORT", "0")), help="Optional HTTP port for /healthz and /metrics")
    args = parser.parse_args()

    require_sink = os.getenv("WORKER_DRY_RUN", "").strip().lower() != "true"
    worker = StreamTelemetryWorker(require_sink=require_sink)
    if (
        require_sink
        and worker.supabase_client is None
        and not (worker.ingest_url and worker.collector_token)
    ):
        logger.warning(
            "StreamTelemetryWorker started with NO delivery sink configured! "
            "Batches will remain unacked until SUPABASE_URL/SUPABASE_SERVICE_ROLE_KEY "
            "or CYBERORBIT_INGEST_URL/CYBERORBIT_COLLECTOR_TOKEN are provided "
            "(or set WORKER_DRY_RUN=true for local dry-run mode)."
        )
    if args.metrics_port > 0:
        worker.start_metrics_server(args.metrics_port)
    if args.once:
        print(worker.process_once())
    else:
        worker.run_forever()


if __name__ == "__main__":
    main()

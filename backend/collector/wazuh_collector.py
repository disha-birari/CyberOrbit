"""Wazuh alerts.json / Integrator Connector for CyberOrbit SOC."""
import argparse
import hashlib
import json
import logging
import os
import sys
import time
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.collector.stream_bus import TelemetryStreamBus
from backend.detection.scoring import RiskScorer
from backend.normalizer.validator import compute_event_hash

logger = logging.getLogger("WazuhCollector")
if not logger.handlers:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)],
    )


class WazuhCollector:
    """
    Production Wazuh Telemetry Connector for CyberOrbit SOC.
    Reads Wazuh alerts.json (NDJSON), normalizes alerts + network events,
    deduplicates by SHA-256 event signature, and ships to:
      1) Redis Streams (TelemetryStreamBus),
      2) CyberOrbit /api/ingest/telemetry (X-Collector-Token), or
      3) Supabase client directly (with dry-run fallback).
    """

    def __init__(
        self,
        log_path: Optional[Path] = None,
        batch_size: int = 50,
        owner_id: Optional[str] = None,
        ingest_url: Optional[str] = None,
        collector_token: Optional[str] = None,
        stream_bus: Optional[TelemetryStreamBus] = None,
        supabase_client: Optional[Any] = None,
    ):
        env_path = os.getenv("WAZUH_ALERTS_PATH", "").strip()
        if log_path:
            self.log_path = Path(log_path)
        elif env_path:
            self.log_path = Path(env_path)
        else:
            self.log_path = Path("/var/ossec/logs/alerts/alerts.json")

        self.batch_size = max(1, int(os.getenv("COLLECTOR_BATCH_SIZE", batch_size)))
        self.owner_id = (owner_id or os.getenv("COLLECTOR_OWNER_ID") or "").strip() or None
        self.ingest_url = (ingest_url or os.getenv("CYBERORBIT_INGEST_URL") or "").strip() or None
        self.collector_token = (collector_token or os.getenv("CYBERORBIT_COLLECTOR_TOKEN") or "").strip() or None
        self.stream_bus = stream_bus or (TelemetryStreamBus() if os.getenv("REDIS_URL") else None)
        self.supabase_client = supabase_client
        self.max_seen_event_ids = 50_000
        self.seen_event_ids: OrderedDict[str, float] = OrderedDict()
        self.scorer = RiskScorer()

    def _record_seen_event_id(self, event_id: str) -> None:
        self.seen_event_ids[event_id] = time.time()
        if len(self.seen_event_ids) > self.max_seen_event_ids:
            self.seen_event_ids.popitem(last=False)

    @staticmethod
    def map_severity(level: Any) -> str:
        try:
            lvl = int(level)
        except (TypeError, ValueError):
            lvl = 3
        if lvl >= 12:
            return "CRITICAL"
        if lvl >= 8:
            return "HIGH"
        if lvl >= 5:
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def normalize_timestamp(ts_raw: Any) -> str:
        if isinstance(ts_raw, str) and ts_raw.strip():
            s = ts_raw.strip()
            try:
                if len(s) >= 5 and s[-5] in ("+", "-") and s[-4:].isdigit():
                    s = s[:-5] + s[-5:-2] + ":" + s[-2:]
                if s.endswith("Z"):
                    s = s[:-1] + "+00:00"
                dt = datetime.fromisoformat(s)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc).isoformat()
            except ValueError:
                pass
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def generate_event_id(raw: Dict[str, Any], owner_id: Optional[str] = None) -> str:
        rule = raw.get("rule") or {}
        agent = raw.get("agent") or {}
        data = raw.get("data") or {}
        seed = "|".join([
            owner_id or "",
            str(raw.get("id") or ""),
            str(raw.get("timestamp") or ""),
            str(rule.get("id") or ""),
            str(agent.get("id") or agent.get("name") or ""),
            str(data.get("srcip") or raw.get("srcip") or ""),
            str(raw.get("full_log") or "")[:120],
        ])
        return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]

    def normalize_alert(self, raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(raw, dict):
            return None
        rule = raw.get("rule") if isinstance(raw.get("rule"), dict) else {}
        agent = raw.get("agent") if isinstance(raw.get("agent"), dict) else {}
        data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
        mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}

        ts_iso = self.normalize_timestamp(raw.get("timestamp"))
        event_id = self.generate_event_id(raw, owner_id=self.owner_id)
        severity = self.map_severity(rule.get("level"))

        src_ip = str(data.get("srcip") or raw.get("srcip") or agent.get("ip") or "0.0.0.0").strip()
        dst_ip = str(data.get("dstip") or raw.get("dstip") or agent.get("ip") or "127.0.0.1").strip()
        src_port = data.get("srcport") or raw.get("srcport")
        dst_port = data.get("dstport") or raw.get("dstport")
        protocol = str(data.get("protocol") or raw.get("protocol") or "WAZUH").upper()
        asset = str(agent.get("name") or agent.get("ip") or "wazuh-agent").strip()
        rule_id = str(rule.get("id") or "WAZUH-RULE").strip()
        rule_desc = str(rule.get("description") or raw.get("decoder", {}).get("name") or "Wazuh Security Alert").strip()
        groups = rule.get("groups") if isinstance(rule.get("groups"), list) else []
        mitre_ids = mitre.get("id") if isinstance(mitre.get("id"), list) else []
        attack_vector = ", ".join(str(m) for m in (mitre_ids or groups[:3])) or "Host / Endpoint Telemetry"

        confidence = min(99, max(45, int(rule.get("level") or 5) * 6 + 30))
        risk_score, _ = self.scorer.calculate_score(
            rule_severity=severity,
            rule_confidence=confidence,
            asset_criticality="HIGH" if severity in ("CRITICAL", "HIGH") else "MEDIUM",
        )

        alert_record = {
            "id": f"wazuh-{event_id}",
            "severity": severity,
            "event": rule_desc,
            "rule_id": rule_id,
            "rule_name": rule_desc,
            "ip": src_ip,
            "dest_ip": dst_ip,
            "source_port": int(src_port) if str(src_port).isdigit() else None,
            "destination_port": int(dst_port) if str(dst_port).isdigit() else None,
            "protocol": protocol,
            "asset": asset,
            "attack_vector": attack_vector,
            "status": "UNREVIEWED",
            "confidence": risk_score,
            "payload_snippet": str(raw.get("full_log") or rule_desc)[:400],
            "source": "wazuh",
            "timestamp": ts_iso,
            "detected_at": ts_iso,
            "raw_event": raw,
        }
        if self.owner_id:
            alert_record["owner_id"] = self.owner_id
        alert_record["event_hash"] = compute_event_hash(alert_record)

        net_record = {
            "id": f"wazuh-ev-{event_id}",
            "timestamp": ts_iso,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": alert_record["source_port"] or 0,
            "destination_port": alert_record["destination_port"] or 0,
            "protocol": protocol,
            "duration": 0.0,
            "bytes_in": 0,
            "bytes_out": 0,
            "packets_in": 1,
            "packets_out": 0,
            "application": str((raw.get("decoder") or {}).get("name") or "wazuh-agent"),
            "event_type": "wazuh_alert",
            "source": "wazuh",
            "raw_event": raw,
        }
        if self.owner_id:
            net_record["owner_id"] = self.owner_id
        net_record["event_hash"] = compute_event_hash(net_record)

        return {"alert": alert_record, "network_event": net_record}

    def dispatch_batch(self, normalized_items: List[Dict[str, Any]]) -> Dict[str, int]:
        counts = {"alerts": 0, "network_events": 0, "errors": 0}
        if not normalized_items:
            return counts

        payload = {
            "alerts": [i["alert"] for i in normalized_items],
            "network_events": [i["network_event"] for i in normalized_items],
        }

        if self.ingest_url and self.collector_token:
            try:
                import requests
                headers = {
                    "Content-Type": "application/json",
                    "X-Collector-Token": self.collector_token,
                }
                resp = requests.post(self.ingest_url, headers=headers, json=payload, timeout=10)
                if resp.status_code in (200, 201):
                    ing = resp.json().get("ingested", {})
                    counts["alerts"] += int(ing.get("alerts", len(payload["alerts"])))
                    counts["network_events"] += int(ing.get("network_events", len(payload["network_events"])))
                    return counts
                logger.error(f"Wazuh ingest API error HTTP {resp.status_code}: {resp.text[:200]}")
                counts["errors"] += len(normalized_items)
                return counts
            except Exception as err:
                logger.error(f"Wazuh ingest request failed: {err}")
                counts["errors"] += len(normalized_items)
                return counts

        if self.stream_bus is not None:
            bus_records: List[Dict[str, Any]] = []
            for item in normalized_items:
                bus_records.append({"target_table": "alerts", "data": item["alert"]})
                bus_records.append({"target_table": "network_events", "data": item["network_event"]})
            published = self.stream_bus.publish_batch(bus_records)
            counts["alerts"] = len(normalized_items)
            counts["network_events"] = len(normalized_items)
            logger.info(f"Published {published} Wazuh records to Redis StreamBus.")
            return counts

        if self.supabase_client is not None:
            try:
                self.supabase_client.from_("alerts").upsert(payload["alerts"]).execute()
                self.supabase_client.from_("network_events").upsert(payload["network_events"]).execute()
                counts["alerts"] += len(payload["alerts"])
                counts["network_events"] += len(payload["network_events"])
                return counts
            except Exception as err:
                logger.error(f"Wazuh Supabase upsert failed: {err}")
                counts["errors"] += len(normalized_items)
                return counts

        # Dry-run fallback
        counts["alerts"] = len(payload["alerts"])
        counts["network_events"] = len(payload["network_events"])
        return counts

    def run_once(self) -> Dict[str, int]:
        if not self.log_path.exists():
            logger.warning(f"Wazuh alerts.json not found at {self.log_path}")
            return {"total_lines": 0, "ingested": 0, "skipped_duplicates": 0, "malformed": 0}

        total_lines = 0
        malformed = 0
        skipped_duplicates = 0
        batch: List[Dict[str, Any]] = []
        totals = {"alerts": 0, "network_events": 0, "errors": 0}

        with open(self.log_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                total_lines += 1
                s = line.strip()
                if not s:
                    continue
                try:
                    raw = json.loads(s)
                except json.JSONDecodeError:
                    malformed += 1
                    continue

                ev_id = self.generate_event_id(raw, owner_id=self.owner_id)
                if ev_id in self.seen_event_ids:
                    skipped_duplicates += 1
                    continue
                self._record_seen_event_id(ev_id)

                norm = self.normalize_alert(raw)
                if norm:
                    batch.append(norm)
                if len(batch) >= self.batch_size:
                    res = self.dispatch_batch(batch)
                    for k in totals:
                        totals[k] += res.get(k, 0)
                    batch.clear()

        if batch:
            res = self.dispatch_batch(batch)
            for k in totals:
                totals[k] += res.get(k, 0)
            batch.clear()

        return {
            "total_lines": total_lines,
            "ingested": totals["alerts"],
            "skipped_duplicates": skipped_duplicates,
            "malformed": malformed,
        }

    def replay_file(self) -> Dict[str, int]:
        """Idempotently replay alerts.json from byte 0 (resets in-memory seen cache)."""
        self.seen_event_ids.clear()
        return self.run_once()

    def watch(self, poll_interval: float = 1.0) -> None:
        logger.info(f"Watching Wazuh alerts.json: {self.log_path}")
        if self.log_path.exists():
            self.run_once()
        batch: List[Dict[str, Any]] = []
        f = None
        cur_inode = None
        try:
            while True:
                if f is None:
                    if not self.log_path.exists():
                        time.sleep(poll_interval)
                        continue
                    try:
                        f = open(self.log_path, "r", encoding="utf-8", errors="ignore")
                        st = os.fstat(f.fileno())
                        cur_inode = (st.st_dev, st.st_ino)
                        f.seek(0, os.SEEK_END)
                    except OSError:
                        f = None
                        cur_inode = None
                        time.sleep(poll_interval)
                        continue

                line = f.readline()
                if not line:
                    if batch:
                        self.dispatch_batch(batch)
                        batch.clear()
                    try:
                        st = os.stat(self.log_path)
                        if (st.st_dev, st.st_ino) != cur_inode:
                            logger.info(f"Log rotation detected on {self.log_path}; reopening from start.")
                            f.close()
                            f = open(self.log_path, "r", encoding="utf-8", errors="ignore")
                            cur_inode = (st.st_dev, st.st_ino)
                        elif st.st_size < f.tell():
                            logger.info(f"Log truncation detected on {self.log_path}; resetting to start.")
                            f.seek(0)
                    except FileNotFoundError:
                        f.close()
                        f = None
                        cur_inode = None
                    time.sleep(poll_interval)
                    continue
                s = line.strip()
                if not s:
                    continue
                try:
                    raw = json.loads(s)
                except json.JSONDecodeError:
                    continue
                ev_id = self.generate_event_id(raw, owner_id=self.owner_id)
                if ev_id in self.seen_event_ids:
                    continue
                self._record_seen_event_id(ev_id)
                norm = self.normalize_alert(raw)
                if norm:
                    batch.append(norm)
                if len(batch) >= self.batch_size:
                    self.dispatch_batch(batch)
                    batch.clear()
        finally:
            if f is not None:
                f.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="CyberOrbit Wazuh Alerts Connector")
    parser.add_argument("--once", action="store_true", help="Ingest existing alerts.json once and exit")
    parser.add_argument("--replay", action="store_true", help="Idempotently replay alerts.json from start")
    parser.add_argument("--watch", action="store_true", help="Continuously tail Wazuh alerts.json")
    parser.add_argument("--log-path", type=str, help="Path to Wazuh alerts.json")
    args = parser.parse_args()

    collector = WazuhCollector(log_path=Path(args.log_path) if args.log_path else None)
    if args.watch:
        collector.watch()
    elif args.replay:
        collector.replay_file()
    else:
        collector.run_once()


if __name__ == "__main__":
    main()

import os
import sys
import json
import time
import uuid
import hashlib
import logging
import argparse
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any, Generator, Optional
try:
    from dotenv import load_dotenv
    HAS_DOTENV = True
except ImportError:
    HAS_DOTENV = False

from backend.config.settings import settings
from backend.detection.rules import DetectionRules
from backend.detection.scoring import RiskScorer
from backend.collector.stream_bus import TelemetryStreamBus

# Load environment variables from .env if present
BASE_DIR = Path(__file__).resolve().parent.parent.parent
dotenv_path = BASE_DIR / ".env"
if HAS_DOTENV and dotenv_path.exists():
    load_dotenv(dotenv_path)

# Configure Logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("SuricataCollector")

# Try loading Supabase client library
try:
    from supabase import create_client, Client
    HAS_SUPABASE = True
except ImportError:
    HAS_SUPABASE = False
    Client = Any


class SuricataCollector:
    """
    Production Suricata EVE Ingestion Pipeline for CyberOrbit SOC.
    Reads, parses, normalizes, deduplicates, and ingests Suricata logs into Supabase.
    """

    ASSET_MAP = dict(settings.ASSET_PORT_MAP)

    def __init__(
        self,
        log_path: Optional[Path] = None,
        supabase_url: Optional[str] = None,
        supabase_key: Optional[str] = None,
        batch_size: int = 50,
        owner_id: Optional[str] = None,
        ingest_url: Optional[str] = None,
        collector_token: Optional[str] = None,
        stream_bus: Optional[TelemetryStreamBus] = None,
    ):
        # Resolve EVE JSON path from argument or environment variable
        env_log_path = os.getenv("EVE_JSON_PATH")
        if log_path:
            self.log_path = Path(log_path)
        elif env_log_path:
            self.log_path = Path(env_log_path)
        else:
            self.log_path = BASE_DIR / "security-data" / "suricata-output" / "eve.json"

        # Resolve Supabase Credentials (strip any trailing /rest/v1 so REST/SDK URLs never double it)
        import re
        raw_sb_url = (supabase_url or os.getenv("SUPABASE_URL") or os.getenv("VITE_SUPABASE_URL") or "").strip().replace(".cos", ".co").rstrip("/")
        self.supabase_url = re.sub(r"/rest/v1$", "", raw_sb_url, flags=re.IGNORECASE)
        self.supabase_key = (
            supabase_key or
            os.getenv("SUPABASE_SERVICE_ROLE_KEY") or
            os.getenv("SUPABASE_KEY") or
            os.getenv("VITE_SUPABASE_ANON_KEY") or
            os.getenv("VITE_SUPABASE_PUBLISHABLE_KEY") or
            ""
        ).strip()
        self.batch_size = int(os.getenv("COLLECTOR_BATCH_SIZE", batch_size))
        self.owner_id = (owner_id or os.getenv("COLLECTOR_OWNER_ID") or "").strip() or None
        self.ingest_url = (ingest_url or os.getenv("CYBERORBIT_INGEST_URL") or "").strip() or None
        self.collector_token = (collector_token or os.getenv("CYBERORBIT_COLLECTOR_TOKEN") or "").strip() or None
        self.stream_bus = stream_bus or (TelemetryStreamBus() if os.getenv("REDIS_URL") else None)
        
        self.supabase_client: Optional[Client] = None
        if self.supabase_url and self.supabase_key and HAS_SUPABASE:
            try:
                self.supabase_client = create_client(self.supabase_url, self.supabase_key)
                logger.info(f"Connected to Supabase endpoint: {self.supabase_url}")
            except Exception as e:
                logger.warning(f"Failed to initialize Supabase client: {e}")
        else:
            logger.warning("Supabase credentials not configured. Operating in DRY-RUN mode.")

        # Bounded FIFO deduplication cache (stores SHA256 event signatures, capped at 50,000)
        self.max_seen_event_ids = 50_000
        self.seen_event_ids: OrderedDict[str, float] = OrderedDict()
        self._last_stats: Optional[Dict[str, int]] = None

        # Detection & Scoring engines for real-time pipeline evaluation
        self.rules_engine = DetectionRules()
        self.scorer = RiskScorer()

    def _record_seen_event_id(self, event_id: str) -> None:
        self.seen_event_ids[event_id] = time.time()
        if len(self.seen_event_ids) > self.max_seen_event_ids:
            self.seen_event_ids.popitem(last=False)

    @staticmethod
    def normalize_timestamp(ts_raw: Any) -> Optional[str]:
        """Validates and normalizes a Suricata timestamp to UTC ISO-8601."""
        if not ts_raw or not isinstance(ts_raw, str):
            return None
        s = ts_raw.strip()
        if not s:
            return None
        try:
            # Handle Suricata +0000 offset format cleanly
            if len(s) >= 5 and (s[-5] in ("+", "-")) and s[-4:].isdigit():
                s = f"{s[:-2]}:{s[-2:]}"
            elif s.endswith("Z"):
                s = f"{s[:-1]}+00:00"
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        except ValueError:
            return None

    @staticmethod
    def safe_non_neg_int(val: Any) -> int:
        try:
            num = int(val)
            return num if num >= 0 else 0
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def generate_event_id(raw_event: Dict[str, Any], owner_id: Optional[str] = None) -> str:
        """
        Generates a deterministic UUID based on event contents (and optional owner_id)
        to prevent duplicates while isolating multi-tenant replays.
        """
        event_type = raw_event.get("event_type", "unknown")
        timestamp = raw_event.get("timestamp", "")
        src_ip = raw_event.get("src_ip", "")
        src_port = raw_event.get("src_port", "")
        dest_ip = raw_event.get("dest_ip", "")
        dest_port = raw_event.get("dest_port", "")
        flow_id = raw_event.get("flow_id", "")

        unique_str = f"{owner_id or ''}_{event_type}_{timestamp}_{src_ip}_{src_port}_{dest_ip}_{dest_port}_{flow_id}"
        if event_type == "alert":
            alert_sig = raw_event.get("alert", {}).get("signature_id", "")
            unique_str += f"_{alert_sig}"

        sha256_hash = hashlib.sha256(unique_str.encode("utf-8")).hexdigest()
        return str(uuid.UUID(sha256_hash[:32]))

    @staticmethod
    def generate_alert_id(rule_id: str, event_id: str) -> str:
        """
        Generates a deterministic UUID for a detection alert tied to an event.
        Guarantees idempotent alert creation.
        """
        unique_str = f"alert_{rule_id}_{event_id}"
        sha256_hash = hashlib.sha256(unique_str.encode("utf-8")).hexdigest()
        return str(uuid.UUID(sha256_hash[:32]))

    @classmethod
    def resolve_asset(cls, dest_ip: str, dest_port: Optional[int]) -> str:
        if dest_port and dest_port in cls.ASSET_MAP:
            return cls.ASSET_MAP[dest_port]
        if dest_ip.startswith("127.") or dest_ip.startswith("10.") or dest_ip.startswith("192.168."):
            return f"internal-asset-{dest_ip.split('.')[-1]}"
        return f"target-{dest_ip}"

    @classmethod
    def map_suricata_severity(cls, sev: int) -> str:
        if sev <= 1:
            return "CRITICAL"
        elif sev == 2:
            return "HIGH"
        elif sev == 3:
            return "MEDIUM"
        else:
            return "LOW"

    def normalize_event(self, raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Normalizes a Suricata event for DB schema ingestion.
        Supports: alert, flow, dns, http, tls, stats.
        """
        if not isinstance(raw, dict):
            return None

        event_type = raw.get("event_type")
        if not event_type:
            return None

        timestamp = self.normalize_timestamp(raw.get("timestamp"))
        if not timestamp:
            return None

        event_id = self.generate_event_id(raw, owner_id=self.owner_id)
        src_ip = raw.get("src_ip")
        src_port = raw.get("src_port")
        dest_ip = raw.get("dest_ip")
        dest_port = raw.get("dest_port")
        proto = raw.get("proto")

        if event_type == "alert":
            alert_info = raw.get("alert", {}) if isinstance(raw.get("alert"), dict) else {}
            suricata_sev = self.safe_non_neg_int(alert_info.get("severity", 3)) or 3
            sig_name = alert_info.get("signature") or "Suricata Intrusion Alert"
            category = alert_info.get("category") or "Intrusion Detection"
            payload = alert_info.get("payload_printable") or f"Signature ID: {alert_info.get('signature_id', 'N/A')}"
            asset = self.resolve_asset(dest_ip or "", dest_port)

            sig_id = alert_info.get("signature_id")
            return {
                "target_table": "alerts",
                "data": {
                    "id": event_id,
                    "severity": self.map_suricata_severity(suricata_sev),
                    "event": sig_name,
                    "ip": src_ip or "0.0.0.0",
                    "dest_ip": dest_ip or "0.0.0.0",
                    "source_port": src_port,
                    "destination_port": dest_port,
                    "protocol": proto,
                    "asset": asset,
                    "timestamp": timestamp,
                    "status": "UNREVIEWED",
                    "confidence": 90 if suricata_sev <= 2 else 75,
                    "payload_snippet": payload,
                    "geo_origin": "UNKNOWN",
                    "attack_vector": category,
                    "rule_id": f"SID-{sig_id}" if sig_id is not None else None,
                    "rule_name": sig_name,
                    "source": "suricata",
                    "raw_event": raw,
                    "detected_at": timestamp
                }
            }

        elif event_type in ["flow", "dns", "http", "tls"]:
            application = None
            bytes_in = 0
            bytes_out = 0
            packets_in = 0
            packets_out = 0
            duration = None

            if event_type == "flow":
                flow = raw.get("flow", {}) if isinstance(raw.get("flow"), dict) else {}
                bytes_in = self.safe_non_neg_int(flow.get("bytes_toserver", 0))
                bytes_out = self.safe_non_neg_int(flow.get("bytes_toclient", 0))
                packets_in = self.safe_non_neg_int(flow.get("pkts_toserver", 0))
                packets_out = self.safe_non_neg_int(flow.get("pkts_toclient", 0))
                raw_age = flow.get("age")
                if isinstance(raw_age, (int, float)) and raw_age >= 0:
                    duration = raw_age
            elif event_type == "http":
                http = raw.get("http", {}) if isinstance(raw.get("http"), dict) else {}
                method = http.get("http_method", "GET")
                host = http.get("hostname", dest_ip)
                url = http.get("url", "/")
                application = f"{method} http://{host}{url}"
            elif event_type == "dns":
                dns = raw.get("dns", {}) if isinstance(raw.get("dns"), dict) else {}
                rrname = dns.get("rrname", "unknown")
                rrtype = dns.get("rrtype", "A")
                application = f"DNS {rrtype} {rrname}"
            elif event_type == "tls":
                tls = raw.get("tls", {}) if isinstance(raw.get("tls"), dict) else {}
                application = f"TLS SNI: {tls.get('sni', 'unknown')}"

            return {
                "target_table": "network_events",
                "data": {
                    "id": event_id,
                    "timestamp": timestamp,
                    "source_ip": src_ip,
                    "source_port": src_port,
                    "destination_ip": dest_ip,
                    "destination_port": dest_port,
                    "protocol": proto,
                    "event_type": event_type,
                    "bytes_in": bytes_in,
                    "bytes_out": bytes_out,
                    "packets_in": packets_in,
                    "packets_out": packets_out,
                    "duration": duration,
                    "application": application,
                    "source": "suricata",
                    "raw_event": raw
                }
            }

        elif event_type == "stats":
            stats = raw.get("stats", {})
            if not isinstance(stats, dict):
                return None
            decoder = stats.get("decoder", {}) if isinstance(stats.get("decoder"), dict) else {}
            flow_stats = stats.get("flow", {}) if isinstance(stats.get("flow"), dict) else {}
            detect_stats = stats.get("detect", {}) if isinstance(stats.get("detect"), dict) else {}

            uptime = self.safe_non_neg_int(stats.get("uptime", 0))
            cum_bytes = self.safe_non_neg_int(decoder.get("bytes", 0))
            cum_pkts = self.safe_non_neg_int(decoder.get("pkts", 0))
            cum_alerts = self.safe_non_neg_int(detect_stats.get("alert", 0))
            active_flows = self.safe_non_neg_int(flow_stats.get("active", 0))

            if self._last_stats and uptime > self._last_stats["uptime"]:
                interval_sec = max(1, uptime - self._last_stats["uptime"])
                delta_bytes = max(0, cum_bytes - self._last_stats["bytes"])
                delta_pkts = max(0, cum_pkts - self._last_stats["pkts"])
                delta_alerts = max(0, cum_alerts - self._last_stats["alerts"])
            else:
                interval_sec = max(1, uptime)
                delta_bytes = cum_bytes
                delta_pkts = cum_pkts
                delta_alerts = cum_alerts

            self._last_stats = {
                "uptime": uptime,
                "bytes": cum_bytes,
                "pkts": cum_pkts,
                "alerts": cum_alerts,
            }

            throughput_mbps = round((delta_bytes * 8) / (interval_sec * 1_000_000), 4)
            packets_per_second = round(delta_pkts / interval_sec, 2)

            return {
                "target_table": "traffic_metrics",
                "data": {
                    "id": event_id,
                    "timestamp": timestamp,
                    "throughput_mbps": throughput_mbps,
                    "packets_per_second": packets_per_second,
                    "active_connections": active_flows,
                    "inbound_bytes": delta_bytes,
                    "inbound_packets": delta_pkts,
                    "threat_count": delta_alerts,
                    "source": "suricata"
                }
            }

        return None

    def send_batch_to_supabase(self, normalized_records: List[Dict[str, Any]]) -> Dict[str, int]:
        """
        Groups normalized records by target table and executes bulk upserts to Supabase.
        """
        counts = {"alerts": 0, "network_events": 0, "traffic_metrics": 0, "errors": 0}
        if not normalized_records:
            return counts

        grouped: Dict[str, List[Dict[str, Any]]] = {
            "alerts": [],
            "network_events": [],
            "traffic_metrics": []
        }

        for rec in normalized_records:
            tbl = rec.get("target_table")
            data = rec.get("data")
            if tbl in grouped and data:
                if self.owner_id and "owner_id" not in data:
                    data["owner_id"] = self.owner_id
                grouped[tbl].append(data)

        if self.stream_bus is not None:
            try:
                self.stream_bus.publish_batch(normalized_records)
            except Exception as err:
                logger.warning(f"Stream bus publish warning: {err}")

        # Prefer user-authenticated CyberOrbit Ingest API when ingest_url + collector_token are set
        if self.ingest_url and self.collector_token:
            try:
                import requests
                resp = requests.post(
                    self.ingest_url,
                    headers={
                        "X-Collector-Token": self.collector_token,
                        "Content-Type": "application/json",
                    },
                    json=grouped,
                    timeout=10,
                )
                if resp.status_code in [200, 201]:
                    body = resp.json().get("ingested", {})
                    for tbl in ["alerts", "network_events", "traffic_metrics"]:
                        counts[tbl] += int(body.get(tbl, len(grouped[tbl])))
                    logger.info(f"Ingested batch via user-scoped API ({self.ingest_url}).")
                    return counts
                logger.error(f"Ingest API error (HTTP {resp.status_code}): {resp.text[:200]}")
                counts["errors"] += sum(len(v) for v in grouped.values())
                return counts
            except Exception as err:
                logger.error(f"Ingest API request failed: {err}")
                counts["errors"] += sum(len(v) for v in grouped.values())
                return counts

        # Resolve credentials check
        self.supabase_url = self.supabase_url.strip().replace(".cos", ".co")

        if not self.supabase_url or not self.supabase_key:
            for tbl, items in grouped.items():
                counts[tbl] += len(items)
            logger.info(f"[DRY-RUN] Processed batch: {counts['alerts']} alerts, {counts['network_events']} network_events, {counts['traffic_metrics']} metrics.")
            return counts

        for table_name, items in grouped.items():
            if not items:
                continue
            
            # 1. Try Supabase Python SDK if initialized
            if self.supabase_client:
                try:
                    res = self.supabase_client.from_(table_name).upsert(items).execute()
                    counts[table_name] += len(items)
                    logger.info(f"Ingested {len(items)} records into Supabase table '{table_name}' (SDK).")
                    continue
                except Exception as err:
                    logger.warning(f"SDK upsert to '{table_name}' failed ({err}). Trying REST API...")

            # 2. Try REST API with requests library
            try:
                import requests
                headers = {
                    "apikey": self.supabase_key,
                    "Authorization": f"Bearer {self.supabase_key}",
                    "Content-Type": "application/json",
                    "Prefer": "resolution=merge-duplicates"
                }
                endpoint = f"{self.supabase_url}/rest/v1/{table_name}"
                resp = requests.post(endpoint, headers=headers, json=items, timeout=10)
                if resp.status_code in [200, 201, 204]:
                    counts[table_name] += len(items)
                    logger.info(f"Ingested {len(items)} records into Supabase table '{table_name}' (REST API).")
                else:
                    counts["errors"] += len(items)
                    logger.error(f"Failed to ingest batch into '{table_name}' via REST API (HTTP {resp.status_code}): {resp.text[:200]}")
            except Exception as err:
                counts["errors"] += len(items)
                logger.error(f"Failed to execute REST API ingestion for '{table_name}': {err}")

        return counts

    def read_latest_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Reads up to `limit` latest raw JSON lines from self.log_path safely."""
        if not self.log_path.exists():
            return []
        events: List[Dict[str, Any]] = []
        with open(self.log_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s:
                    continue
                try:
                    raw = json.loads(s)
                    if isinstance(raw, dict):
                        events.append(raw)
                except json.JSONDecodeError:
                    continue
        return events[-limit:] if limit > 0 else events

    def run_once(self) -> Dict[str, int]:
        """
        Processes eve.json from start to finish once and exits.
        """
        logger.info(f"Starting ingestion run on: {self.log_path}")
        if not self.log_path.exists():
            logger.error(f"Log file not found: {self.log_path}")
            return {"total_lines": 0, "ingested": 0, "skipped_duplicates": 0, "malformed": 0}

        total_lines = 0
        malformed = 0
        skipped_duplicates = 0
        batch: List[Dict[str, Any]] = []
        total_counts = {"alerts": 0, "network_events": 0, "traffic_metrics": 0, "errors": 0}

        with open(self.log_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                total_lines += 1
                line_str = line.strip()
                if not line_str:
                    continue
                try:
                    raw_event = json.loads(line_str)
                except json.JSONDecodeError:
                    malformed += 1
                    logger.warning(f"Malformed JSON on line {total_lines}: {line_str[:80]}")
                    continue

                event_id = self.generate_event_id(raw_event, owner_id=self.owner_id)
                if event_id in self.seen_event_ids:
                    skipped_duplicates += 1
                    continue
                self._record_seen_event_id(event_id)

                norm = self.normalize_event(raw_event)
                if norm:
                    batch.append(norm)

                if len(batch) >= self.batch_size:
                    counts = self.send_batch_to_supabase(batch)
                    for k in total_counts:
                        total_counts[k] += counts.get(k, 0)
                    batch.clear()

        # Flush remaining batch
        if batch:
            counts = self.send_batch_to_supabase(batch)
            for k in total_counts:
                total_counts[k] += counts.get(k, 0)
            batch.clear()

        logger.info(
            f"Ingestion complete: Read {total_lines} lines | "
            f"Ingested {sum(total_counts.values()) - total_counts['errors']} events | "
            f"Duplicates Skipped: {skipped_duplicates} | Malformed: {malformed}"
        )
        return {
            "total_lines": total_lines,
            "ingested": sum(total_counts.values()) - total_counts['errors'],
            "skipped_duplicates": skipped_duplicates,
            "malformed": malformed
        }

    def replay_file(self) -> Dict[str, int]:
        """Idempotently replay eve.json from byte 0 (resets in-memory seen cache)."""
        self.seen_event_ids.clear()
        return self.run_once()

    def watch(self, poll_interval: float = 1.0):
        """
        Monitors eve.json continuously, ingesting existing lines and tailing new events.
        """
        logger.info(f"Starting continuous watch mode on: {self.log_path}")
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
                        self.send_batch_to_supabase(batch)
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

                line_str = line.strip()
                if not line_str:
                    continue
                try:
                    raw_event = json.loads(line_str)
                except json.JSONDecodeError:
                    logger.warning(f"Malformed JSON in watch stream: {line_str[:80]}")
                    continue

                event_id = self.generate_event_id(raw_event, owner_id=self.owner_id)
                if event_id in self.seen_event_ids:
                    continue
                self._record_seen_event_id(event_id)

                norm = self.normalize_event(raw_event)
                if norm:
                    batch.append(norm)

                if len(batch) >= self.batch_size:
                    self.send_batch_to_supabase(batch)
                    batch.clear()
        finally:
            if f is not None:
                f.close()


def main():
    parser = argparse.ArgumentParser(description="CyberOrbit Suricata Log Collector & Supabase Ingestion Engine")
    parser.add_argument("--once", action="store_true", help="Run once through eve.json and exit")
    parser.add_argument("--replay", action="store_true", help="Idempotently replay eve.json from start")
    parser.add_argument("--watch", action="store_true", help="Continuously monitor and tail eve.json")
    parser.add_argument("--log-path", type=str, help="Path to Suricata eve.json log file")
    args = parser.parse_args()

    log_path = Path(args.log_path) if args.log_path else None
    collector = SuricataCollector(log_path=log_path)

    if args.watch:
        collector.watch()
    elif args.replay:
        collector.replay_file()
    else:
        # Default to --once mode
        collector.run_once()


SuricataEveConnector = SuricataCollector

if __name__ == "__main__":
    main()

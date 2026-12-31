import argparse
import hashlib
import json
import logging
import os
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from backend.collector.stream_bus import TelemetryStreamBus
from backend.normalizer.ocsf import (
    to_ocsf_detection_finding,
    to_ocsf_network_activity,
    to_ocsf_process_activity,
)

SUSPICIOUS_BINARIES = ("/tmp/", "/dev/shm/", "ncat", "/bin/nc", "python -c", "bash -i")

logger = logging.getLogger("EbpfTetragonCollector")


HOST_IP = (os.getenv("CYBERORBIT_HOST_IP") or "").strip() or "127.0.0.1"


class EbpfTetragonCollector:
    """
    Ingests Cilium Tetragon eBPF JSON telemetry (process_exec, process_kprobe)
    and normalizes it into OCSF-enriched CyberOrbit network_events and alerts.
    Supports Redis Streams publishing and user-scoped /api/ingest/telemetry delivery.
    """

    def __init__(
        self,
        log_path: Optional[Path] = None,
        owner_id: Optional[str] = None,
        ingest_url: Optional[str] = None,
        collector_token: Optional[str] = None,
        stream_bus: Optional[TelemetryStreamBus] = None,
    ):
        env_log = os.getenv("EBPF_LOG_PATH")
        self.log_path = (
            Path(log_path)
            if log_path
            else Path(env_log)
            if env_log
            else Path("/var/log/tetragon/tetragon.log")
        )
        self.owner_id = (owner_id or os.getenv("COLLECTOR_OWNER_ID") or "").strip() or None
        self.ingest_url = (ingest_url or os.getenv("CYBERORBIT_INGEST_URL") or "").strip() or None
        self.collector_token = (
            collector_token or os.getenv("CYBERORBIT_COLLECTOR_TOKEN") or ""
        ).strip() or None
        self.stream_bus = stream_bus
        self.seen_ids: Set[str] = set()
        self._seen_order: deque[str] = deque()
        self._max_seen_ids = 50_000

    def _remember_seen_id(self, event_id: str) -> None:
        if event_id in self.seen_ids:
            return
        self.seen_ids.add(event_id)
        self._seen_order.append(event_id)
        while len(self._seen_order) > self._max_seen_ids:
            old = self._seen_order.popleft()
            self.seen_ids.discard(old)

    @staticmethod
    def _normalize_ts(ts_raw: Any) -> str:
        if isinstance(ts_raw, str) and ts_raw.strip():
            s = ts_raw.strip()
            if s.endswith("Z"):
                return s
            try:
                dt = datetime.fromisoformat(s)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
            except ValueError:
                pass
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    @staticmethod
    def _deterministic_id(seed: str, owner_id: Optional[str] = None) -> str:
        full_seed = f"{owner_id or ''}_{seed}"
        digest = hashlib.sha256(full_seed.encode("utf-8")).hexdigest()
        return str(uuid.UUID(digest[:32]))

    def normalize_tetragon_event(self, raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(raw, dict):
            return None

        node_name = str(raw.get("node_name") or "linux-host")
        ts = self._normalize_ts(raw.get("time"))

        # 1. Kernel Process Execution (process_exec)
        if "process_exec" in raw and isinstance(raw["process_exec"], dict):
            pe = raw["process_exec"]
            proc = pe.get("process") if isinstance(pe.get("process"), dict) else {}
            parent = pe.get("parent") if isinstance(pe.get("parent"), dict) else {}

            binary = str(proc.get("binary") or "unknown")
            arguments = str(proc.get("arguments") or "")
            try:
                pid = int(proc.get("pid") or 0)
            except (TypeError, ValueError):
                pid = 0
            uid = proc.get("uid")
            parent_bin = str(parent.get("binary") or "unknown")

            ocsf = to_ocsf_process_activity(
                timestamp=ts,
                binary=binary,
                arguments=arguments,
                pid=pid,
                parent_binary=parent_bin,
                uid=uid,
                node_name=node_name,
            )

            cmd_full = f"{binary} {arguments}".strip()
            is_suspicious = any(pattern in cmd_full.lower() for pattern in SUSPICIOUS_BINARIES)
            event_id = self._deterministic_id(
                f"ebpf_exec_{ts}_{node_name}_{pid}_{binary}",
                owner_id=self.owner_id,
            )

            if is_suspicious:
                alert_data: Dict[str, Any] = {
                    "id": event_id,
                    "severity": "HIGH",
                    "event": f"eBPF Suspicious Process Execution: {binary}",
                    "ip": HOST_IP,
                    "dest_ip": None,
                    "asset": node_name,
                    "timestamp": ts,
                    "status": "UNREVIEWED",
                    "confidence": 86,
                    "payload_snippet": f"pid={pid} parent={parent_bin} cmd={cmd_full[:240]}",
                    "geo_origin": "UNKNOWN",
                    "attack_vector": "Host Execution / eBPF Kernel Probe",
                    "rule_id": "EBPF-EXEC-001",
                    "rule_name": "Suspicious Kernel Process Execution",
                    "source": "ebpf-tetragon",
                    "raw_event": {"tetragon": raw, "ocsf": ocsf},
                    "detected_at": ts,
                }
                alert_data["raw_event"]["ocsf_finding"] = to_ocsf_detection_finding(alert_data)
                if self.owner_id:
                    alert_data["owner_id"] = self.owner_id
                return {"target_table": "alerts", "data": alert_data}

            ev_data: Dict[str, Any] = {
                "id": event_id,
                "timestamp": ts,
                "source_ip": HOST_IP,
                "destination_ip": None,
                "protocol": "SYSCALL",
                "event_type": "process_exec",
                "bytes_in": 0,
                "bytes_out": 0,
                "packets_in": 0,
                "packets_out": 0,
                "application": f"{binary} (pid={pid})",
                "source": "ebpf-tetragon",
                "raw_event": {"tetragon": raw, "ocsf": ocsf},
            }
            if self.owner_id:
                ev_data["owner_id"] = self.owner_id
            return {"target_table": "network_events", "data": ev_data}

        # 2. Kernel Socket Connect (process_kprobe hooking tcp_connect)
        if "process_kprobe" in raw and isinstance(raw["process_kprobe"], dict):
            pk = raw["process_kprobe"]
            proc = pk.get("process") if isinstance(pk.get("process"), dict) else {}
            args = pk.get("args") if isinstance(pk.get("args"), list) else []
            sock_arg = args[0].get("sock_arg", {}) if args and isinstance(args[0], dict) else {}

            src_ip = sock_arg.get("saddr") or "127.0.0.1"
            dest_ip = sock_arg.get("daddr")
            src_port = sock_arg.get("sport")
            dest_port = sock_arg.get("dport")
            proto = str(sock_arg.get("protocol") or "IPPROTO_TCP").replace("IPPROTO_", "")
            binary = str(proc.get("binary") or "unknown")
            try:
                pid = int(proc.get("pid") or 0)
            except (TypeError, ValueError):
                pid = 0

            event_id = self._deterministic_id(
                f"ebpf_sock_{ts}_{node_name}_{pid}_{src_ip}_{dest_ip}_{dest_port}",
                owner_id=self.owner_id,
            )
            ev: Dict[str, Any] = {
                "id": event_id,
                "timestamp": ts,
                "source_ip": src_ip,
                "source_port": src_port,
                "destination_ip": dest_ip,
                "destination_port": dest_port,
                "protocol": proto,
                "event_type": "ebpf_connect",
                "bytes_in": 0,
                "bytes_out": 0,
                "packets_in": 0,
                "packets_out": 0,
                "application": f"{binary} (pid={pid})",
                "source": "ebpf-tetragon",
            }
            ev["raw_event"] = {"tetragon": raw, "ocsf": to_ocsf_network_activity(ev)}
            if self.owner_id:
                ev["owner_id"] = self.owner_id
            return {"target_table": "network_events", "data": ev}

        return None

    def parse_file_once(self) -> List[Dict[str, Any]]:
        if not self.log_path.exists():
            return []
        normalized: List[Dict[str, Any]] = []
        with open(self.log_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s:
                    continue
                try:
                    raw = json.loads(s)
                except json.JSONDecodeError:
                    continue
                item = self.normalize_tetragon_event(raw)
                if item:
                    rec_id = item["data"]["id"]
                    if rec_id in self.seen_ids:
                        continue
                    self._remember_seen_id(rec_id)
                    normalized.append(item)
        return normalized

    def publish_or_ingest(self, records: List[Dict[str, Any]]) -> Dict[str, int]:
        counts = {"streamed": 0, "alerts": 0, "network_events": 0, "errors": 0}
        if not records:
            return counts

        if self.stream_bus is not None:
            counts["streamed"] = self.stream_bus.publish_batch(records)

        if self.ingest_url and self.collector_token:
            grouped: Dict[str, List[Dict[str, Any]]] = {"alerts": [], "network_events": []}
            for r in records:
                tbl = r.get("target_table")
                if tbl in grouped and isinstance(r.get("data"), dict):
                    grouped[tbl].append(r["data"])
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
                if resp.status_code in (200, 201):
                    counts["alerts"] += len(grouped["alerts"])
                    counts["network_events"] += len(grouped["network_events"])
                else:
                    counts["errors"] += len(records)
            except Exception as err:
                logger.error(f"eBPF ingest delivery failed: {err}")
                counts["errors"] += len(records)
            return counts

        for r in records:
            tbl = r.get("target_table")
            if tbl in counts:
                counts[tbl] += 1
        return counts

    def run_once(self) -> Dict[str, int]:
        records = self.parse_file_once()
        return self.publish_or_ingest(records)

    def watch(self, poll_interval: float = 1.0) -> None:
        logger.info(f"Watching Tetragon eBPF telemetry at {self.log_path}")
        if self.log_path.exists():
            self.run_once()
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
                item = self.normalize_tetragon_event(raw)
                if item and item["data"]["id"] not in self.seen_ids:
                    self._remember_seen_id(item["data"]["id"])
                    self.publish_or_ingest([item])
        finally:
            if f is not None:
                f.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="CyberOrbit eBPF Cilium Tetragon Collector")
    parser.add_argument("--once", action="store_true", help="Ingest existing log lines and exit")
    parser.add_argument("--watch", action="store_true", help="Tail eBPF JSON stream continuously")
    parser.add_argument("--log-path", type=str, help="Path to tetragon.log JSON file")
    args = parser.parse_args()

    stream_bus = TelemetryStreamBus() if os.getenv("REDIS_URL") else None
    collector = EbpfTetragonCollector(
        log_path=Path(args.log_path) if args.log_path else None,
        stream_bus=stream_bus,
    )
    if args.watch:
        collector.watch()
    else:
        collector.run_once()


if __name__ == "__main__":
    main()

import argparse
import logging
import os
import time
from typing import Any, Dict, List, Optional

from backend.collector.stream_bus import TelemetryStreamBus
from backend.detection.rules import DetectionRules
from backend.ml.detector import MLDetector
from backend.normalizer.ocsf import to_ocsf_detection_finding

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
    ):
        self.stream_bus = stream_bus or TelemetryStreamBus()
        self.group_name = group_name
        self.consumer_name = consumer_name
        self.rules_engine = DetectionRules()
        self.ml_detector = MLDetector()
        self.ingest_url = (ingest_url or os.getenv("CYBERORBIT_INGEST_URL") or "").strip() or None
        self.collector_token = (
            collector_token or os.getenv("CYBERORBIT_COLLECTOR_TOKEN") or ""
        ).strip() or None

    def process_record(self, envelope: Dict[str, Any]) -> Dict[str, Any]:
        target_table = envelope.get("target_table")
        data = envelope.get("data") if isinstance(envelope.get("data"), dict) else {}

        generated_alerts: List[Dict[str, Any]] = []

        if target_table == "alerts" and data:
            generated_alerts.append(data)
        elif target_table == "network_events" and data:
            rule_matches = self.rules_engine.evaluate_single_event(data)
            for match in rule_matches:
                alert_rec = {
                    "severity": match.get("severity", "HIGH"),
                    "event": match.get("title") or match.get("rule_name") or "Rule Match",
                    "ip": data.get("source_ip") or "0.0.0.0",
                    "dest_ip": data.get("destination_ip"),
                    "source_port": data.get("source_port"),
                    "destination_port": data.get("destination_port"),
                    "protocol": data.get("protocol"),
                    "asset": data.get("destination_ip") or "internal-asset",
                    "timestamp": data.get("timestamp"),
                    "detected_at": data.get("timestamp"),
                    "status": "UNREVIEWED",
                    "confidence": int(match.get("confidence", 85)),
                    "payload_snippet": match.get("evidence") or data.get("application") or "Rule triggered",
                    "attack_vector": match.get("category") or "Signature Match",
                    "rule_id": match.get("rule_id"),
                    "rule_name": match.get("rule_name"),
                    "source": "stream-worker",
                    "raw_event": {"event": data},
                }
                if data.get("owner_id"):
                    alert_rec["owner_id"] = data["owner_id"]
                alert_rec["raw_event"]["ocsf_finding"] = to_ocsf_detection_finding(alert_rec)
                generated_alerts.append(alert_rec)

            ml_result = self.ml_detector.detect_anomaly(data)
            if ml_result.get("is_anomaly") and float(ml_result.get("anomaly_score", 0)) >= 0.7:
                alert_rec = {
                    "severity": "MEDIUM",
                    "event": "Explainable ML Telemetry Anomaly",
                    "ip": data.get("source_ip") or "0.0.0.0",
                    "dest_ip": data.get("destination_ip"),
                    "protocol": data.get("protocol"),
                    "asset": data.get("destination_ip") or "internal-asset",
                    "timestamp": data.get("timestamp"),
                    "detected_at": data.get("timestamp"),
                    "status": "UNREVIEWED",
                    "confidence": int(round(float(ml_result["anomaly_score"]) * 100)),
                    "payload_snippet": (
                        f"ML score={ml_result['anomaly_score']} | drivers="
                        + ", ".join(
                            f"{f['feature']}({f['z_score']}σ)"
                            for f in ml_result.get("top_contributing_features", [])
                        )
                    ),
                    "attack_vector": "Behavioral Anomaly (IsolationForest)",
                    "rule_id": f"ML-{ml_result.get('model_version', '1.0')}",
                    "rule_name": "IsolationForest Behavioral Outlier",
                    "source": "stream-worker-ml",
                    "raw_event": {"ml_explanation": ml_result},
                }
                if data.get("owner_id"):
                    alert_rec["owner_id"] = data["owner_id"]
                generated_alerts.append(alert_rec)

        return {
            "target_table": target_table,
            "data": data,
            "generated_alerts": generated_alerts,
        }

    def process_once(self, count: int = 50) -> Dict[str, int]:
        entries = self.stream_bus.read_batch(
            self.group_name,
            self.consumer_name,
            count=count,
            block_ms=200,
        )
        if not entries:
            return {"processed": 0, "alerts_generated": 0, "acked": 0}

        alerts_batch: List[Dict[str, Any]] = []
        events_batch: List[Dict[str, Any]] = []
        msg_ids: List[str] = []

        for msg_id, envelope in entries:
            msg_ids.append(msg_id)
            res = self.process_record(envelope)
            if res["target_table"] == "network_events" and res["data"]:
                events_batch.append(res["data"])
            alerts_batch.extend(res["generated_alerts"])

        if self.ingest_url and self.collector_token and (alerts_batch or events_batch):
            import requests
            requests.post(
                self.ingest_url,
                headers={
                    "X-Collector-Token": self.collector_token,
                    "Content-Type": "application/json",
                },
                json={"alerts": alerts_batch, "network_events": events_batch},
                timeout=10,
            )

        acked = self.stream_bus.ack(self.group_name, msg_ids)
        return {
            "processed": len(entries),
            "alerts_generated": len(alerts_batch),
            "acked": acked,
        }

    def run_forever(self, poll_interval: float = 0.5) -> None:
        logger.info(
            f"StreamTelemetryWorker active ({self.stream_bus.backend_mode} backend) "
            f"on stream '{self.stream_bus.stream_name}'"
        )
        while True:
            stats = self.process_once()
            if stats["processed"] == 0:
                time.sleep(poll_interval)


def main() -> None:
    parser = argparse.ArgumentParser(description="CyberOrbit Telemetry Stream Consumer Worker")
    parser.add_argument("--once", action="store_true", help="Drain one batch and exit")
    args = parser.parse_args()

    worker = StreamTelemetryWorker()
    if args.once:
        print(worker.process_once())
    else:
        worker.run_forever()


if __name__ == "__main__":
    main()

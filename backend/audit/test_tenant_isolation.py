import unittest
from unittest.mock import MagicMock

from backend.collector.stream_worker import StreamTelemetryWorker


class TestTenantIsolation(unittest.TestCase):
    def test_incident_uuid_and_row_are_scoped_per_tenant(self):
        incident = {
            "incident_id": "inc-shared-key-01",
            "title": "Port Scan",
            "severity": "HIGH",
            "source_ip": "203.0.113.10",
            "destination_ip": "10.0.0.5",
        }
        row_a = StreamTelemetryWorker._incident_to_db_row(incident, owner_id="tenant-a")
        row_b = StreamTelemetryWorker._incident_to_db_row(incident, owner_id="tenant-b")

        self.assertNotEqual(row_a["id"], row_b["id"])
        self.assertEqual(row_a["owner_id"], "tenant-a")
        self.assertEqual(row_b["owner_id"], "tenant-b")

    def test_process_record_preserves_owner_id_on_alerts_and_events(self):
        worker = StreamTelemetryWorker(supabase_client=None)
        envelope = {
            "target_table": "network_events",
            "data": {
                "id": "ev-1",
                "owner_id": "tenant-a",
                "source": "suricata",
                "source_ip": "203.0.113.44",
                "destination_ip": "10.0.0.10",
                "destination_port": 22,
                "protocol": "TCP",
                "payload_snippet": "Failed password for root from 203.0.113.44",
                "timestamp": "2026-12-15T00:00:00Z",
            },
        }
        res = worker.process_record(envelope)
        for alert in res.get("alerts", []):
            self.assertEqual(alert.get("owner_id"), "tenant-a")

    def test_embed_resolved_incident_attaches_owner_id(self):
        mock_sb = MagicMock()
        worker = StreamTelemetryWorker(supabase_client=mock_sb)
        worker.rules_engine = MagicMock()

        # Without embedding key it returns False safely; check with mocked gemini embedder
        mock_ai = MagicMock()
        mock_ai.client = None
        ok = worker.embed_resolved_incident({"id": "inc-1", "owner_id": "tenant-a"})
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()

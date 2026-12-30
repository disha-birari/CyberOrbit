import unittest
from unittest.mock import MagicMock

from backend.collector.stream_bus import TelemetryStreamBus
from backend.collector.stream_worker import StreamTelemetryWorker
from backend.normalizer.validator import compute_event_hash, validate_telemetry_envelope


class TestValidatorAndQuarantine(unittest.TestCase):
    def _valid_envelope(self):
        return {
            "target_table": "network_events",
            "data": {
                "id": "ev-valid-1",
                "owner_id": "tenant-a",
                "source": "suricata",
                "source_ip": "203.0.113.10",
                "destination_ip": "10.0.0.5",
                "source_port": 51234,
                "destination_port": 22,
                "protocol": "TCP",
                "event_type": "ssh_failed_auth",
                "payload_snippet": "Failed password for root",
                "bytes_in": 128,
                "bytes_out": 64,
                "duration": 0.25,
                "timestamp": "2026-12-15T01:00:00Z",
            },
        }

    def test_duplicate_event_produces_single_insert_and_identical_hash(self):
        bus = TelemetryStreamBus(redis_url="")
        mock_sb = MagicMock()
        worker = StreamTelemetryWorker(stream_bus=bus, supabase_client=mock_sb)
        mock_sb.reset_mock()  # ignore the start-up baseline read of network_events

        env1 = self._valid_envelope()
        env2 = self._valid_envelope()
        self.assertEqual(compute_event_hash(env1["data"]), compute_event_hash(env2["data"]))

        bus.publish_batch([env1, env2])
        res = worker.process_once(count=10)

        self.assertEqual(res["deduplicated"], 1)
        self.assertEqual(worker.metrics["deduplicated_total"], 1)
        self.assertEqual(res["quarantined"], 0)
        # Only 1 network_event should have been upserted
        upsert_calls = [
            c for c in mock_sb.from_.call_args_list if c.args and c.args[0] == "network_events"
        ]
        self.assertEqual(len(upsert_calls), 1)
        validated = validate_telemetry_envelope(env1)
        self.assertEqual(len(validated["data"]["event_hash"]), 64)

    def test_20_malformed_variants_quarantined_without_crash(self):
        malformed_variants = [
            "not-a-dict",
            {},
            {"target_table": "unknown_table", "data": {"source": "suricata", "timestamp": "2026-12-15T00:00:00Z"}},
            {"target_table": "network_events", "data": None},
            {"target_table": "network_events", "data": {}},
            {"target_table": "network_events", "data": {"timestamp": "2026-12-15T00:00:00Z"}},
            {"target_table": "network_events", "data": {"source": "x" * 70, "timestamp": "2026-12-15T00:00:00Z"}},
            {"target_table": "network_events", "data": {"source": "unknown-sensor-xyz", "timestamp": "2026-12-15T00:00:00Z"}},
            {"target_table": "network_events", "data": {"source": "suricata"}},
            {"target_table": "network_events", "data": {"source": "suricata", "timestamp": "t" * 70}},
            {"target_table": "network_events", "data": {"source": "suricata", "timestamp": "2026-12-15T00:00:00Z", "source_ip": "999.999.999.999"}},
            {"target_table": "network_events", "data": {"source": "suricata", "timestamp": "2026-12-15T00:00:00Z", "destination_ip": "not-an-ip"}},
            {"target_table": "network_events", "data": {"source": "suricata", "timestamp": "2026-12-15T00:00:00Z", "destination_port": -1}},
            {"target_table": "network_events", "data": {"source": "suricata", "timestamp": "2026-12-15T00:00:00Z", "destination_port": 70000}},
            {"target_table": "network_events", "data": {"source": "suricata", "timestamp": "2026-12-15T00:00:00Z", "source_port": "22"}},
            {"target_table": "network_events", "data": {"source": "suricata", "timestamp": "2026-12-15T00:00:00Z", "payload_snippet": "A" * 5000}},
            {"target_table": "network_events", "data": {"source": "suricata", "timestamp": "2026-12-15T00:00:00Z", "bytes_in": -50}},
            {"target_table": "network_events", "data": {"source": "suricata", "timestamp": "2026-12-15T00:00:00Z", "duration": float("nan")}},
            {"target_table": "alerts", "data": {"source": "suricata", "timestamp": "2026-12-15T00:00:00Z", "severity": "INVALID", "event": "Test"}},
            {"target_table": "alerts", "data": {"source": "suricata", "timestamp": "2026-12-15T00:00:00Z", "severity": "HIGH", "event": "E" * 600}},
        ]
        self.assertEqual(len(malformed_variants), 20)

        bus = TelemetryStreamBus(redis_url="")
        worker = StreamTelemetryWorker(stream_bus=bus, supabase_client=None)
        bus.publish_batch(malformed_variants)

        res = worker.process_once(count=50)
        self.assertEqual(res["quarantined"], 20)
        self.assertEqual(res["acked"], 20)
        self.assertEqual(worker.metrics["quarantined_total"], 20)
        self.assertEqual(bus.quarantine_count(), 20)

    def test_wazuh_source_is_accepted_and_not_quarantined(self):
        wazuh_env = {
            "target_table": "alerts",
            "data": {
                "id": "wazuh-al-1",
                "source": "wazuh",
                "ip": "203.0.113.55",
                "severity": "HIGH",
                "event": "PAM: Login session opened for user root",
                "timestamp": "2026-12-25T15:00:00Z",
            },
        }
        validated = validate_telemetry_envelope(wazuh_env)
        self.assertEqual(validated["data"]["source"], "wazuh")
        self.assertEqual(len(validated["data"]["event_hash"]), 64)

        wazuh_prefixed = {
            "target_table": "alerts",
            "data": {**wazuh_env["data"], "id": "wazuh-al-2", "source": "wazuh-agent-01"},
        }
        self.assertEqual(validate_telemetry_envelope(wazuh_prefixed)["data"]["source"], "wazuh-agent-01")

        for sw_src in ("stream-worker", "stream-worker-behavioral", "stream-worker-ml"):
            sw_env = {"target_table": "alerts", "data": {**wazuh_env["data"], "id": f"sw-{sw_src}", "source": sw_src}}
            self.assertEqual(validate_telemetry_envelope(sw_env)["data"]["source"], sw_src)

        bus = TelemetryStreamBus(redis_url="")
        worker = StreamTelemetryWorker(stream_bus=bus, supabase_client=MagicMock())
        bus.publish_batch([wazuh_env])
        res = worker.process_once(count=10)
        self.assertEqual(res["quarantined"], 0)
        self.assertEqual(res["acked"], 1)

    def test_event_hash_separates_tenants_and_source_ports(self):
        base = self._valid_envelope()["data"]
        other_tenant = {**base, "owner_id": "tenant-b"}
        other_port = {**base, "source_port": 51235}

        h_base = compute_event_hash(base)
        self.assertNotEqual(h_base, compute_event_hash(other_tenant))
        self.assertNotEqual(h_base, compute_event_hash(other_port))
        self.assertEqual(h_base, compute_event_hash(dict(base)))


if __name__ == "__main__":
    unittest.main()

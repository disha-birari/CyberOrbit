import unittest

from backend.collector.stream_bus import TelemetryStreamBus
from backend.collector.stream_worker import StreamTelemetryWorker
from backend.threat_intel.ioc_cache import TenantIOCCache


class TestTenantIOCCache(unittest.TestCase):
    def test_ioc_match_is_scoped_by_tenant_and_expires_on_ttl(self):
        cache = TenantIOCCache(default_ttl_sec=60)
        loaded = cache.sync_indicators(
            tenant_id="tenant-a",
            indicators=[
                {
                    "indicator": "198.51.100.77",
                    "indicator_type": "IP",
                    "risk_score": 94,
                    "risk_label": "CRITICAL",
                    "attack_type": "C2 Server",
                },
                {
                    "indicator": "evil-c2.example.org",
                    "indicator_type": "DOMAIN",
                    "risk_score": 90,
                    "risk_label": "HIGH",
                    "attack_type": "DGA Domain",
                },
            ],
            ttl_seconds=60,
            now_ts=1000.0,
        )
        self.assertEqual(loaded, 2)

        ev = {
            "owner_id": "tenant-a",
            "source_ip": "10.0.0.5",
            "destination_ip": "198.51.100.77",
            "dns_query": "evil-c2.example.org",
        }
        # Tenant A matches both indicators within TTL
        hits_a = cache.match_event(ev, tenant_id="tenant-a", now_ts=1020.0)
        self.assertEqual(len(hits_a), 2)

        # Tenant B must NOT see Tenant A's cached IOCs
        hits_b = cache.match_event(ev, tenant_id="tenant-b", now_ts=1020.0)
        self.assertEqual(hits_b, [])

        # After TTL expires (1061.0 > 1060.0), Tenant A's indicators expire cleanly
        hits_expired = cache.match_event(ev, tenant_id="tenant-a", now_ts=1061.0)
        self.assertEqual(hits_expired, [])

    def test_stream_worker_attaches_cached_ioc_matches_and_boosts_confidence(self):
        bus = TelemetryStreamBus(redis_url="")
        worker = StreamTelemetryWorker(stream_bus=bus, supabase_client=None)
        worker.ioc_cache.sync_indicators(
            tenant_id="tenant-a",
            indicators=[
                {
                    "indicator": "198.51.100.200",
                    "indicator_type": "IP",
                    "risk_score": 95,
                    "risk_label": "CRITICAL",
                    "attack_type": "Exfil C2",
                }
            ],
        )

        res = worker.process_record(
            {
                "target_table": "network_events",
                "data": {
                    "id": "ev-ioc-1",
                    "owner_id": "tenant-a",
                    "source": "zeek",
                    "source_ip": "10.0.0.5",
                    "destination_ip": "198.51.100.200",
                    "destination_port": 4444,
                    "bytes_out": 200_000,
                    "bytes_in": 500,
                    "timestamp": "2026-12-16T01:40:00Z",
                },
            }
        )
        ioc_list = res["data"]["raw_event"].get("ioc_matches", [])
        self.assertEqual(len(ioc_list), 1)
        self.assertEqual(ioc_list[0]["indicator"], "198.51.100.200")
        self.assertGreater(len(res["generated_alerts"]), 0)
        self.assertEqual(res["generated_alerts"][0]["confidence"], 99)  # ThreatAlertBuilder caps at 99

    def test_redis_errors_log_warning_and_fall_back_to_memory(self):
        class _BrokenRedis:
            def pipeline(self):
                raise ConnectionError("redis down")

            def sismember(self, *_args, **_kwargs):
                raise ConnectionError("redis down")

        cache = TenantIOCCache(redis_client=_BrokenRedis(), default_ttl_sec=60)
        with self.assertLogs("TenantIOCCache", level="WARNING") as cm:
            loaded = cache.sync_indicators(
                tenant_id="tenant-a",
                indicators=[{"indicator": "198.51.100.88", "indicator_type": "IP"}],
                now_ts=1000.0,
            )
            hits = cache.match_event(
                {"owner_id": "tenant-a", "destination_ip": "198.51.100.88"},
                tenant_id="tenant-a",
                now_ts=1010.0,
            )
        self.assertEqual(loaded, 1)
        self.assertEqual(len(hits), 1)
        self.assertTrue(any("sync_indicators" in msg for msg in cm.output))
        self.assertTrue(any("_lookup_one" in msg for msg in cm.output))


if __name__ == "__main__":
    unittest.main()

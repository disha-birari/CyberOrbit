import unittest

from backend.collector.stream_bus import TelemetryStreamBus
from backend.collector.stream_worker import StreamTelemetryWorker
from backend.detection.detectors import BehavioralDetectorSuite


class TestBehavioralDetectors(unittest.TestCase):
    def test_port_scan_detector_fires_on_10_distinct_ports_with_s0_state(self):
        suite = BehavioralDetectorSuite()
        hits = []
        for idx, port in enumerate(range(20, 32)):
            ev = {
                "id": f"ev-scan-{idx}",
                "owner_id": "tenant-a",
                "source_ip": "203.0.113.90",
                "destination_ip": "10.0.0.10",
                "destination_port": port,
                "conn_state": "S0",
            }
            hits.extend(suite.evaluate_event(ev, ts=1000.0 + idx))

        scan_hits = [h for h in hits if h["rule_id"] == "BEHAV-SCAN-001"]
        self.assertGreaterEqual(len(scan_hits), 1)
        self.assertEqual(scan_hits[0]["mitre_technique_id"], "T1046")
        self.assertGreaterEqual(len(scan_hits[0]["evidence_event_ids"]), 10)

    def test_port_scan_detector_ignores_events_missing_conn_state(self):
        suite = BehavioralDetectorSuite()
        hits = []
        for idx, port in enumerate(range(20, 35)):
            ev = {
                "id": f"ev-benign-{idx}",
                "owner_id": "tenant-a",
                "source_ip": "198.51.100.44",
                "destination_ip": "10.0.0.10",
                "destination_port": port,
                "event_type": "http",
            }
            hits.extend(suite.evaluate_event(ev, ts=1000.0 + idx))

        scan_hits = [h for h in hits if h["rule_id"] == "BEHAV-SCAN-001"]
        self.assertEqual(scan_hits, [])

    def test_brute_force_and_success_escalation(self):
        suite = BehavioralDetectorSuite()
        hits = []
        for idx in range(5):
            ev = {
                "id": f"ev-bf-{idx}",
                "owner_id": "tenant-a",
                "source_ip": "198.51.100.22",
                "destination_ip": "10.0.0.15",
                "destination_port": 22,
                "service": "ssh",
                "event_type": "ssh_failed_auth",
                "payload_snippet": "Failed password for admin",
            }
            hits.extend(suite.evaluate_event(ev, ts=2000.0 + idx))

        self.assertTrue(any(h["rule_id"] == "BEHAV-BRUTE-001" for h in hits))

        # Subsequent login success escalates to CRITICAL BEHAV-BRUTE-002
        succ_ev = {
            "id": "ev-bf-success",
            "owner_id": "tenant-a",
            "source_ip": "198.51.100.22",
            "destination_ip": "10.0.0.15",
            "destination_port": 22,
            "service": "ssh",
            "event_type": "auth_success",
            "payload_snippet": "Accepted password for admin",
        }
        succ_hits = suite.evaluate_event(succ_ev, ts=2010.0)
        self.assertTrue(any(h["rule_id"] == "BEHAV-BRUTE-002" and h["severity"] == "CRITICAL" for h in succ_hits))

    def test_dns_anomaly_detector_flags_high_entropy_and_nxdomain_burst(self):
        suite = BehavioralDetectorSuite()
        # High-entropy / long tunneling subdomain
        tunnel_ev = {
            "id": "ev-dns-tunnel",
            "owner_id": "tenant-a",
            "source_ip": "10.0.1.25",
            "destination_ip": "8.8.8.8",
            "protocol": "DNS",
            "dns_query": "a9f8e7d6c5b4a39281706f5e4d3c2b1a9f8e7d6c5b4a.evil-tunnel.test",
        }
        hits = suite.evaluate_event(tunnel_ev, ts=3000.0)
        self.assertTrue(any(h["rule_id"] == "BEHAV-DNS-001" and h["mitre_technique_id"] == "T1071.004" for h in hits))

        # NXDOMAIN burst
        nx_hits = []
        for idx in range(11):
            nx_ev = {
                "id": f"ev-nx-{idx}",
                "owner_id": "tenant-a",
                "source_ip": "10.0.1.30",
                "destination_ip": "8.8.8.8",
                "protocol": "DNS",
                "dns_query": f"dga{idx}x.test",
                "rcode_name": "NXDOMAIN",
            }
            nx_hits.extend(suite.evaluate_event(nx_ev, ts=3100.0 + idx))
        self.assertTrue(any(h["rule_id"] == "BEHAV-DNS-002" for h in nx_hits))

    def test_outbound_exfil_detector_and_benign_baseline_quiet(self):
        suite = BehavioralDetectorSuite()
        # Normal internal / HTTPS traffic should produce 0 behavioral alerts
        benign = {
            "id": "ev-benign-1",
            "owner_id": "tenant-a",
            "source_ip": "10.0.1.10",
            "destination_ip": "93.184.216.34",
            "destination_port": 443,
            "conn_state": "SF",
            "bytes_in": 24000,
            "bytes_out": 1200,
        }
        self.assertEqual(suite.evaluate_event(benign, ts=4000.0), [])

        # First-seen external destination with high outbound byte ratio
        exfil = {
            "id": "ev-exfil-1",
            "owner_id": "tenant-a",
            "source_ip": "10.0.1.10",
            "destination_ip": "185.220.101.99",
            "destination_port": 4444,
            "conn_state": "SF",
            "bytes_in": 400,
            "bytes_out": 250_000,
        }
        hits = suite.evaluate_event(exfil, ts=4005.0)
        self.assertTrue(any(h["rule_id"] == "BEHAV-EXFIL-001" and h["mitre_technique_id"] == "T1041" for h in hits))

    def test_stream_worker_emits_behavioral_alerts_with_evidence(self):
        bus = TelemetryStreamBus(redis_url="")
        worker = StreamTelemetryWorker(stream_bus=bus, supabase_client=None)
        envelopes = [
            {
                "target_table": "network_events",
                "data": {
                    "id": f"ev-w-scan-{i}",
                    "owner_id": "tenant-a",
                    "source": "zeek",
                    "source_ip": "203.0.113.120",
                    "destination_ip": "10.0.0.8",
                    "source_port": 50000 + i,
                    "destination_port": 100 + i,
                    "protocol": "TCP",
                    "conn_state": "S0",
                    "timestamp": f"2026-12-16T01:00:{i:02d}Z",
                },
            }
            for i in range(11)
        ]
        bus.publish_batch(envelopes)
        summary = worker.process_once(count=20)
        self.assertEqual(summary["processed"], 11)
        self.assertGreaterEqual(summary["alerts_generated"], 1)

    def test_failure_state_shared_across_workers_when_redis_configured(self):
        from backend.detection.detectors.window_store import SlidingWindowStore

        class _FakeRedis:
            def __init__(self):
                self.kv = {}
                self.lists = {}

            def pipeline(self):
                ops = []
                parent = self

                class _Pipe:
                    def incr(self, k):
                        ops.append(("incr", k))

                    def expire(self, k, ttl):
                        ops.append(("expire", k, ttl))

                    def rpush(self, k, v):
                        ops.append(("rpush", k, v))

                    def ltrim(self, k, s, e):
                        ops.append(("ltrim", k, s, e))

                    def lrange(self, k, s, e):
                        ops.append(("lrange", k, s, e))

                    def get(self, k):
                        ops.append(("get", k))

                    def execute(self):
                        out = []
                        for op in ops:
                            if op[0] == "incr":
                                parent.kv[op[1]] = int(parent.kv.get(op[1], 0)) + 1
                                out.append(parent.kv[op[1]])
                            elif op[0] == "expire":
                                out.append(True)
                            elif op[0] == "rpush":
                                parent.lists.setdefault(op[1], []).append(op[2])
                                out.append(len(parent.lists[op[1]]))
                            elif op[0] == "ltrim":
                                lst = parent.lists.get(op[1], [])
                                parent.lists[op[1]] = lst[op[2]:] if op[3] == -1 else lst[op[2]:op[3] + 1]
                                out.append(True)
                            elif op[0] == "lrange":
                                lst = parent.lists.get(op[1], [])
                                out.append(lst[op[2]:] if op[3] == -1 else lst[op[2]:op[3] + 1])
                            elif op[0] == "get":
                                out.append(parent.kv.get(op[1]))
                        return out

                return _Pipe()

        shared_redis = _FakeRedis()
        store1 = SlidingWindowStore(redis_client=shared_redis)
        store2 = SlidingWindowStore(redis_client=shared_redis)

        cnt1, evs1 = store1.record_failure("tenant-a:203.0.113.5:10.0.0.1:ssh", "ev-f1")
        self.assertEqual(cnt1, 1)
        self.assertEqual(evs1, ["ev-f1"])

        cnt2, evs2 = store2.get_failure_state("tenant-a:203.0.113.5:10.0.0.1:ssh")
        self.assertEqual(cnt2, 1)
        self.assertEqual(evs2, ["ev-f1"])

    def test_record_and_count_redis_matches_memory_above_15(self):
        from backend.detection.detectors.window_store import SlidingWindowStore

        class _FakeZSetRedis:
            def __init__(self):
                self.zsets = {}
                self.lists = {}

            def pipeline(self):
                ops = []
                parent = self

                class _Pipe:
                    def zadd(self, k, mapping):
                        ops.append(("zadd", k, mapping))

                    def zremrangebyscore(self, k, min_s, max_s):
                        ops.append(("zremrangebyscore", k, min_s, max_s))

                    def zcard(self, k):
                        ops.append(("zcard", k))

                    def expire(self, k, ttl):
                        ops.append(("expire", k, ttl))

                    def rpush(self, k, v):
                        ops.append(("rpush", k, v))

                    def ltrim(self, k, s, e):
                        ops.append(("ltrim", k, s, e))

                    def lrange(self, k, s, e):
                        ops.append(("lrange", k, s, e))

                    def execute(self):
                        out = []
                        for op in ops:
                            if op[0] == "zadd":
                                zs = parent.zsets.setdefault(op[1], {})
                                for m, score in op[2].items():
                                    zs[m] = float(score)
                                out.append(len(op[2]))
                            elif op[0] == "zremrangebyscore":
                                zs = parent.zsets.setdefault(op[1], {})
                                max_s = float(op[3])
                                to_del = [m for m, s in zs.items() if s <= max_s]
                                for m in to_del:
                                    del zs[m]
                                out.append(len(to_del))
                            elif op[0] == "zcard":
                                out.append(len(parent.zsets.get(op[1], {})))
                            elif op[0] == "expire":
                                out.append(True)
                            elif op[0] == "rpush":
                                parent.lists.setdefault(op[1], []).append(op[2])
                                out.append(len(parent.lists[op[1]]))
                            elif op[0] == "ltrim":
                                lst = parent.lists.get(op[1], [])
                                parent.lists[op[1]] = lst[op[2]:] if op[3] == -1 else lst[op[2]:op[3] + 1]
                                out.append(True)
                            elif op[0] == "lrange":
                                lst = parent.lists.get(op[1], [])
                                out.append(lst[op[2]:] if op[3] == -1 else lst[op[2]:op[3] + 1])
                        return out

                return _Pipe()

        redis_store = SlidingWindowStore(redis_client=_FakeZSetRedis())
        mem_store = SlidingWindowStore(redis_client=None)

        for i in range(20):
            member = f"m-{i % 5}"
            ev_id = f"ev-{i}"
            r_res = redis_store.record_and_count("nx:t1:10.0.0.1", member, ev_id, ts=1000.0 + i, window_sec=60)
            m_res = mem_store.record_and_count("nx:t1:10.0.0.1", member, ev_id, ts=1000.0 + i, window_sec=60)
            self.assertEqual(r_res, m_res)

        self.assertEqual(r_res[0], 5)
        self.assertEqual(r_res[1], 20)
        self.assertEqual(len(r_res[2]), 15)


if __name__ == "__main__":
    unittest.main()

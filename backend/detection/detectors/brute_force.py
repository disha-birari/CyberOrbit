from typing import Any, Dict, Optional

from backend.detection.detectors.window_store import SlidingWindowStore


class BruteForceDetector:
    """
    Windowed credential brute-force detector (MITRE ATT&CK T1110).
    Tracks failed auth attempts per (src_ip, dst_ip, service) and escalates to CRITICAL
    if a successful authentication follows prior failures.
    """

    def __init__(
        self,
        store: SlidingWindowStore,
        fail_threshold: int = 5,
        window_sec: int = 120,
    ):
        self.store = store
        self.fail_threshold = fail_threshold
        self.window_sec = window_sec

    def evaluate(self, event: Dict[str, Any], ts: Optional[float] = None) -> Optional[Dict[str, Any]]:
        src_ip = str(event.get("source_ip") or "").strip()
        dst_ip = str(event.get("destination_ip") or "").strip()
        if not src_ip or not dst_ip:
            return None

        ev_type = str(event.get("event_type") or "").lower()
        snippet = str(event.get("payload_snippet") or "").lower()
        service = str(event.get("service") or event.get("application") or event.get("destination_port") or "auth").lower()
        owner_id = str(event.get("owner_id") or "default")
        event_id = str(event.get("id") or f"{src_ip}:{dst_ip}:{service}")
        key = f"brute:{owner_id}:{src_ip}:{dst_ip}:{service}"

        is_failure = (
            "fail" in ev_type
            or "brute" in ev_type
            or "failed password" in snippet
            or "invalid user" in snippet
            or "401 unauthorized" in snippet
            or "authentication failure" in snippet
        )
        is_success = (
            "auth_success" in ev_type
            or "accepted password" in snippet
            or "login_success" in ev_type
        )

        if is_failure:
            fail_cnt, ev_ids = self.store.record_failure(key, event_id, ttl_sec=self.window_sec, ts=ts)
            if fail_cnt >= self.fail_threshold:
                return {
                    "rule_id": "BEHAV-BRUTE-001",
                    "rule_name": "Behavioral Credential Brute Force",
                    "severity": "HIGH",
                    "confidence": min(96, 75 + fail_cnt * 2),
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "mitre_technique_id": "T1110",
                    "threshold_crossed": f"failed_auths>={self.fail_threshold} in {self.window_sec}s",
                    "observed_value": {"failed_attempts": fail_cnt, "service": service},
                    "evidence_event_ids": ev_ids,
                    "evidence": (
                        f"{fail_cnt} failed auth attempts from {src_ip} to {dst_ip} "
                        f"(service={service}) within {self.window_sec}s."
                    ),
                }
            return None

        if is_success:
            prior_fails, ev_ids = self.store.get_failure_state(key, ts=ts)
            if prior_fails >= max(2, self.fail_threshold // 2):
                evidence_ids = (ev_ids + [event_id])[-15:]
                return {
                    "rule_id": "BEHAV-BRUTE-002",
                    "rule_name": "Brute Force Followed by Successful Login",
                    "severity": "CRITICAL",
                    "confidence": 97,
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "mitre_technique_id": "T1110.001",
                    "threshold_crossed": f"success_after>={prior_fails}_failures",
                    "observed_value": {"prior_failures": prior_fails, "service": service},
                    "evidence_event_ids": evidence_ids,
                    "evidence": (
                        f"Successful auth from {src_ip} to {dst_ip} (service={service}) "
                        f"immediately following {prior_fails} failed attempts."
                    ),
                }
        return None

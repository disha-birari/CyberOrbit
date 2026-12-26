"""
Brute-Force Login Detector (MITRE ATT&CK T1110 – Brute Force)
-------------------------------------------------------------
Tracks authentication logs / simulated auth events per tenant to detect:
1. Repeated failures from a single source IP (BEHAV-BRUTE-001)
2. Brute force followed by successful login (BEHAV-BRUTE-002)
3. Multiple targeted accounts from one source / password spraying (BEHAV-BRUTE-003)
4. Distributed brute force across multiple source IPs targeting the same account/service (BEHAV-BRUTE-004)
"""

import re
from typing import Any, Dict, Optional

from backend.config.settings import settings
from backend.detection.detectors.window_store import SlidingWindowStore

_USER_RE = re.compile(
    r"(?:for\s+(?:invalid\s+user\s+)?|user(?:name)?[=:\s]+)([A-Za-z0-9_.@-]+)",
    re.IGNORECASE,
)


def _extract_target_account(event: Dict[str, Any], snippet: str) -> Optional[str]:
    raw_ev = event.get("raw_event") if isinstance(event.get("raw_event"), dict) else {}
    for candidate in (
        event.get("target_account"),
        event.get("username"),
        event.get("user"),
        raw_ev.get("target_account"),
        raw_ev.get("username"),
        raw_ev.get("dstuser"),
        raw_ev.get("user"),
    ):
        if candidate and str(candidate).strip():
            return str(candidate).strip()
    m = _USER_RE.search(snippet or "")
    if m:
        return m.group(1).strip()
    return None


class BruteForceDetector:
    """
    Windowed credential brute-force detector (MITRE ATT&CK T1110).
    """

    def __init__(
        self,
        store: SlidingWindowStore,
        fail_threshold: Optional[int] = None,
        window_sec: Optional[int] = None,
        account_threshold: Optional[int] = None,
        distributed_ip_threshold: Optional[int] = None,
    ):
        self.store = store
        self.fail_threshold = (
            fail_threshold if fail_threshold is not None else settings.BRUTE_FORCE_FAIL_THRESHOLD
        )
        self.window_sec = window_sec if window_sec is not None else settings.BRUTE_FORCE_WINDOW_SEC
        self.account_threshold = (
            account_threshold
            if account_threshold is not None
            else settings.BRUTE_FORCE_ACCOUNT_THRESHOLD
        )
        self.distributed_ip_threshold = (
            distributed_ip_threshold
            if distributed_ip_threshold is not None
            else settings.BRUTE_FORCE_DISTRIBUTED_IP_THRESHOLD
        )

    def evaluate(self, event: Dict[str, Any], ts: Optional[float] = None) -> Optional[Dict[str, Any]]:
        src_ip = str(event.get("source_ip") or "").strip()
        dst_ip = str(event.get("destination_ip") or event.get("asset") or "auth-service").strip()
        if not src_ip:
            return None

        ev_type = str(event.get("event_type") or "").lower()
        raw_snippet = str(event.get("payload_snippet") or "")
        snippet = raw_snippet.lower()
        service = str(event.get("service") or event.get("application") or event.get("destination_port") or "auth").lower()
        owner_id = str(event.get("owner_id") or "default")
        event_id = str(event.get("id") or f"{src_ip}:{dst_ip}:{service}")
        target_account = _extract_target_account(event, raw_snippet)
        key = f"brute:{owner_id}:{src_ip}:{dst_ip}:{service}"

        is_failure = (
            "fail" in ev_type
            or "brute" in ev_type
            or "invalid_password" in ev_type
            or "failed password" in snippet
            or "invalid user" in snippet
            or "401 unauthorized" in snippet
            or "authentication failure" in snippet
            or "login failed" in snippet
        )
        is_success = (
            "auth_success" in ev_type
            or "accepted password" in snippet
            or "login_success" in ev_type
        )

        if is_failure:
            fail_cnt, ev_ids = self.store.record_failure(key, event_id, ttl_sec=self.window_sec, ts=ts)

            # Track distinct target accounts from this source IP (password spraying)
            distinct_accounts = 0
            spray_evs = []
            if target_account:
                spray_key = f"brute:spray:{owner_id}:{src_ip}"
                distinct_accounts, _, spray_evs = self.store.record_and_count(
                    spray_key, target_account.lower(), event_id, ts=ts, window_sec=self.window_sec
                )

            # Track distinct source IPs targeting the same account/service (distributed brute force)
            dist_target = target_account.lower() if target_account else f"{dst_ip}:{service}"
            dist_key = f"brute:dist:{owner_id}:{dist_target}"
            distinct_ips, _, dist_evs = self.store.record_and_count(
                dist_key, src_ip, event_id, ts=ts, window_sec=self.window_sec
            )

            if fail_cnt >= self.fail_threshold:
                reason = (
                    f"{fail_cnt} failed authentication attempts from {src_ip} to {dst_ip} "
                    f"(service={service}"
                    + (f", target_account={target_account}" if target_account else "")
                    + f") within {self.window_sec}s."
                )
                return {
                    "rule_id": "BEHAV-BRUTE-001",
                    "rule_name": "Behavioral Credential Brute Force",
                    "threat": "Brute-Force Login",
                    "severity": "CRITICAL" if fail_cnt >= self.fail_threshold * 2 else "HIGH",
                    "confidence": min(97, 76 + fail_cnt * 2),
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "target_account": target_account,
                    "failed_attempt_count": fail_cnt,
                    "time_window": self.window_sec,
                    "mitre_technique_id": "T1110",
                    "threshold_crossed": f"failed_auths>={self.fail_threshold} in {self.window_sec}s",
                    "observed_value": {
                        "failed_attempts": fail_cnt,
                        "service": service,
                        "target_account": target_account,
                    },
                    "evidence_event_ids": ev_ids,
                    "reason": reason,
                    "recommended_action": (
                        f"Block or rate-limit {src_ip} and enforce MFA/account lockout review"
                        + (f" for '{target_account}'." if target_account else ".")
                    ),
                    "evidence": reason,
                }

            if distinct_accounts >= self.account_threshold:
                evidence_ids = list(dict.fromkeys(ev_ids + spray_evs))[-15:]
                reason = (
                    f"Source {src_ip} targeted {distinct_accounts} distinct accounts "
                    f"(latest='{target_account}') on {service} within {self.window_sec}s."
                )
                return {
                    "rule_id": "BEHAV-BRUTE-003",
                    "rule_name": "Multi-Account Password Spraying",
                    "threat": "Brute-Force Login (Password Spraying)",
                    "severity": "HIGH",
                    "confidence": min(95, 75 + distinct_accounts * 4),
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "target_account": target_account,
                    "failed_attempt_count": distinct_accounts,
                    "time_window": self.window_sec,
                    "mitre_technique_id": "T1110",
                    "threshold_crossed": f"distinct_accounts>={self.account_threshold} in {self.window_sec}s",
                    "observed_value": {
                        "distinct_accounts": distinct_accounts,
                        "service": service,
                        "target_account": target_account,
                    },
                    "evidence_event_ids": evidence_ids,
                    "reason": reason,
                    "recommended_action": f"Block {src_ip} at identity/edge gateway and audit targeted accounts.",
                    "evidence": reason,
                }

            if distinct_ips >= self.distributed_ip_threshold:
                evidence_ids = list(dict.fromkeys(ev_ids + dist_evs))[-15:]
                reason = (
                    f"Distributed brute-force attempt from {distinct_ips} distinct source IPs "
                    f"targeting '{dist_target}' within {self.window_sec}s."
                )
                return {
                    "rule_id": "BEHAV-BRUTE-004",
                    "rule_name": "Distributed Credential Brute Force",
                    "threat": "Distributed Brute-Force Login",
                    "severity": "HIGH",
                    "confidence": min(96, 76 + distinct_ips * 3),
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "target_account": target_account,
                    "failed_attempt_count": distinct_ips,
                    "time_window": self.window_sec,
                    "mitre_technique_id": "T1110",
                    "threshold_crossed": f"distinct_source_ips>={self.distributed_ip_threshold} in {self.window_sec}s",
                    "observed_value": {
                        "distinct_source_ips": distinct_ips,
                        "service": service,
                        "target_account": target_account,
                    },
                    "evidence_event_ids": evidence_ids,
                    "reason": reason,
                    "recommended_action": (
                        f"Enable adaptive MFA/rate-limiting for '{dist_target}' and block attacking IPs."
                    ),
                    "evidence": reason,
                }

            return None

        if is_success:
            prior_fails, ev_ids = self.store.get_failure_state(key, ts=ts)
            # Reduce false positives: single-typo legitimate user (prior_fails <= 1) does not escalate
            if prior_fails >= max(2, self.fail_threshold // 2):
                evidence_ids = (ev_ids + [event_id])[-15:]
                reason = (
                    f"Successful auth from {src_ip} to {dst_ip} (service={service}"
                    + (f", target_account={target_account}" if target_account else "")
                    + f") immediately following {prior_fails} failed attempts."
                )
                return {
                    "rule_id": "BEHAV-BRUTE-002",
                    "rule_name": "Brute Force Followed by Successful Login",
                    "threat": "Brute-Force Compromise",
                    "severity": "CRITICAL",
                    "confidence": 97,
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "target_account": target_account,
                    "failed_attempt_count": prior_fails,
                    "time_window": self.window_sec,
                    "mitre_technique_id": "T1110.001",
                    "threshold_crossed": f"success_after>={prior_fails}_failures",
                    "observed_value": {
                        "prior_failures": prior_fails,
                        "service": service,
                        "target_account": target_account,
                    },
                    "evidence_event_ids": evidence_ids,
                    "reason": reason,
                    "recommended_action": (
                        f"Immediately revoke active sessions for '{target_account or dst_ip}' and isolate/block {src_ip}."
                    ),
                    "evidence": reason,
                }
        return None

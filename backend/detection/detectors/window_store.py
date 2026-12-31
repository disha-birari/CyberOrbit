import time
import uuid
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Set, Tuple
from backend.detection.detectors.bounded import BoundedDict


class SlidingWindowStore:
    """
    Sliding-window state store backed by Redis Sorted Sets / Sets when a Redis
    client is provided, with a deterministic in-memory fallback for unit tests.
    """

    def __init__(self, redis_client: Optional[Any] = None):
        self._redis = redis_client
        self._mem_windows: Dict[str, Deque[Tuple[float, str, str]]] = BoundedDict()
        self._mem_seen: Dict[str, Tuple[float, Set[str]]] = BoundedDict()
        self._mem_flags: Dict[str, Tuple[float, int, List[str]]] = BoundedDict()

    def record_and_count(
        self,
        key: str,
        member: str,
        event_id: str,
        ts: Optional[float] = None,
        window_sec: int = 60,
    ) -> Tuple[int, int, List[str]]:
        """
        Records (member, event_id) at timestamp `ts` and evicts entries older than `window_sec`.
        Returns (distinct_member_count, total_events_in_window, recent_event_ids).
        """
        now = float(ts if ts is not None else time.time())
        cutoff = now - window_sec

        if self._redis is not None:
            try:
                pipe = self._redis.pipeline()
                zkey = f"cyberorbit:win:{key}"
                tot_key = f"cyberorbit:wintot:{key}"
                ev_key = f"cyberorbit:winev:{key}"
                event_token = f"{now}:{uuid.uuid4().hex[:12]}"
                pipe.zadd(zkey, {member: now})
                pipe.zremrangebyscore(zkey, "-inf", cutoff)
                pipe.expire(zkey, window_sec + 10)
                pipe.zcard(zkey)
                pipe.zadd(tot_key, {event_token: now})
                pipe.zremrangebyscore(tot_key, "-inf", cutoff)
                pipe.expire(tot_key, window_sec + 10)
                pipe.zcard(tot_key)
                pipe.rpush(ev_key, event_id)
                pipe.ltrim(ev_key, -25, -1)
                pipe.expire(ev_key, window_sec + 10)
                pipe.lrange(ev_key, -15, -1)
                res = pipe.execute()
                distinct_cnt = int(res[3] or 0)
                total_cnt = int(res[7] or 0)
                ev_ids = [str(x) for x in (res[11] or [])]
                return distinct_cnt, total_cnt, ev_ids
            except Exception:
                pass

        dq = self._mem_windows.setdefault(key, deque())
        dq.append((now, member, event_id))
        while dq and dq[0][0] < cutoff:
            dq.popleft()

        distinct_members = {item[1] for item in dq}
        ev_ids = [item[2] for item in list(dq)[-15:]]
        return len(distinct_members), len(dq), ev_ids

    def is_first_seen(self, key: str, member: str, ttl_sec: int = 86400, ts: Optional[float] = None) -> bool:
        """Returns True if `member` has not been seen under `key` within `ttl_sec`."""
        now = float(ts if ts is not None else time.time())
        if self._redis is not None:
            try:
                rkey = f"cyberorbit:seen:{key}"
                added = int(self._redis.sadd(rkey, member))
                self._redis.expire(rkey, ttl_sec)
                return added == 1
            except Exception:
                pass

        exp, items = self._mem_seen.get(key, (now + ttl_sec, set()))
        if now > exp:
            items = set()
        is_new = member not in items
        items.add(member)
        self._mem_seen[key] = (now + ttl_sec, items)
        return is_new

    def record_failure(self, key: str, event_id: str, ttl_sec: int = 300, ts: Optional[float] = None) -> Tuple[int, List[str]]:
        if self._redis is not None:
            try:
                pipe = self._redis.pipeline()
                cnt_key = f"cyberorbit:failcnt:{key}"
                ev_key = f"cyberorbit:failev:{key}"
                pipe.incr(cnt_key)
                pipe.expire(cnt_key, ttl_sec)
                pipe.rpush(ev_key, event_id)
                pipe.ltrim(ev_key, -15, -1)
                pipe.expire(ev_key, ttl_sec)
                pipe.lrange(ev_key, -15, -1)
                res = pipe.execute()
                return int(res[0] or 0), [str(x) for x in (res[5] or [])]
            except Exception:
                pass

        now = float(ts if ts is not None else time.time())
        exp, cnt, evs = self._mem_flags.get(key, (now + ttl_sec, 0, []))
        if now > exp:
            cnt, evs = 0, []
        cnt += 1
        evs = (evs + [event_id])[-15:]
        self._mem_flags[key] = (now + ttl_sec, cnt, evs)
        return cnt, evs

    def get_failure_state(self, key: str, ts: Optional[float] = None) -> Tuple[int, List[str]]:
        if self._redis is not None:
            try:
                pipe = self._redis.pipeline()
                pipe.get(f"cyberorbit:failcnt:{key}")
                pipe.lrange(f"cyberorbit:failev:{key}", -15, -1)
                res = pipe.execute()
                cnt = int(res[0] or 0)
                evs = [str(x) for x in (res[1] or [])]
                return cnt, evs
            except Exception:
                pass

        now = float(ts if ts is not None else time.time())
        exp, cnt, evs = self._mem_flags.get(key, (0.0, 0, []))
        if now > exp:
            return 0, []
        return cnt, evs

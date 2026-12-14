import json
import os
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Tuple

try:
    import redis  # type: ignore
    HAS_REDIS = True
except ImportError:
    HAS_REDIS = False


class TelemetryStreamBus:
    """
    Event-driven telemetry stream bus backed by Redis Streams when REDIS_URL is configured,
    with a deterministic in-memory queue fallback for offline/test environments.
    """

    def __init__(
        self,
        stream_name: str = "telemetry.normalized",
        redis_url: Optional[str] = None,
        quarantine_stream_name: str = "cyberorbit:events:quarantine",
    ):
        self.stream_name = stream_name
        self.quarantine_stream_name = quarantine_stream_name
        self.redis_url = (redis_url if redis_url is not None else os.getenv("REDIS_URL", "")).strip()
        self._client = None
        self._memory_queue: Deque[Tuple[str, Dict[str, Any]]] = deque()
        self._memory_quarantine: Deque[Dict[str, Any]] = deque(maxlen=2000)
        self._memory_seq = 0

        if self.redis_url and HAS_REDIS:
            try:
                self._client = redis.Redis.from_url(self.redis_url, decode_responses=True)
                self._client.ping()
            except Exception:
                self._client = None

    @property
    def backend_mode(self) -> str:
        return "redis" if self._client is not None else "memory"

    def publish_batch(self, records: List[Dict[str, Any]]) -> int:
        if not records:
            return 0

        if self._client is not None:
            pipe = self._client.pipeline()
            for rec in records:
                pipe.xadd(
                    self.stream_name,
                    {"payload": json.dumps(rec)},
                    maxlen=50_000,
                    approximate=True,
                )
            pipe.execute()
            return len(records)

        for rec in records:
            self._memory_seq += 1
            self._memory_queue.append((f"{self._memory_seq}-0", rec))
        return len(records)

    def ensure_consumer_group(self, group_name: str) -> None:
        if self._client is None:
            return
        try:
            self._client.xgroup_create(self.stream_name, group_name, id="0", mkstream=True)
        except Exception as err:
            if "BUSYGROUP" not in str(err):
                raise

    def read_batch(
        self,
        group_name: str,
        consumer_name: str,
        count: int = 50,
        block_ms: int = 1000,
    ) -> List[Tuple[str, Dict[str, Any]]]:
        if self._client is not None:
            self.ensure_consumer_group(group_name)
            entries = self._client.xreadgroup(
                groupname=group_name,
                consumername=consumer_name,
                streams={self.stream_name: ">"},
                count=count,
                block=block_ms,
            )
            results: List[Tuple[str, Dict[str, Any]]] = []
            for _stream, messages in entries:
                for msg_id, fields in messages:
                    raw = fields.get("payload")
                    if raw:
                        results.append((msg_id, json.loads(raw)))
            return results

        batch: List[Tuple[str, Dict[str, Any]]] = []
        while self._memory_queue and len(batch) < count:
            batch.append(self._memory_queue.popleft())
        return batch

    def ack(self, group_name: str, message_ids: List[str]) -> int:
        if not message_ids:
            return 0
        if self._client is not None:
            return int(self._client.xack(self.stream_name, group_name, *message_ids))
        return len(message_ids)

    def publish_quarantine(self, entry: Dict[str, Any]) -> None:
        if self._client is not None:
            self._client.xadd(
                self.quarantine_stream_name,
                {k: str(v) for k, v in entry.items()},
                maxlen=10_000,
                approximate=True,
            )
            return
        self._memory_quarantine.append(dict(entry))

    def quarantine_count(self) -> int:
        if self._client is not None:
            try:
                return int(self._client.xlen(self.quarantine_stream_name))
            except Exception:
                return 0
        return len(self._memory_quarantine)

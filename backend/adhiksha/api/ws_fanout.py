"""Optional Redis Pub/Sub event fanout backend for multi-worker WebSocket streaming (P2-1)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from collections import defaultdict
from typing import Any, Protocol

from adhiksha.schemas.api import WSEventEnvelope

logger = logging.getLogger(__name__)


class EventFanout(Protocol):
    """Pluggable pub/sub fanout abstraction for EventBus."""

    backend_name: str

    def subscribe(self, case_id: str) -> asyncio.Queue[WSEventEnvelope]: ...

    def unsubscribe(self, case_id: str, queue: asyncio.Queue[WSEventEnvelope]) -> None: ...

    def dispatch(self, envelope: WSEventEnvelope) -> None: ...


class InMemoryEventFanout:
    """Single-worker in-process asyncio Queue fanout (default)."""

    backend_name = "memory"

    def __init__(self) -> None:
        self._subscribers: dict[str, set[asyncio.Queue[WSEventEnvelope]]] = defaultdict(set)

    def subscribe(self, case_id: str) -> asyncio.Queue[WSEventEnvelope]:
        q: asyncio.Queue[WSEventEnvelope] = asyncio.Queue(maxsize=500)
        self._subscribers[case_id].add(q)
        return q

    def unsubscribe(self, case_id: str, queue: asyncio.Queue[WSEventEnvelope]) -> None:
        subs = self._subscribers.get(case_id)
        if subs:
            subs.discard(queue)
            if not subs:
                self._subscribers.pop(case_id, None)

    def dispatch(self, envelope: WSEventEnvelope) -> None:
        for queue in list(self._subscribers.get(envelope.case_id, ())):
            with contextlib.suppress(asyncio.QueueFull):
                queue.put_nowait(envelope)


class RedisEventFanout:
    """Multi-worker Redis Pub/Sub fanout with lazy redis.asyncio import and safe local delivery."""

    backend_name = "redis"

    def __init__(
        self,
        redis_url: str,
        *,
        channel_prefix: str = "adhiksha:events:",
        client: Any | None = None,
    ) -> None:
        self.redis_url = redis_url
        self.channel_prefix = channel_prefix
        self._local = InMemoryEventFanout()
        self._client = client
        self._listener_tasks: dict[str, asyncio.Task[None]] = {}
        self._closed = False

    def _channel(self, case_id: str) -> str:
        return f"{self.channel_prefix}{case_id}"

    def _ensure_client(self) -> Any:
        if self._client is None:
            import redis.asyncio as aioredis  # type: ignore[import-not-found]

            self._client = aioredis.from_url(self.redis_url, decode_responses=True)
        return self._client

    def subscribe(self, case_id: str) -> asyncio.Queue[WSEventEnvelope]:
        q = self._local.subscribe(case_id)
        if case_id not in self._listener_tasks:
            with contextlib.suppress(RuntimeError):
                loop = asyncio.get_running_loop()
                self._listener_tasks[case_id] = loop.create_task(self._listen_case(case_id))
        return q

    def unsubscribe(self, case_id: str, queue: asyncio.Queue[WSEventEnvelope]) -> None:
        self._local.unsubscribe(case_id, queue)
        if case_id not in self._local._subscribers:
            task = self._listener_tasks.pop(case_id, None)
            if task is not None:
                task.cancel()

    async def _listen_case(self, case_id: str) -> None:
        try:
            client = self._ensure_client()
            pubsub = client.pubsub()
            await pubsub.subscribe(self._channel(case_id))
            try:
                async for message in pubsub.listen():
                    if self._closed:
                        break
                    if not isinstance(message, dict) or message.get("type") != "message":
                        continue
                    raw = message.get("data")
                    if not isinstance(raw, (str, bytes)):
                        continue
                    parsed = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
                    self._local.dispatch(WSEventEnvelope.model_validate(parsed))
            finally:
                with contextlib.suppress(Exception):
                    await pubsub.unsubscribe(self._channel(case_id))
                    await pubsub.close()
        except asyncio.CancelledError:
            return
        except Exception as exc:
            logger.warning("Redis WS fanout listener error for case %s: %s", case_id, exc)

    def dispatch(self, envelope: WSEventEnvelope) -> None:
        # Local delivery keeps single-worker paths immediate even before pub/sub round-trip.
        self._local.dispatch(envelope)
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self.publish_async(envelope))
        except RuntimeError:
            # No running event loop (e.g., synchronous worker thread/test); local dispatch already ran.
            pass

    async def publish_async(self, envelope: WSEventEnvelope) -> None:
        try:
            client = self._ensure_client()
            payload = envelope.model_dump_json()
            await client.publish(self._channel(envelope.case_id), payload)
        except Exception as exc:
            logger.warning("Redis WS fanout publish failed for %s: %s", envelope.case_id, exc)

    async def close(self) -> None:
        self._closed = True
        for task in list(self._listener_tasks.values()):
            task.cancel()
        self._listener_tasks.clear()
        if self._client is not None and hasattr(self._client, "aclose"):
            with contextlib.suppress(Exception):
                await self._client.aclose()


def build_event_fanout(backend: str, redis_url: str) -> EventFanout:
    """Create configured EventFanout, falling back cleanly to memory if redis package is missing."""
    if backend == "redis":
        if not redis_url.strip():
            logger.warning(
                "WS_FANOUT_BACKEND=redis requested without REDIS_URL; falling back to in-memory fanout."
            )
            return InMemoryEventFanout()
        try:
            import redis.asyncio  # type: ignore[import-not-found]  # noqa: F401
        except ImportError:
            logger.warning(
                "WS_FANOUT_BACKEND=redis requested but 'redis' package is not installed; "
                "falling back to in-memory fanout."
            )
            return InMemoryEventFanout()
        return RedisEventFanout(redis_url.strip())
    return InMemoryEventFanout()

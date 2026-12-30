"""Unit tests for EventFanout (InMemory + Redis Pub/Sub via fake async client) (P2-1)."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from adhiksha.api.events import EventBus
from adhiksha.api.ws_fanout import InMemoryEventFanout, RedisEventFanout, build_event_fanout
from adhiksha.db.database import AppDatabase
from adhiksha.schemas.api import WSEventEnvelope


class _FakePubSub:
    def __init__(self) -> None:
        self.subscribed: list[str] = []
        self._queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

    async def subscribe(self, channel: str) -> None:
        self.subscribed.append(channel)

    async def unsubscribe(self, channel: str) -> None:
        if channel in self.subscribed:
            self.subscribed.remove(channel)

    async def close(self) -> None:
        return None

    async def inject(self, message: dict[str, Any]) -> None:
        await self._queue.put(message)

    async def listen(self) -> AsyncIterator[dict[str, Any]]:
        while True:
            yield await self._queue.get()


class _FakeRedisClient:
    def __init__(self) -> None:
        self.published: list[tuple[str, str]] = []
        self.ps = _FakePubSub()

    def pubsub(self) -> _FakePubSub:
        return self.ps

    async def publish(self, channel: str, payload: str) -> int:
        self.published.append((channel, payload))
        await self.ps.inject({"type": "message", "channel": channel, "data": payload})
        return 1

    async def aclose(self) -> None:
        return None


def test_in_memory_fanout_with_event_bus(tmp_path: Path) -> None:
    db = AppDatabase(tmp_path / "app.db")
    bus = EventBus(db, fanout=InMemoryEventFanout())
    assert bus.fanout_backend == "memory"

    q = bus.subscribe("CASE-1")
    evt = bus.publish(case_id="CASE-1", event_type="agent.started", agent="intake_agent", payload={"ok": True})
    received = q.get_nowait()
    assert received.event_id == evt.event_id
    assert received.seq == 1
    bus.unsubscribe("CASE-1", q)


def test_redis_fanout_publish_and_subscribe() -> None:
    async def _run() -> None:
        fake = _FakeRedisClient()
        fanout = RedisEventFanout("redis://localhost:6379/0", client=fake)
        q = fanout.subscribe("CASE-R1")
        await asyncio.sleep(0.02)

        env = WSEventEnvelope(
            event_id="evt_redis_1",
            seq=1,
            case_id="CASE-R1",
            timestamp_utc="2026-12-30T00:00:00Z",
            type="tool.completed",
            agent="osint_agent",
            payload={"tool": "osint_dns_lookup"},
        )
        await fanout.publish_async(env)
        await asyncio.sleep(0.02)
        assert fake.published
        assert fake.published[0][0] == "adhiksha:events:CASE-R1"
        got = q.get_nowait()
        assert got.event_id == "evt_redis_1"

        fanout.unsubscribe("CASE-R1", q)
        await fanout.close()

    asyncio.run(_run())


def test_build_event_fanout_falls_back_gracefully_without_url() -> None:
    fanout = build_event_fanout("redis", "")
    assert fanout.backend_name == "memory"

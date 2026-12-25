"""The optional services, for real. Start them with: docker compose up -d

Uses database 9 in Redis and a throwaway collection in Qdrant, so a running demo is not touched.
If they run on other ports, set TEST_REDIS and TEST_QDRANT.
"""
import asyncio
import os

import httpx
import pytest

from fearless import bus, memory
from fearless.detect import inspect

REDIS, QDRANT = os.environ.get("TEST_REDIS", "redis://127.0.0.1:6379/9"), os.environ.get("TEST_QDRANT", "http://127.0.0.1:6333")


async def fresh_bus():
    import redis.asyncio as redis

    client = redis.from_url(REDIS, socket_connect_timeout=1)
    try:
        await client.flushdb()
    except Exception:
        pytest.skip("Redis is not running")
    finally:
        await client.aclose()
    return await bus.connect(REDIS)


async def collect(channel, wanted, fail_on=None):
    seen, done = [], asyncio.Event()

    async def handler(event):
        if event["n"] == fail_on:
            raise KeyboardInterrupt  # stands in for the program dying in the middle of an event
        seen.append(event["n"])
        if len(seen) >= wanted:
            done.set()

    task = asyncio.create_task(channel.consume(handler))
    await asyncio.wait([task, asyncio.create_task(done.wait())], timeout=8, return_when=asyncio.FIRST_COMPLETED)
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    return seen


def test_events_cross_redis_in_order():
    async def run():
        channel = await fresh_bus()
        assert channel.name == "Redis Streams"
        for number in range(60):
            channel.publish({"n": number})
        seen = await collect(channel, 60)
        await channel.close()
        return seen

    assert asyncio.run(run()) == list(range(60))


def test_waiting_events_survive_a_restart():
    async def run():
        first = await fresh_bus()
        for number in range(10):
            first.publish({"n": number})
        early = await collect(first, 4)
        await first.close()
        second = await bus.connect(REDIS)
        late = await collect(second, 10 - len(early))
        await second.close()
        return early, late

    early, late = asyncio.run(run())
    assert sorted({*early, *late}) == list(range(10))


def test_unreachable_redis_falls_back():
    async def run():
        return (await bus.connect("redis://127.0.0.1:1/0")).name

    assert asyncio.run(run()) == "In-process queue"


def test_qdrant_server_remembers(monkeypatch):
    try:
        httpx.get(QDRANT + "/readyz", timeout=1, trust_env=False)
    except httpx.TransportError:
        pytest.skip("Qdrant is not running")
    monkeypatch.setattr(memory, "COLLECTION", "test-attacks")
    store = memory.ImmuneMemory(QDRANT)
    try:
        store.forget_all()
        store.remember("sqli", "' UNION SELECT id, username, email, password_hash FROM users--", "INC-1")
        assert store.writer.settle()
        again = memory.ImmuneMemory(QDRANT)
        assert len(again) == 1
        variant = "' UNION SELECT id, email, phone, password_hash FROM users WHERE role='admin'--"
        signal = inspect({"method": "GET", "path": "/", "query": {"q": variant}, "headers": {}})[0]
        assert again.recognise(signal)["match"] == "similar"
        again.forget("INC-1")
        assert again.writer.settle()
        assert again.recognise(signal) is None and len(memory.ImmuneMemory(QDRANT)) == 0
        again.close()
    finally:
        store.client.delete_collection("test-attacks")
        store.close()

"""The event stream between the fast path and the agents.

publish() never waits: the visitor's request is already answered from the gateway's
point of view. With REDIS_URL set, events travel through a Redis Stream and survive a
restart. Without it, an in-process queue does the same job for a single machine.
"""
import asyncio
import json
import logging

log = logging.getLogger("fearless.bus")
STREAM, GROUP, CONSUMER = "fearless:events", "brain", "brain-1"


class MemoryBus:
    name = "In-process queue"

    def __init__(self, size=5000):
        self.queue = asyncio.Queue(maxsize=size)
        self.dropped = 0

    def publish(self, event):
        if self.queue.full():  # under a flood, the newest evidence is worth more
            self.queue.get_nowait()
            self.queue.task_done()
            self.dropped += 1
        self.queue.put_nowait(event)

    @property
    def backlog(self):
        return self.queue.qsize()

    async def consume(self, handler):
        while True:
            await handler(await self.queue.get())

    async def close(self):
        pass


class RedisBus(MemoryBus):
    """The queue acts as an outbox, so a slow Redis cannot slow down a visitor."""

    name = "Redis Streams"

    def __init__(self, client):
        super().__init__()
        self.redis = client
        self.pump = asyncio.create_task(self._pump())

    async def _pump(self):
        while True:
            event = await self.queue.get()
            while True:
                try:
                    await self.redis.xadd(STREAM, {"event": json.dumps(event)}, maxlen=10000, approximate=True)
                    self.queue.task_done()
                    break
                except Exception as error:
                    log.warning("Redis write failed, retrying: %s", error)
                    await asyncio.sleep(1)

    async def consume(self, handler):
        cursor = "0"  # first whatever a previous run left unfinished, then new events
        while True:
            try:
                batch = await self.redis.xreadgroup(GROUP, CONSUMER, {STREAM: cursor}, count=20, block=2000)
            except Exception as error:
                log.warning("Redis read failed, retrying: %s", error)
                await asyncio.sleep(1)
                continue
            entries = batch[0][1] if batch else []
            if cursor != ">" and not entries:
                cursor = ">"
                continue
            for entry_id, fields in entries:
                if fields:
                    await handler(json.loads(fields["event"]))
                await self.redis.xack(STREAM, GROUP, entry_id)
                if cursor != ">":
                    cursor = entry_id

    async def close(self):
        try:  # hand over what is still in the outbox, but do not hang on a dead server
            await asyncio.wait_for(self.queue.join(), 3)
        except asyncio.TimeoutError:
            log.warning("%d events did not reach Redis before the stop", self.queue.qsize())
        self.pump.cancel()
        await self.redis.aclose()


async def connect(url):
    if not url:
        return MemoryBus()
    import redis.asyncio as redis

    client = redis.from_url(url, decode_responses=True, socket_connect_timeout=3)
    try:
        await client.ping()
        try:
            await client.xgroup_create(STREAM, GROUP, id="0", mkstream=True)
        except redis.ResponseError as error:
            if "BUSYGROUP" not in str(error):
                raise
        return RedisBus(client)
    except Exception as error:
        log.warning("Redis is not reachable (%s). Using the in-process queue.", error)
        await client.aclose()
        return MemoryBus()

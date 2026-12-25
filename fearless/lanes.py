"""Connections to the protected site.

The connection pool of the HTTP library looks at every open connection for every request, so each visitor makes the others
slower. Here a request takes the connection that was given back last, whatever the number of the others. Everything else,
the protocol included, is still the library's work.
"""
import asyncio
import time
from collections import deque

import httpx


class Lanes(httpx.AsyncBaseTransport):
    def __init__(self, most=500, idle=100, expiry=15):
        """`most` connections at once, of which `idle` are kept open for `expiry` seconds when nobody needs them."""
        self.idle, self.expiry = idle, expiry
        self.free = {}  # origin -> lanes without a request, the one that waits longest first
        self.places = asyncio.Semaphore(most)
        self.trust = httpx.create_ssl_context()  # reading the certificates takes too long to do it for each connection
        self.limits = httpx.Limits(max_connections=1, max_keepalive_connections=1 if idle else 0, keepalive_expiry=expiry)

    async def handle_async_request(self, request):
        origin = (request.url.scheme, request.url.host, request.url.port)
        try:
            await asyncio.wait_for(self.places.acquire(), (request.extensions.get("timeout") or {}).get("pool"))
        except asyncio.TimeoutError:
            raise httpx.PoolTimeout("Too many requests are waiting for the site", request=request) from None
        lane = None
        try:
            await self._sweep()
            waiting = self.free.get(origin)
            lane = waiting.pop()[1] if waiting else httpx.AsyncHTTPTransport(verify=self.trust, limits=self.limits)
            reply = await lane.handle_async_request(request)
        except BaseException:
            self.places.release()
            if lane:
                await lane.aclose()
            raise
        reply.stream = _Answer(reply.stream, self, origin, lane)
        return reply

    async def _sweep(self):
        """Closes what nobody used for a while."""
        end = time.monotonic() - self.expiry
        for origin, lanes in list(self.free.items()):
            while lanes and lanes[0][0] < end:
                await lanes.popleft()[1].aclose()
            if not lanes and self.free.get(origin) is lanes:
                del self.free[origin]

    async def give_back(self, origin, lane):
        self.places.release()
        if sum(map(len, self.free.values())) < self.idle:
            self.free.setdefault(origin, deque()).append((time.monotonic(), lane))
        else:
            await lane.aclose()

    async def aclose(self):
        lanes, self.free, self.idle = [lane for lanes in self.free.values() for _, lane in lanes], {}, 0
        for lane in lanes:
            await lane.aclose()


class _Answer(httpx.AsyncByteStream):
    """The body of an answer. Its lane is free again when it was read or given up."""

    def __init__(self, stream, lanes, origin, lane):
        self.stream, self.lanes, self.origin, self.lane = stream, lanes, origin, lane

    async def __aiter__(self):
        async for part in self.stream:
            yield part

    async def aclose(self):
        lane, self.lane = self.lane, None
        if lane:
            try:
                await self.stream.aclose()
            except BaseException:
                self.lanes.places.release()
                await lane.aclose()
                raise
            await self.lanes.give_back(self.origin, lane)

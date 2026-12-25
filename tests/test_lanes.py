"""The connections to the site: used again, limited, and never lost, whatever happens to a request."""
import asyncio

import httpx
import pytest

from fearless.lanes import Lanes


class Site:
    """Counts connections. /slow waits, /cut hangs up, /long never ends."""

    async def __aenter__(self):
        self.opened, self.open, self.most = 0, 0, 0
        self.server = await asyncio.start_server(self.serve, "127.0.0.1", 0)
        self.url = f"http://127.0.0.1:{self.server.sockets[0].getsockname()[1]}"
        return self

    async def __aexit__(self, *_):
        self.server.close()

    async def serve(self, reader, writer):
        self.opened += 1
        self.open += 1
        self.most = max(self.most, self.open)
        try:
            while head := await reader.readuntil(b"\r\n\r\n"):
                path = head.split(b" ")[1]
                if path == b"/cut":
                    break
                if path == b"/slow":
                    await asyncio.sleep(0.3)
                if path == b"/long":
                    writer.write(b"HTTP/1.1 200 OK\r\ncontent-length: 9000000\r\n\r\nbegin")
                    await reader.read(1)
                    break
                writer.write(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nfine")
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            self.open -= 1
            writer.close()


def run(story, most=500, idle=100, expiry=15, pool=5):
    async def main():
        async with Site() as site:
            lanes = Lanes(most, idle, expiry)
            async with httpx.AsyncClient(transport=lanes, base_url=site.url, trust_env=False, timeout=httpx.Timeout(5, pool=pool)) as http:
                await story(site, http, lanes)
                assert lanes.places._value == most, "a place was lost"
            await asyncio.sleep(0.05)
            assert site.open == 0, "a connection was left open"

    asyncio.run(main())


def test_a_connection_is_used_again():
    async def story(site, http, lanes):
        for _ in range(20):
            assert (await http.get("/")).text == "fine"
        assert site.opened == 1

    run(story)


def test_many_at_once_get_one_each_and_no_more_than_allowed():
    async def story(site, http, lanes):
        replies = await asyncio.gather(*[http.get("/slow") for _ in range(12)])
        assert [reply.text for reply in replies] == ["fine"] * 12
        assert site.most == 4 and site.opened == 4

    run(story, most=4)


def test_who_waits_too_long_is_told():
    async def story(site, http, lanes):
        first = asyncio.create_task(http.get("/slow"))
        await asyncio.sleep(0.05)
        with pytest.raises(httpx.PoolTimeout):
            await http.get("/")
        assert (await first).text == "fine"
        assert (await http.get("/")).text == "fine"

    run(story, most=1, pool=0.1)


def test_nothing_is_lost_when_a_request_fails_or_is_given_up():
    async def story(site, http, lanes):
        for _ in range(6):  # more often than there are places
            with pytest.raises(httpx.RemoteProtocolError):
                await http.get("/cut")
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(http.get("/slow"), 0.05)
            async with http.stream("GET", "/long") as reply:  # the visitor leaves in the middle
                assert await anext(reply.aiter_raw()) == b"begin"
        nobody_there = await asyncio.gather(*[http.get("http://127.0.0.1:9/") for _ in range(4)], return_exceptions=True)
        assert [type(error) for error in nobody_there] == [httpx.ConnectError] * 4
        assert (await http.get("/")).text == "fine"

    run(story, most=3)


def test_idle_connections_are_limited_and_closed():
    async def story(site, http, lanes):
        await asyncio.gather(*[http.get("/slow") for _ in range(10)])
        await asyncio.sleep(0.05)
        assert site.open == 3
        await asyncio.sleep(0.4)
        await http.get("/")
        await asyncio.sleep(0.05)
        assert site.open == 1

    run(story, idle=3, expiry=0.3)


def test_without_idle_connections_each_request_gets_a_new_one():
    async def story(site, http, lanes):
        for _ in range(3):
            await http.get("/")
        await asyncio.sleep(0.05)
        assert site.opened == 3 and site.open == 0

    run(story, idle=0)


def test_two_sites_do_not_share_connections():
    async def story(site, http, lanes):
        async with Site() as other:
            for _ in range(3):
                await http.get("/")
                await http.get(other.url + "/")
            assert site.opened == other.opened == 1
            await lanes.aclose()

    run(story)

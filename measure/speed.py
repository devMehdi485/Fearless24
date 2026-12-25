"""How much slower a site gets with Fearless24 in front of it. Takes about a minute.

    python measure/speed.py

A small and very fast site runs in a process of its own, so what is measured is Fearless24 and not the site. Direct and
protected requests take turns, so both see the same computer. Protect mode, every request checked and recorded, no model.
Each visitor keeps one connection open, as a browser does. Close other programs first: they count as well.
"""
import asyncio
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE, GATE, CONSOLE = 18390, 18391, 19391
PAGE = b"<!doctype html><title>Shop</title>" + b"<p>A lamp for the desk, 24.90 EUR</p>" * 220  # 8 kB
VISITS = ["/", "/find?words=desk+lamp&page=2", "/products/12", "/api/basket", "/search?q=l%27%C3%A9t%C3%A9+%26+l%27hiver"]


async def site():
    async def serve(reader, writer):
        try:
            while head := await reader.readuntil(b"\r\n\r\n"):
                for line in head.lower().split(b"\r\n"):
                    if line.startswith(b"content-length:"):
                        await reader.readexactly(int(line[15:]))
                writer.write(b"HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: %d\r\n\r\n" % len(PAGE) + PAGE)
        except (asyncio.IncompleteReadError, ConnectionError):
            writer.close()

    async with await asyncio.start_server(serve, "127.0.0.1", SITE) as server:
        await server.serve_forever()


class Visitor:
    def __init__(self, port, number=1):
        self.port, self.number, self.line = port, number, None

    async def visit(self, count, body=b""):
        """Returns the milliseconds until the whole answer was there."""
        if not self.line:
            self.line = await asyncio.open_connection("127.0.0.1", self.port)
        reader, writer = self.line
        kind = b"POST /comments" if body else b"GET " + VISITS[count % len(VISITS)].encode()
        started = time.perf_counter()
        writer.write(kind + b" HTTP/1.1\r\nhost: shop.example\r\nuser-agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\naccept: text/html\r\naccept-language: fr-FR,fr;q=0.9\r\ncookie: lang=fr; theme=dark\r\n"
                     b"x-forwarded-for: 192.0.2.%d\r\ncontent-type: application/json\r\ncontent-length: %d\r\n\r\n" % (self.number, len(body)) + body)
        head = (await reader.readuntil(b"\r\n\r\n")).lower()
        assert head.startswith(b"http/1.1 200"), head[:200]
        await reader.readexactly(int(head.split(b"content-length:")[1].split(b"\r\n")[0]))
        return (time.perf_counter() - started) * 1000


def middle(times, part=0.5):
    return sorted(times)[int(len(times) * part)]


async def crowd(port, visitors, seconds):
    times, end = [], time.perf_counter() + seconds

    async def one(number):
        visitor, count = Visitor(port, number), number
        while time.perf_counter() < end:
            times.append(await visitor.visit(count))
            count += 1

    await asyncio.gather(*[one(number + 1) for number in range(visitors)])
    return len(times) / seconds, times


async def measure():
    ways = {"direct": SITE, "protected": GATE}
    alone = {name: [] for name in ways}
    visitors = {name: Visitor(port) for name, port in ways.items()}
    for count in range(2100):
        for name, visitor in visitors.items():
            took = await visitor.visit(count)
            if count >= 100:  # the first ones warm up
                alone[name].append(took)
    print(f"\n{'one visitor, 2,000 requests each':36}{'median':>10}{'95 %':>10}{'99 %':>10}")
    for name, times in alone.items():
        print(f"{name:36}{middle(times):7.2f} ms{middle(times, .95):7.2f} ms{middle(times, .99):7.2f} ms")
    print(f"{'ADDED BY FEARLESS24':36}{middle(alone['protected']) - middle(alone['direct']):7.2f} ms")
    print(f"\n{'20 visitors without a pause':36}{'per second':>10}{'median':>10}{'95 %':>10}")
    for name, port in ways.items():
        rounds = [await crowd(port, 20, 4) for _ in range(3)]
        rate, times = statistics.median(r[0] for r in rounds), [t for r in rounds for t in r[1]]
        print(f"{name:36}{rate:10.0f}{middle(times):7.1f} ms{middle(times, .95):7.1f} ms")
    # One visitor sends heavy texts, while others only want to read a page.
    heavy, others, reader = b'{"q": "' + b"a' or <" * 140_000 + b'"}', [], Visitor(GATE, 2)

    async def send():
        sender = Visitor(GATE, 77)
        return [await sender.visit(0, heavy) for _ in range(6)]

    sending = asyncio.create_task(send())
    while not sending.done():
        others.append(await reader.visit(len(others)))
    print(f"\nWhile six texts of 1 MB are checked ({middle(await sending):.0f} ms each), {len(others)} other requests: median {middle(others):.1f} ms, worst {max(others):.0f} ms")


if __name__ == "__main__":
    if sys.argv[1:] == ["site"]:
        asyncio.run(site())
        raise SystemExit
    os.chdir(ROOT)
    sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
    from test_end_to_end import Running

    target = subprocess.Popen([sys.executable, __file__, "site"])
    system = Running(Path(tempfile.mkdtemp(prefix="speed")), gateway=GATE, console=CONSOLE, PROTECT_URL=f"http://127.0.0.1:{SITE}", START_MODE="protect", REQUESTS_PER_MINUTE="0")
    try:
        system.until(lambda state: True, 60, "start-up")
        asyncio.run(measure())
        status = system.state()["status"]
        print(f"The checks alone, as the console shows them: {status['overhead_ms']} ms. Own errors: {status['problems']['own_errors']}. Events lost: {status['bus']['dropped']}")
    finally:
        system.stop()
        target.terminate()

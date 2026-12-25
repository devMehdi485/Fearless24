"""Live connections (WebSockets): chats, prices, games. They start as a request and stay open for hours.

The first request is checked like any other. From then on every message of the visitor is read in full, checked like a
form that was sent, and only then handed to the site. The site's own messages pass as they come. An attack ends the
connection. Compression is switched off for the visitor's messages, because what is compressed cannot be read.
"""
import asyncio
import json
import logging
import ssl
import time
import uuid
from urllib.parse import unquote, urlsplit

import certifi
import h11
from starlette.requests import Request

from . import config
from .capture import browser_fingerprint, redact, sent_from, session_token, short_hash, tracked_address, visitor_address
from .gateway import Unchecked

log = logging.getLogger("fearless.websocket")
TEXT, BINARY, CLOSE = 1, 2, 8
PIECE = 65_536
HEAD = 65_536  # an answer whose headers are longer than this is no answer
OWN = {"sec-websocket-extensions", "connection", "upgrade", "content-length"}


class Broken(Exception):
    """The visitor does not speak the protocol, or goes over a limit. The number tells the browser why."""

    def __init__(self, code):
        self.code = code


def unmask(data, key):
    if not data:
        return data
    long = (key * (len(data) // 4 + 1))[:len(data)]
    return (int.from_bytes(data, "big") ^ int.from_bytes(long, "big")).to_bytes(len(data), "big")


def frame(opcode, data=b""):
    """A short message of our own to one side."""
    return bytes((0x80 | opcode, len(data))) + data


def closing(code, words=""):
    return frame(CLOSE, code.to_bytes(2, "big") + words.encode()[:120])


async def read_frame(reader):
    """One frame of a visitor: what it is, whether it is the last piece, its text, and its bytes as they came."""
    head = await reader.readexactly(2)
    opcode, last, length = head[0] & 15, bool(head[0] & 128), head[1] & 127
    if head[0] & 0x70 or not head[1] & 128 or opcode not in (0, 1, 2, 8, 9, 10):
        raise Broken(1002)  # compressed although we did not offer it, or not masked as every browser does
    if length > 125:
        more = await reader.readexactly(2 if length == 126 else 8)
        head, length = head + more, int.from_bytes(more, "big")
    if opcode >= 8 and (length > 125 or not last):
        raise Broken(1002)
    if length > config.MAX_MESSAGE:
        raise Broken(1009)
    key = await reader.readexactly(4)
    data = await reader.readexactly(length)
    return opcode, last, unmask(data, key), head + key + data


def protocol(gateway):
    """The class uvicorn hands a connection to when a browser asks to keep it open."""

    class LiveConnection(asyncio.Protocol):
        def __init__(self, config, server_state, app_state):
            self.state, self.loop, self.task, self.ready = server_state, asyncio.get_running_loop(), None, asyncio.Event()

        def connection_made(self, transport):
            self.transport, self.reader = transport, asyncio.StreamReader(limit=PIECE)
            self.reader.set_transport(transport)
            self.ready.set()
            self.state.connections.add(self)
            self.task = self.loop.create_task(self.serve())
            self.state.tasks.add(self.task)
            self.task.add_done_callback(self.over)

        def over(self, task):
            gateway.leave(self.transport)
            self.state.tasks.discard(task)
            self.state.connections.discard(self)
            if not task.cancelled() and task.exception():
                log.error("A live connection ended with an error", exc_info=task.exception())
            self.transport.close()

        def data_received(self, data):
            self.reader.feed_data(data)

        def eof_received(self):
            self.reader.feed_eof()

        def connection_lost(self, error):
            self.reader.feed_eof()
            self.ready.set()
            if self.task:
                self.task.cancel()

        def pause_writing(self):
            self.ready.clear()

        def resume_writing(self):
            self.ready.set()

        def shutdown(self):
            """Fearless24 or this version is going. The browser hears so and connects again."""
            if not self.transport.is_closing():
                self.transport.write(closing(1001))
            self.task.cancel()

        def retire(self, within=0):
            self.shutdown()

        async def write(self, data):
            self.transport.write(data)
            await self.ready.wait()

        async def refuse(self, status, reason):
            await self.write(f"HTTP/1.1 {status} {reason}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n".encode())

        async def serve(self):
            await Live(gateway, self).run()

    return LiveConnection


class Live:
    """One visitor, the site, and what is said between them."""

    def __init__(self, gateway, visitor):
        self.gateway, self.visitor = gateway, visitor
        self.minute, self.count = 0, 0

    async def _question(self):
        """The request that opens the connection, in the form the rest of the gate knows."""
        reader, conn = self.visitor.reader, h11.Connection(h11.SERVER, max_incomplete_event_size=2 * HEAD)
        conn.receive_data(await _head(reader))
        event = conn.next_event()
        path, _, query = event.target.partition(b"?")
        peer = self.visitor.transport.get_extra_info("peername")
        return Request({"type": "http", "method": "GET", "path": unquote(path.decode("ascii")), "raw_path": path, "query_string": query, "headers": [(name.lower(), value) for name, value in event.headers],
                        "client": tuple(peer[:2]) if peer else None, "scheme": "https" if self.visitor.transport.get_extra_info("sslcontext") else "http", "server": None})

    async def run(self):
        gate, request = self.gateway, await self._question()
        self.address = visitor_address(request)
        self.ip, self.client = tracked_address(self.address), browser_fingerprint(request)
        if gate._flooding(self.ip):
            gate.problems["flooding"] += 1
            return await self.visitor.refuse(429, "Too Many Requests")
        self.token = session_token(request)
        self.session = short_hash(self.token)
        kind, self.website = sent_from(request)  # another website can open a connection in the name of whoever is looking at it
        self.origin = "elsewhere" if kind == "elsewhere" and self.website else "self"
        started = time.perf_counter()
        try:
            self.opening, signals, match, certain = await gate._look(request, b"", self.token)
        except Unchecked:
            return await self.visitor.refuse(503, "Service Unavailable")
        overhead = time.perf_counter() - started
        held = not gate.policy.observing and gate.quarantine.holds(self.ip, self.client, self.session)
        stop = held or certain and not gate.policy.observing
        self.note(self.opening, signals, match, certain, stop, 403 if stop else 101, overhead)
        if stop:
            return await self.visitor.refuse(403, "Forbidden")
        done = gate.live.busy()
        try:
            await self.connect(request)
        finally:
            done()

    def note(self, captured, signals, match, certain, stop, status, overhead, size=0):
        """Writes a request or a message into the same stream as everything else."""
        gate = self.gateway
        observing = gate.policy.observing
        diverted = stop and certain and gate._isolate(self.ip, self.client, self.session, self.token, signals, captured, {"verdict": "unclear"}, self.origin)
        stored, signals = redact(captured, signals)
        gate.bus.publish({
            "id": uuid.uuid4().hex[:12], "at": time.time(), "ip": self.ip, "client": self.client, "session": self.session, "request": stored, "status": status, "size": size,
            "route": "decoy" if stop else "app", "diverted": diverted, "would_stop": certain and observing, "score": signals[0].score if signals else 0, "signals": [signal.as_dict() for signal in signals[:6]],
            "memory": match, "overhead_ms": round(overhead * 1000, 2), "failed_sign_in": False, "proof": None, "origin": self.origin, "website": self.website})

    async def connect(self, request):
        gate, target = self.gateway, urlsplit(self.gateway.live.url)
        secure = target.scheme == "https"
        try:
            async with asyncio.timeout(10):
                reader, writer = await asyncio.open_connection(target.hostname, target.port or (443 if secure else 80), limit=PIECE,
                                                               **({"ssl": ssl.create_default_context(cafile=certifi.where()), "server_hostname": target.hostname} if secure else {}))
        except (OSError, TimeoutError, ssl.SSLError):
            gate.site_up = False
            gate.problems["unreachable"] += 1
            return await self.visitor.refuse(502, "Bad Gateway")
        try:
            headers = [(name.encode(), value) for name, value in gate._headers(request, self.address, True) if name not in OWN]
            if b"host" not in {name for name, _ in headers}:
                headers.append((b"host", target.netloc.encode()))
            query = request.scope["query_string"]
            writer.write(b"GET " + request.scope["raw_path"] + (b"?" + query if query else b"") + b" HTTP/1.1\r\n" + b"".join(name + b": " + value + b"\r\n" for name, value in headers)
                         + b"connection: Upgrade\r\nupgrade: websocket\r\n\r\n")
            await writer.drain()
            async with asyncio.timeout(config.SITE_TIMEOUT):
                head = await _head(reader)
            answer = h11.Connection(h11.CLIENT, max_incomplete_event_size=2 * HEAD)
            answer.send(h11.Request(method="GET", target=b"/", headers=[(b"host", b"x"), (b"connection", b"upgrade"), (b"upgrade", b"websocket")]))
            answer.send(h11.EndOfMessage())
            answer.receive_data(head)
            event = answer.next_event()
            gate.site_up = True
            agreed = event.status_code == 101
            kept = [(name, gate._own_address(name, value)) for name, value in event.headers if name not in (b"server", b"date", b"connection", b"upgrade", b"content-length", b"transfer-encoding")]
            if agreed and b"sec-websocket-extensions" in {name for name, _ in kept}:
                raise h11.RemoteProtocolError("The site compresses although nobody offered it")
            kept += [(b"connection", b"Upgrade"), (b"upgrade", b"websocket")] if agreed else [(b"connection", b"close"), (b"content-length", b"0")]
            await self.visitor.write(f"HTTP/1.1 {event.status_code} ".encode() + bytes(event.reason or b"-") + b"\r\n" + b"".join(name + b": " + value + b"\r\n" for name, value in kept) + b"\r\n")
            if agreed:
                await self.talk(reader, writer)
        except (h11.RemoteProtocolError, OSError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as error:
            log.warning("A live connection to the site failed: %s", type(error).__name__)
        finally:
            writer.close()

    async def talk(self, reader, writer):
        there, back = asyncio.create_task(self.listen(writer)), asyncio.create_task(self.answer(reader))
        try:
            await asyncio.wait({there, back}, return_when=asyncio.FIRST_COMPLETED)
            if there.done() and isinstance(there.exception(), Broken):
                await self.visitor.write(closing(there.exception().code))
                writer.write(self.masked_close(there.exception().code))
            elif there.done() and there.exception() is None:  # the visitor said goodbye. The site may answer that
                await asyncio.wait({back}, timeout=2)
            elif there.done() and not isinstance(there.exception(), (asyncio.IncompleteReadError, ConnectionError)):
                raise there.exception()
        finally:
            for task in (there, back):
                task.cancel()
            await asyncio.gather(there, back, return_exceptions=True)

    @staticmethod
    def masked_close(code):
        data = code.to_bytes(2, "big")
        return bytes((0x88, 0x82)) + b"\0\0\0\0" + data

    async def answer(self, reader):
        while piece := await reader.read(PIECE):
            await self.visitor.write(piece)

    async def listen(self, writer):
        """Holds back each message of the visitor until it is complete and checked."""
        kind, text, raw, size = 0, [], [], 0
        while True:
            opcode, last, data, came = await read_frame(self.visitor.reader)
            if opcode >= 8:  # a sign of life or a goodbye, which may come between the pieces of a message
                writer.write(came)
                await writer.drain()
                if opcode == CLOSE:
                    return
                continue
            if bool(opcode) == bool(kind):
                raise Broken(1002)
            kind = kind or opcode
            text.append(data)
            raw.append(came)
            size += len(data)
            if size > config.INSPECT_BYTES:
                if kind == TEXT or size > config.MAX_MESSAGE:
                    raise Broken(1009)  # text must be checked to the end. A file is checked at its start
            if not last:
                continue
            self.slow_down()
            await self.check(kind, b"".join(text))
            for piece in raw:
                writer.write(piece)
            await writer.drain()
            kind, text, raw, size = 0, [], [], 0

    def slow_down(self):
        minute = int(time.time() // 60)
        if minute != self.minute:
            self.minute, self.count = minute, 0
        self.count += 1
        if 0 < config.MESSAGES_PER_MINUTE < self.count:
            self.gateway.problems["flooding"] += 1
            raise Broken(1008)

    async def check(self, kind, data):
        gate, started = self.gateway, time.perf_counter()
        if not gate.policy.observing and gate.quarantine.holds(self.ip, self.client, self.session):  # locked out meanwhile, somewhere else on the site
            raise Broken(1008)
        try:
            words = data[:config.INSPECT_BYTES].decode("utf-8", errors="replace" if kind == BINARY else "strict")
        except UnicodeDecodeError:
            raise Broken(1007) from None
        if kind == BINARY and words.count("\ufffd") > len(words) // 20:
            return  # a picture or numbers, nothing a person wrote
        try:
            said = json.loads(words)
        except (ValueError, RecursionError):
            said = words
        captured = {key: value for key, value in self.opening.items() if key not in ("query", "cookies", "others")}
        captured |= {"method": "WS", "query": {}, "cookies": {}, "others": {}, "json": said if isinstance(said, (dict, list)) else {"message": words}}
        try:
            signals, match, certain = gate.judge(captured, self.token) if len(data) < 32_000 else await asyncio.to_thread(gate.judge, captured, self.token)
        except Exception:
            log.exception("A message could not be checked and passed unchecked")
            gate.problems["own_errors"] += 1
            if config.FAIL_CLOSED and not gate.policy.observing:
                raise Broken(1011) from None
            return
        stop = certain and not gate.policy.observing
        if stop or signals and signals[0].score >= config.REVIEW_AT:
            self.note(captured, signals, match, certain, stop, 403 if stop else 200, time.perf_counter() - started, len(data))
        if stop:
            raise Broken(1008)


async def _head(reader):
    """Everything up to the empty line, and nothing after it."""
    lines, size = [], 0
    while True:
        line = await reader.readline()
        size += len(line)
        if not line or size > HEAD:
            raise h11.RemoteProtocolError("No complete answer")
        lines.append(line)
        if line in (b"\r\n", b"\n"):
            return b"".join(lines)

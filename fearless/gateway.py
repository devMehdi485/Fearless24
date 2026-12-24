"""Layer 1: the sensor and interception proxy every visitor goes through.

Per request, in order:
  1. quarantined visitor?                 -> decoy
  2. signatures, immune memory, bait      -> decoy when certain (about a millisecond, no model)
  3. otherwise the real app answers
  4. behaviour over the last minute       -> the answer is replaced by the decoy's when certain
  5. a copy goes to the agents through the event bus, after the fact
"""
import hashlib
import json
import logging
import statistics
import time
import uuid
from collections import deque

import httpx
from starlette.applications import Starlette
from starlette.responses import Response
from starlette.routing import Route

from . import config
from .detect import Behaviour, Signal, inspect, values_of

log = logging.getLogger("fearless.gateway")
METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "transfer-encoding",
              "upgrade", "host", "content-length", "x-forwarded-for", "accept-encoding"}
MAX_BODY = 1_000_000
SECRET_FIELDS = {"password", "passwd", "secret", "token", "card_number", "cvv"}


def short_hash(value):
    return hashlib.sha256(value.encode()).hexdigest()[:12] if value else ""


class Quarantine:
    """Who is being served by the decoy. Matches address plus browser, or session, so neighbours
    behind the same address are not caught along with an attacker."""

    def __init__(self):
        self.until = {}

    def add(self, ip, client, session=""):
        expires = time.time() + config.QUARANTINE_SECONDS
        self.until[f"{ip}|{client}"] = expires
        if session:
            self.until["session:" + session] = expires

    def holds(self, ip, client, session=""):
        now = time.time()
        for key in (f"{ip}|{client}", "session:" + session if session else ""):
            if key and self.until.get(key, 0) > now:
                return True
        return False

    def release(self, ip):
        for key in [key for key in self.until if key.startswith(ip + "|")]:
            del self.until[key]

    def active(self):
        now = time.time()
        self.until = {key: expires for key, expires in self.until.items() if expires > now}
        return sorted({key.split("|")[0] for key in self.until if not key.startswith("session:")})


class Gateway:
    def __init__(self, live, honeypot, memory, bus):
        self.live, self.honeypot, self.memory, self.bus = live, honeypot, memory, bus
        self.quarantine = Quarantine()
        self.behaviour = Behaviour()
        self.overhead = deque(maxlen=1000)  # milliseconds added to requests that reached the real app
        # Fresh connections: the app drops a connection after an unhandled error, and reusing it would fail.
        self.http = httpx.AsyncClient(trust_env=False, timeout=30, limits=httpx.Limits(max_keepalive_connections=0))
        self.app = Starlette(routes=[Route("/{path:path}", self.handle, methods=METHODS)])

    # --- reading the request ---------------------------------------------------------
    @staticmethod
    def visitor_address(request):
        peer = request.client.host if request.client else "unknown"
        claimed = request.headers.get("x-forwarded-for", "")
        if claimed and peer in config.TRUSTED_PROXIES:
            return claimed.split(",")[-1].strip()[:45] or peer
        return peer

    @staticmethod
    def browser_fingerprint(request):
        names = [name for name in request.headers.keys() if name in ("accept", "accept-language", "user-agent", "sec-ch-ua", "dnt")]
        return short_hash("|".join(f"{name}={request.headers[name]}" for name in names))

    @staticmethod
    def capture(request, body, token):
        query = {}
        for name, value in request.query_params.multi_items():
            if name in query:  # keep hidden duplicates visible: ?q=ok&q=<payload>
                query[f"{name}#{len(query)}"] = query[name]
            query[name] = value
        captured = {
            "method": request.method, "path": request.url.path, "query": query, "authenticated": bool(token),
            "headers": {name: request.headers[name][:500] for name in ("user-agent", "referer", "content-type") if name in request.headers},
        }
        if body:
            text = body.decode("utf-8", errors="replace")
            try:
                captured["json"] = json.loads(text)
            except ValueError:
                captured["text"] = text[:8000]
        return captured

    @staticmethod
    def redact(captured, signals):
        """Passwords and tokens never enter the logs, unless the field itself carries the attack."""
        evidence = {signal.name for signal in signals if signal.where == "json"}
        body = captured.get("json")
        if isinstance(body, dict):
            captured = {**captured, "json": {
                key: "[redacted]" if key.lower() in SECRET_FIELDS and key not in evidence else value for key, value in body.items()}}
        return captured

    # --- deciding --------------------------------------------------------------------
    def judge(self, captured, token):
        """Signature, memory and bait evidence. Runs before the app sees the request."""
        signals = inspect(captured)
        bait = self.honeypot.bait_in((value for _, _, value in values_of(captured)), token)
        if bait:
            signals.insert(0, Signal("honeytoken", 99, f"used a {bait[0]}", "json", "", bait[1][:200]))
        match = None
        if signals and signals[0].score >= config.REVIEW_AT:
            match = self.memory.recognise(signals[0])
        certain = bool(signals) and (signals[0].score >= config.TRAP_AT or match is not None)
        return signals, match, certain

    async def handle(self, request):
        body = await request.body()
        if len(body) > MAX_BODY:
            return Response("Request too large", 413)
        started = time.perf_counter()
        ip, client = self.visitor_address(request), self.browser_fingerprint(request)
        token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        session = short_hash(token)
        captured = self.capture(request, body, token)
        signals, match, certain = self.judge(captured, token)
        held = self.quarantine.holds(ip, client, session)
        diverted = certain and not held
        if diverted:
            self._isolate(ip, client, session, token)
        overhead = time.perf_counter() - started

        if held or certain:
            route = "decoy"
            response, engine = await self._decoy(request, body, captured)
        else:
            route, engine = "app", ""
            response = await self._forward(self.live.url, request, body, ip)
            checked = time.perf_counter()
            behaviour = self.behaviour.observe(f"{ip}|{client}", captured, response.status_code, len(response.body))
            signals = sorted([*signals, *behaviour], key=lambda signal: -signal.score)
            overhead += time.perf_counter() - checked
            if behaviour and behaviour[0].score >= config.TRAP_AT:
                # The real answer is discarded here, so this one never leaves the building.
                self._isolate(ip, client, session, token)
                route, diverted = "decoy", True
                response, engine = await self._decoy(request, body, captured)
            else:
                self.overhead.append(overhead * 1000)

        event = {
            "id": uuid.uuid4().hex[:12], "at": time.time(), "ip": ip, "client": client, "session": session,
            "request": self.redact(captured, signals), "status": response.status_code, "size": len(response.body), "route": route,
            "diverted": diverted, "score": signals[0].score if signals else 0,
            "signals": [signal.as_dict() for signal in signals[:6]], "memory": match, "overhead_ms": round(overhead * 1000, 2),
        }
        if route == "decoy":
            self.honeypot.record(event, engine)
        self.bus.publish(event)
        return response

    def _isolate(self, ip, client, session, token):
        self.quarantine.add(ip, client, session)
        self.honeypot.adopt_session(token)

    # --- answering -------------------------------------------------------------------
    async def _forward(self, base, request, body, ip):
        path = request.scope.get("raw_path", request.url.path.encode()).decode("ascii", errors="replace").split("?")[0]
        url = base + path + (f"?{request.url.query}" if request.url.query else "")
        headers = [(name, value) for name, value in request.headers.items() if name not in HOP_BY_HOP]
        try:
            reply = await self.http.request(request.method, url, content=body, headers=[*headers, ("x-forwarded-for", ip)])
        except httpx.HTTPError as error:
            log.warning("The app did not answer: %s", type(error).__name__)
            return Response("Bad gateway", 502)
        response = Response(reply.content, reply.status_code)
        response.raw_headers = [
            (name.lower(), value) for name, value in reply.headers.raw
            if name.lower() not in (b"transfer-encoding", b"connection", b"content-encoding", b"server", b"date")
        ]
        return response

    async def _decoy(self, request, body, captured):
        page = await self.honeypot.page(request.method, captured["path"])
        if page:
            return Response(page["body"], page["status"], media_type=page["content_type"]), page["engine"]
        # The address is not passed on: the decoy has no use for it.
        response = await self._forward(self.honeypot.url, request, body, "127.0.0.1")
        if captured["path"] == "/api/login" and response.status_code == 200:
            try:
                self.honeypot.plant(json.loads(response.body)["token"], "decoy session token")
            except (ValueError, KeyError):
                pass
        return response, "decoy shop"

    def median_overhead(self):
        return round(statistics.median(self.overhead), 2) if self.overhead else 0.0

    async def close(self):
        await self.http.aclose()

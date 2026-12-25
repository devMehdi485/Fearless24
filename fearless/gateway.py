"""Layer 1: the sensor and interception proxy every visitor goes through.

Per request, in order:
  1. quarantined visitor?                         -> decoy
  2. signatures, approved rules, memory, bait     -> about a millisecond, no model
  3. certain? Then proof.py plays the request in the sandbox. Proven: the visitor moves to the decoy.
     Harmless there: the real site answers after all. No verdict: this one request goes to the decoy.
  4. otherwise the real site answers. What the answer carries out (leaks.py) and the last minute are looked at before
     the visitor gets it. What is certain now is proven the same way
  5. a copy goes to the agents through the event bus, after the fact

A site whose code cannot be run here has no sandbox. There a request that is certainly an attack is refused, and a
visitor is only locked out for what no customer does, see _isolate.

Anybody can make an honest visitor's browser send an attack: with a link, or with a picture on another website. Such a
request is refused like any other, but its sender is not moved anywhere, and never gets an answer with the script in it.

In observe mode every visitor reaches the real site, and the event says what would have been stopped.
"""
import asyncio
import gzip
import json
import logging
import statistics
import time
import uuid
import zlib
from collections import defaultdict, deque
from http.cookiejar import CookieJar, DefaultCookiePolicy

import anyio
import httpx
from starlette.applications import Starlette
from starlette.requests import ClientDisconnect
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from . import config
from .capture import browser_fingerprint, capture, redact, route_shape, sent_from, session_token, short_hash, tracked_address, trusted, unknown_proxy, visitor_address
from .detect import Behaviour, Signal, inspect, sign_in, values_of
from .leaks import Leaks
from .proof import TOO_LATE

log = logging.getLogger("fearless.gateway")
METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
NOT_PASSED_ON = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade",
                 "host", "content-length", "accept-encoding", "forwarded", "x-real-ip", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto"}
# What only the servers in front of a site may say. A visitor who sends it wants to be somebody else, or somewhere else:
# the page behind the login, the internal network, the administrator. Frameworks have fallen for each of these.
ONLY_OURS = {"x-original-url", "x-rewrite-url", "x-original-uri", "x-middleware-subrequest", "x-forwarded-server", "x-forwarded-user", "x-forwarded-email", "x-forwarded-groups", "x-forwarded-preferred-username",
             "x-forwarded-access-token", "x-remote-user", "remote-user", "x-authenticated-user", "x-auth-request-user", "x-auth-request-email", "x-auth-request-groups", "x-webauth-user", "x-ssl-client-verify", "x-ssl-client-s-dn", "x-client-cert", "proxy"}
ADDRESSES = {"true-client-ip", "cf-connecting-ip", "x-client-ip", "x-cluster-client-ip", "x-originating-ip", "x-remote-ip", "x-remote-addr", "client-ip", "fastly-client-ip"}  # these are told the truth
NOT_RETURNED = (b"transfer-encoding", b"connection", b"keep-alive", b"server", b"date")
BUFFERED = 1_000_000  # answers up to this size are held back until the behaviour checks are done
SLOW_CHECK = 32_000  # bytes from which the checks run beside the event loop, so other visitors do not wait
STRIKES = 600  # seconds in which attacks on different spots of a real site add up
SPOTS = 3  # that many different ones lock their sender out. Somebody who writes about attacks does so in one field

BLOCK_PAGE = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Request refused</title>
<body style="font:16px/1.5 system-ui;max-width:34rem;margin:15vh auto;padding:0 1rem"><h1 style="font-size:1.4rem">This request was refused</h1>
<p>The site's protection stopped it. If you did nothing unusual, please contact the site and mention this reference:</p><p><b>{reference}</b></p>"""


class TooLarge(Exception):
    pass


class Unchecked(Exception):
    """A defect in here kept a request from being checked, and the owner wants nothing to pass unchecked."""


async def _in_time(stream):
    """The pieces of an upload, as long as they keep coming. Somebody who sends one byte an hour is not uploading."""
    while True:
        try:
            chunk = await asyncio.wait_for(anext(stream), config.BODY_SECONDS)
        except StopAsyncIteration:
            return
        except asyncio.TimeoutError:
            raise ClientDisconnect from None
        yield chunk


class Quarantine:
    """Who is being served by the decoy. Matches address plus browser, or session, so neighbours
    behind the same address are not caught along with an attacker. Survives a restart."""

    def __init__(self, store=None):
        self.store = store
        self.until = dict(store.db.execute("SELECT visitor, until FROM quarantine")) if store else {}

    def add(self, ip, client, session=""):
        expires = time.time() + config.QUARANTINE_SECONDS
        keys = [f"{ip}|{client}", *(["session:" + session] if session else [])]
        self.until.update(dict.fromkeys(keys, expires))
        if self.store:
            with self.store.db:
                self.store.db.executemany("INSERT OR REPLACE INTO quarantine VALUES (?, ?)", [(key, expires) for key in keys])

    def holds(self, ip, client, session=""):
        now = time.time()
        for key in (f"{ip}|{client}", "session:" + session if session else ""):
            if key and self.until.get(key, 0) > now:
                return True
        return False

    def release(self, ip, sessions=()):
        keys = [key for key in self.until if key.startswith(ip + "|") or key.removeprefix("session:") in sessions]
        for key in keys:
            del self.until[key]
        if self.store:
            with self.store.db:
                self.store.db.executemany("DELETE FROM quarantine WHERE visitor = ?", [(key,) for key in keys])
        return len(keys)

    def active(self):
        now = time.time()
        self.until = {key: expires for key, expires in self.until.items() if expires > now}
        return sorted({key.split("|")[0] for key in self.until if not key.startswith("session:")})


class Gateway:
    def __init__(self, live, honeypot, memory, bus, policy, prover=None):
        self.live, self.honeypot, self.memory, self.bus, self.policy = live, honeypot, memory, bus, policy
        self.prover = prover  # judges requests in the sandbox, where the site's code can be run
        self.held_back = deque(maxlen=200)  # milliseconds that requests waited for a verdict
        self.quarantine = Quarantine(policy.store)
        self.behaviour = Behaviour(odd=config.ODD, usual=lambda kind, route: policy.habits.usual(kind, route), learn=policy.learn)
        self.leaks = Leaks(short_hash)
        self.overhead = deque(maxlen=1000)  # milliseconds added to requests that reached the real site
        self.strikes = {}  # visitor -> {spot of the site: when an attack on it was stopped}
        self.minute, self.count = 0, defaultdict(int)  # requests per address in the current minute
        self.problems = {"unreachable": 0, "own_errors": 0, "flooding": 0, "unknown_proxy": ""}
        self.site_up = True
        self.open, self.inside = defaultdict(int), {}  # connections per address, and the address of each connection
        self.checking = asyncio.Semaphore(1)  # long requests wait for each other, so that nobody else waits for them
        # The visitors' cookies are theirs. A client that remembered them would sign everybody in as the last visitor.
        no_cookies = CookieJar(DefaultCookiePolicy(allowed_domains=[]))
        # The demo shop drops a connection after an unhandled error, and reusing it would fail.
        limits = httpx.Limits(max_connections=500, max_keepalive_connections=100 if live.remote else 0, keepalive_expiry=15)
        self.http = httpx.AsyncClient(trust_env=False, timeout=httpx.Timeout(config.SITE_TIMEOUT, connect=10, pool=10), limits=limits, cookies=no_cookies)
        for name in ("user-agent", "accept"):  # what a visitor leaves out stays out
            del self.http.headers[name]
        self.app = Starlette(routes=[Route("/{path:path}", self.handle, methods=METHODS)])

    # --- open connections --------------------------------------------------------------
    def enter(self, transport):
        """Counts a connection in, unless its address has too many already."""
        peer = (transport.get_extra_info("peername") or ("",))[0]
        if 0 < config.CONNECTIONS_PER_ADDRESS <= self.open[peer] and not trusted(peer):
            self.problems["flooding"] += 1
            return False
        self.open[peer] += 1
        self.inside[transport] = peer
        return True

    def leave(self, transport):
        peer = self.inside.pop(transport, None)
        if peer is not None:
            self.open[peer] -= 1
            if not self.open[peer]:
                del self.open[peer]

    # --- reading the request ---------------------------------------------------------
    async def _read(self, request):
        """Returns the body as far as it is checked, and the rest as a stream when there is more."""
        announced = request.headers.get("content-length", "0")
        if announced.isdigit() and int(announced) > config.MAX_UPLOAD:
            raise TooLarge
        chunks, size, stream = [], 0, _in_time(request.stream())
        async for chunk in stream:
            chunks.append(chunk)
            size += len(chunk)
            if size > config.INSPECT_BYTES:
                return b"".join(chunks), stream
        return b"".join(chunks), None

    async def _look(self, request, body, token):
        """The request as the checks see it, and their judgement."""
        def work():
            captured = capture(request, body, token)
            return captured, *self.judge(captured, token)

        try:
            if len(body) < SLOW_CHECK:
                return work()
            async with self.checking:
                return await asyncio.to_thread(work)
        except Exception:  # a defect in the checks must not take the protected site down
            log.exception("A request could not be checked and passed unchecked")
            self.problems["own_errors"] += 1
            if config.FAIL_CLOSED and not self.policy.observing:
                raise Unchecked from None
            return {"method": request.method, "path": request.url.path, "query": {}, "authenticated": bool(token), "headers": {}}, [], None, False

    # --- deciding --------------------------------------------------------------------
    def judge(self, captured, token):
        """Signature, rule, memory and bait evidence. Runs before the site sees the request."""
        signals = self.policy.heed(captured, inspect(captured))
        rule = self.policy.broken(captured, signals)
        if rule:
            signals.insert(0, rule)
        bait = self.honeypot.bait_in((value for _, _, value in values_of(captured)), token)
        if bait:
            signals.insert(0, Signal("honeytoken", 99, f"used a {bait[0]}", "header" if bait[1] == "session token" else "json", "", bait[1][:200]))
        match = None
        if signals and signals[0].score >= config.REVIEW_AT:
            match = self.memory.recognise(signals[0])
        certain = bool(signals) and (signals[0].score >= config.TRAP_AT or match is not None)
        return signals, match, certain

    def _flooding(self, ip):
        minute = int(time.time() // 60)
        if minute != self.minute:
            self.minute, self.count = minute, defaultdict(int)
        self.count[ip] += 1
        return 0 < config.REQUESTS_PER_MINUTE < self.count[ip]

    def _too_many(self, captured, visitor):
        """Whether an approved limit is already used up before the site is asked: only for sign-ins."""
        account = sign_in(captured)
        rule = self.policy.limit("brute_force", captured) if account is not None else None
        if not rule:
            return None
        by_visitor, on_account = self.behaviour.failures(visitor, account)
        # An account gets more than a visitor: otherwise anybody could lock its owner out with a few wrong guesses.
        return rule if by_visitor >= rule["most"] or on_account >= 4 * rule["most"] else None

    def _over_limit(self, captured):
        for kind, measure, unit in (("idor", "records", 1), ("exfiltration", "kilobytes", 1000)):
            rule = self.policy.limit(kind, captured) if measure in self.behaviour.latest else None
            if rule and self.behaviour.latest[measure] > rule["most"] * unit:
                return rule
        return None

    async def handle(self, request):
        address = visitor_address(request)
        ip, client = tracked_address(address), browser_fingerprint(request)
        if unknown_proxy(request):
            self.problems["unknown_proxy"] = request.client.host
        if self._flooding(ip):
            self.problems["flooding"] += 1
            return Response("Too many requests", 429, {"retry-after": "60"})
        try:
            body, rest = await self._read(request)
        except TooLarge:
            return Response("Request too large", 413)
        except ClientDisconnect:
            return Response(status_code=408, headers={"connection": "close"})
        started = time.perf_counter()
        reference, observing, (origin, website) = uuid.uuid4().hex[:12], self.policy.observing, sent_from(request)
        # What another website makes a browser do is counted apart, so that it adds nothing to what its owner does here.
        visitor = f"{ip}|{client}" + ("|elsewhere" if origin == "elsewhere" else "")
        token = session_token(request)
        session = short_hash(token)
        try:
            captured, signals, match, certain = await self._look(request, body, token)
        except Unchecked:
            return Response("The protection of this site has a problem. Please try again later.", 503, {"retry-after": "60"})
        if rest is not None and not ("files" in captured or "binary" in captured):
            return Response("Request too large", 413)  # a file may pass half checked, a form or JSON may not
        held = not observing and self.quarantine.holds(ip, client, session)
        overhead, answer, engine, proof = time.perf_counter() - started, {}, "", None
        if self.prover and not held and not observing and (certain or signals and (signals[0].score >= config.INVESTIGATE_AT or self.prover.may_harm(captured, signals))):
            proof, signals, certain = await self._prove(captured, signals, token, certain)
        stop, diverted = held or (certain and not observing), False
        limited = None if stop or observing else self._too_many(captured, visitor)

        if stop:
            route = "decoy"
            diverted = certain and not held and self._isolate(ip, client, session, token, signals, captured, proof, origin)
            response, engine, size = await self._decoy(request, body, captured, reference, plain=not held and self._maybe_a_victim(request, signals, origin))
        elif limited:
            route, (response, size) = "limited", self._refuse(limited)
        else:
            route = "app"
            response, size = await self._forward(self.live.url, request, body, address, rest)
            answer = {name: response.headers.get(name, "") for name in ("content-type", "location")}
            checked = time.perf_counter()
            signals = self._after(captured, signals, visitor, response.status_code, size, answer, token, session, getattr(response, "page", b""))
            overhead += time.perf_counter() - checked
            taken = self.prover and signals and signals[0].score >= config.INVESTIGATE_AT and signals[0].where == "behaviour" and signals[0].attack_type in ("idor", "exfiltration")
            if signals and (signals[0].score >= config.TRAP_AT or taken and not observing) and not certain:
                certain = signals[0].score >= config.TRAP_AT
                if self.prover and not observing:
                    proof, signals, certain = await self._prove(captured, signals, token, certain)
            limited = None if observing else self._over_limit(captured)
            if certain and not observing:
                # The real answer is discarded here, so this one never leaves the building.
                await self._discard(response)
                diverted, route = self._isolate(ip, client, session, token, signals, captured, proof, origin), "decoy"
                response, engine, size = await self._decoy(request, body, captured, reference, plain=self._maybe_a_victim(request, signals, origin))
            elif limited:
                await self._discard(response)
                route, (response, size) = "limited", self._refuse(limited)
            else:
                self.overhead.append(overhead * 1000)
                self._offer(visitor, captured, response, answer)

        stored, signals = redact(captured, signals)
        event = {
            "id": reference, "at": time.time(), "ip": ip, "client": client, "session": session,
            "request": stored, "status": response.status_code, "size": size, "route": route,
            "diverted": diverted, "would_stop": certain and observing, "score": signals[0].score if signals else 0,
            "signals": [signal.as_dict() for signal in signals[:6]], "memory": match, "overhead_ms": round(overhead * 1000, 2),
            "failed_sign_in": bool(self.behaviour.latest.get("failed_sign_in")) and route == "app",
            "proof": proof, "origin": origin, "website": website,
        }
        if route == "decoy":
            self.honeypot.record(event, engine)
        self.bus.publish(event)
        return response

    async def _prove(self, captured, signals, token, certain):
        """Asks the sandbox about anything suspicious. What it finds harmless is no longer held against the visitor."""
        started = time.perf_counter()
        proof = await self.prover.judge(captured, signals, token, dict(self.behaviour.latest))
        self.held_back.append((time.perf_counter() - started) * 1000)
        if proof["verdict"] == "proven":  # no longer a suspicion
            signals[0].score = max(signals[0].score, 95)
        if proof["verdict"] != "inert":
            # A flood must not get through only because the sandbox could not keep up with it.
            return proof, signals, certain or proof["verdict"] == "proven" or proof["how"] == TOO_LATE and signals[0].score >= config.INVESTIGATE_AT
        for signal in signals:
            if signal.attack_type != "prompt_injection":  # harmless for the site, but it may be meant for our own agents
                signal.score = min(signal.score, config.REVIEW_AT - 1)
        return proof, sorted(signals, key=lambda signal: -signal.score), False

    def _offer(self, visitor, captured, response, answer):
        """Notes which records the site offered to this visitor. Compressed pages are read too, long ones are not."""
        kind, body = answer.get("content-type", ""), getattr(response, "page", b"")
        if not captured.get("authenticated") or not ("json" in kind or "html" in kind) or not 0 < len(body) <= 200_000:
            return
        self.behaviour.offer(visitor, body.decode("utf-8", errors="replace"))

    def _after(self, captured, signals, visitor, status, size, answer, token="", session="", page=b""):
        """Adds what the site's answer and the last minute say about a request that was let through."""
        if status not in (404, 410):  # the page exists here, so asking for it is no probing
            signals = [signal for signal in signals if signal.reason != "probing for sensitive files"]
        try:
            account = sign_in(captured)
            loot = self.leaks.look(captured, token, session, status, answer.get("content-type", ""), page, signing_in=account is not None)
            loot["odd"] = bool(signals) and signals[0].score >= config.REVIEW_AT
            if account and loot["odd"] and loot["names"] and account not in loot["names"]:
                signals = [Signal("sqli", 92, "signed in as somebody else than the name that was typed", signals[0].where, signals[0].name, signals[0].value), *signals]
            behaviour = self.policy.heed(captured, self.behaviour.observe(visitor, captured, status, size, answer, loot))
        except Exception:
            log.exception("The behaviour of a visitor could not be checked")
            self.problems["own_errors"] += 1
            behaviour = []
        return sorted([*signals, *behaviour], key=lambda signal: -signal.score)

    @staticmethod
    def _maybe_a_victim(request, signals, origin):
        """Whether the sender may have been sent here by the attacker. They get a plain refusal: the decoy would hand
        them the attacker's script, under the address of the real site."""
        return origin != "self" or request.method in ("GET", "HEAD") and signals[0].attack_type == "xss"

    def _isolate(self, ip, client, session, token, signals, captured, proof, origin="self"):
        """Moves a visitor to the decoy for a while, once there is proof.

        Where nothing can be replayed, three things count: use of bait, a minute that no person can have typed, and
        attacks on several different spots of the site. Anything less only costs the visitor the one request.
        The same goes for somebody who may have followed a link: only several different attacks speak against them."""
        top = signals[0]
        if origin == "elsewhere" or self.prover and proof["verdict"] != "proven":
            return False
        link = top.where not in ("behaviour", "header", "cookie") and (origin == "link" or captured["method"] == "GET" and top.attack_type == "xss")
        clear = bool(self.prover) or top.score >= 98 and (top.where == "behaviour" or top.attack_type == "honeytoken")
        if link or not clear:
            now, visitor = time.time(), f"{ip}|{client}"
            if len(self.strikes) > 10_000:
                self.strikes = {key: spots for key, spots in self.strikes.items() if max(spots.values()) > now - STRIKES}
            spots = {spot: at for spot, at in self.strikes.get(visitor, {}).items() if at > now - STRIKES}
            spots["" if top.where == "behaviour" else short_hash(top.value) if clear else f"{route_shape(captured['path'])} {top.where} {top.name}"] = now
            self.strikes[visitor] = spots
            if len(spots) < SPOTS:
                return False
        self.quarantine.add(ip, client, session)
        self.honeypot.adopt_session(token)
        return True

    # --- answering -------------------------------------------------------------------
    def _headers(self, request, address, own_site):
        peer_trusted = address != (request.client.host if request.client else "")
        scheme = request.headers.get("x-forwarded-proto") if peer_trusted else None
        headers = [(name, address if name in ADDRESSES else value) for name, value in request.headers.items()
                   if name not in NOT_PASSED_ON and (name not in ONLY_OURS or name in config.PASS_HEADERS)]
        host = request.headers.get("host", "")
        headers += [("x-forwarded-for", address), ("x-forwarded-proto", scheme or request.url.scheme), ("x-forwarded-host", host),
                    ("accept-encoding", "gzip" if "gzip" in request.headers.get("accept-encoding", "") else "identity")]
        if own_site and self.live.remote and config.KEEP_HOST and host:
            headers.append(("host", host))
        return [(name, value.encode("latin-1", errors="replace")) for name, value in headers]  # the same bytes the visitor sent, in any language

    async def _forward(self, base, request, body, address, rest=None):
        """Asks a site and returns its answer and size. Long answers and live streams pass through as they arrive."""
        path = request.scope.get("raw_path", request.url.path.encode()).decode("ascii", errors="replace").split("?")[0]
        url = base + path + (f"?{request.url.query}" if request.url.query else "")
        headers = self._headers(request, address, base == self.live.url)
        content = body
        if rest is not None:
            content = self._upload(body, rest)
            if "content-length" in request.headers:
                headers.append(("content-length", request.headers["content-length"]))
        done = self.live.busy() if base == self.live.url else lambda: None  # an old version stays until its last answer is out
        try:
            question = self.http.build_request(request.method, url, content=content, headers=headers)
            try:
                reply = await self.http.send(question, stream=True)
            except (httpx.RemoteProtocolError, httpx.ReadError, httpx.WriteError):
                if request.method not in ("GET", "HEAD"):  # sending an order twice is worse than an error page
                    raise
                reply = await self.http.send(question, stream=True)  # the site had just closed an idle connection
            chunks, size, stream = [], 0, reply.aiter_raw()
            announced = reply.headers.get("content-length", "")
            live = "event-stream" in reply.headers.get("content-type", "")
            if live:
                question.extensions["timeout"]["read"] = None  # it may be silent for hours
            whole = not live and not (announced.isdigit() and int(announced) > BUFFERED)
            if whole:
                async for chunk in stream:
                    chunks.append(chunk)
                    size += len(chunk)
                    if size > BUFFERED:
                        whole = False
                        break
                else:
                    await reply.aclose()
            if whole:
                done()
        except TooLarge:
            done()
            return Response("Request too large", 413), 0
        except BaseException as error:
            done()
            if not isinstance(error, httpx.HTTPError):
                raise
            log.warning("The site did not answer: %s", type(error).__name__)
            if base == self.live.url:
                self.site_up = False
                self.problems["unreachable"] += 1
            return Response("The site did not answer in time" if isinstance(error, httpx.TimeoutException) else "Bad gateway",
                            504 if isinstance(error, httpx.TimeoutException) else 502), 0
        if base == self.live.url:
            self.site_up = True
        raw = b"".join(chunks)
        response = Response(raw, reply.status_code) if whole else StreamingResponse(self._passing(chunks, stream, reply, done), reply.status_code)
        response.upstream, response.done = reply, done
        response.page = self._unpacked(raw, reply)  # what the visitor really gets to read. Compression would hide nine tenths of it
        response.raw_headers = [(name.lower(), self._own_address(name, value)) for name, value in reply.headers.raw if name.lower() not in NOT_RETURNED]
        if whole and request.method != "HEAD" and not announced and reply.status_code not in (204, 304):
            response.raw_headers.append((b"content-length", str(size).encode()))
        return response, len(response.page) if whole else max(size, int(announced) if announced.isdigit() else 0)

    def _own_address(self, name, value):
        """A site that redirects to its own internal address would lead visitors around the gateway."""
        if name.lower() == b"location" and self.live.remote and value.startswith(self.live.url.encode()):
            return value[len(self.live.url):] or b"/"
        return value

    @staticmethod
    def _unpacked(raw, reply):
        if reply.headers.get("content-encoding", "").lower() != "gzip" or not raw:
            return raw
        try:
            return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw, 50 * BUFFERED)
        except zlib.error:
            return raw

    async def _upload(self, start, rest):
        size = len(start)
        yield start
        async for chunk in rest:
            size += len(chunk)
            if size > config.MAX_UPLOAD:
                raise TooLarge
            yield chunk

    @staticmethod
    async def _passing(chunks, stream, reply, done):
        try:
            for chunk in chunks:
                yield chunk
            async for chunk in stream:
                yield chunk
        finally:
            with anyio.CancelScope(shield=True):  # the visitor may have left
                await reply.aclose()
            done()

    @staticmethod
    async def _discard(response):
        if isinstance(response, StreamingResponse):
            await response.upstream.aclose()
            response.done()

    @staticmethod
    def _refuse(rule):
        rule["hits"] += 1
        return Response("Too many requests. Please try again in a minute.", 429, {"retry-after": "60"}), 0

    async def _decoy(self, request, body, captured, reference, plain=False):
        page = None if plain else await self.honeypot.page(request.method, captured["path"])
        if page:
            return Response(page["body"], page["status"], media_type=page["content_type"]), page["engine"], len(page["body"])
        if plain or not self.honeypot.url:  # a real site has no double, so the request simply ends here
            if "html" in request.headers.get("accept", ""):
                return Response(BLOCK_PAGE.format(reference=reference), 403, media_type="text/html"), "block page", 0
            return JSONResponse({"error": "Request refused", "reference": reference}, 403), "block page", 0
        # The address is not passed on: the decoy has no use for it.
        response, size = await self._forward(self.honeypot.url, request, body, "127.0.0.1")
        if captured["path"] == "/api/login" and response.status_code == 200:
            try:
                raw = response.body
                self.honeypot.plant(json.loads(gzip.decompress(raw) if response.headers.get("content-encoding") == "gzip" else raw)["token"], "decoy session token")
            except (ValueError, KeyError, OSError):
                pass
        return response, "decoy shop", size

    def median_overhead(self):
        return round(statistics.median(self.overhead), 2) if self.overhead else 0.0

    async def close(self):
        await self.http.aclose()

"""Proof before anybody is isolated.

The checks at the gate only suspect. A request they are certain about is played, before it is answered, in a locked
container against a copy of the protected app. Three things can come out:

  proven   it did harm there. The visitor is moved to the decoy.
  inert    the app treated it as ordinary text. The request goes to the real site, whatever it looks like.
  unclear  nothing could be shown in time. This one request is answered by the decoy, and the visitor stays free.

Which fields of the site can do harm at all is measured once, before the first visitor comes. So a customer who writes
about SQL in a review never waits, however many attacks are being judged at that moment.

What one visitor did over a minute is proven by what was measured, and by replaying what they read as a stranger.
"""
import asyncio
import hashlib
import logging
import re
import time
from collections import OrderedDict

from . import config, sandbox, source
from .capture import route_shape
from .detect import skeleton

log = logging.getLogger("fearless.proof")
REPLAYED = {"query", "json", "header"}  # parts of a request the sandbox can rebuild
WAITING = 12  # requests that may wait for a verdict at the same time
REMEMBERED = 5000
DEAF_AFTER = 2  # different texts at one spot after which it counts as out of reach for a kind of attack
MEASURED = {"brute_force", "credential_stuffing"}
TOO_LATE = "no verdict in time"
TRIALS = ("Zq1 '\"<i>..//;`$(", "kv2 <b>'--)&|../")  # texts whose way through the site is followed


def verdict(name, reason, how, seconds=0.0, steps=()):
    return {"verdict": name, "reason": reason, "how": how, "seconds": round(seconds, 2), "log": list(steps)[:12]}


class Prover:
    """Judges requests against the original code: the question is what the request was made for, not whether it still works."""

    def __init__(self, code, ordinary=lambda token: True):
        self.code = code
        self.ordinary = ordinary  # whether this session belongs to an ordinary customer, who may not read everything
        self.known = OrderedDict()  # exact request part -> verdict
        self.weapons = OrderedDict()  # shape of a proven attack at one spot -> reason
        self.deaf = {}  # (spot, kind of attack) -> texts that never got to where this kind does harm
        self.sharp = set()  # (spot, kind of attack) where a visitor's text does get there
        self.running = {}  # the same request twice at once costs one replay
        self.tally = {"proven": 0, "inert": 0, "unclear": 0}

    def forget(self):
        self.known.clear()
        self.weapons.clear()
        self.tally = dict.fromkeys(self.tally, 0)

    def _count(self, result):
        self.tally[result["verdict"]] += 1
        return {name: value for name, value in result.items() if name != "reach"}

    async def learn(self, store=None):
        """Follows two texts through every field of the site, and notes where they arrive as they are."""
        version = hashlib.sha256((self.code + sandbox.image_tag() + repr(TRIALS)).encode()).hexdigest()
        saved = store.get("fields") if store else None
        if saved and saved["version"] == version:
            self.sharp = {tuple(map(tuple, spot[:1])) + tuple(spot[1:]) for spot in saved["sharp"]}
            self.deaf.update({tuple(map(tuple, spot[:1])) + tuple(spot[1:]): set(range(DEAF_AFTER)) for spot in saved["deaf"]})
            return
        together = asyncio.Semaphore(3)

        async def follow(entry, request, where, name, text, sinks):
            tried = {**request, where: {**request[where], name: text}}
            async with together:
                answer = await sandbox.prove(self.code, {"attack_type": "sqli", "requests": [tried], "spots": [{"where": where, "name": name}], "sink_paths": sinks})
            for kind, arrived in answer.get("reach", {}).items():
                spot = ((entry.method, route_shape(request["path"])), where, name, kind)
                if arrived:
                    self.sharp.add(spot)
                else:
                    self.deaf.setdefault(spot, set()).add(hash(text))

        trials = []
        for entry in source.handlers(self.code):
            fields, request = source.text_fields(self.code, entry)
            for where, name in fields:
                if where not in ("query", "json"):
                    continue
                sinks = []
                if "HTMLResponse" not in entry.source:
                    sinks = [source.fill_route(sink.route, {}) for sink in source.stored_sinks(self.code, entry)]
                trials += [follow(entry, request, where, name, text, sinks) for text in TRIALS]
        await asyncio.gather(*trials)
        if store:
            store.put("fields", {"version": version, "sharp": list(self.sharp), "deaf": [spot for spot, texts in self.deaf.items() if len(texts) >= DEAF_AFTER]})

    def may_harm(self, captured, signals):
        """Whether something odd was written where this kind of oddness is dangerous. Then even a weak sign is worth a look."""
        place = (captured["method"], route_shape(captured["path"]))
        return any(signal.score >= config.REVIEW_AT and (place, signal.where, signal.name, signal.attack_type) in self.sharp for signal in signals)

    async def judge(self, captured, signals, token="", latest=None):
        top = signals[0]
        if top.attack_type == "honeytoken":
            return self._count(verdict("proven", "It used something that only the decoy ever gave out", "bait"))
        if top.where == "behaviour":
            return self._count(await self._behaviour(captured, top, token, latest or {}))
        if top.attack_type == "recon":
            return self._count(verdict("unclear", "Asking for a file is no attack yet. It gets an invented one", "bait laid"))
        spots = [signal for signal in signals if signal.where in REPLAYED and signal.score >= config.REVIEW_AT and "#" not in signal.name and "." not in signal.name]
        if not spots or top.where not in REPLAYED:
            return self._count(verdict("unclear", "This part of a request cannot be replayed", "not replayed"))
        place = (captured["method"], route_shape(captured["path"]))
        shape = (*place, top.where, top.name, top.attack_type, skeleton(top.value))
        if shape in self.weapons:
            return self._count(verdict("proven", self.weapons[shape], "same shape as an attack proven before"))
        key = (*place, tuple(sorted({(signal.where, signal.name, signal.value) for signal in spots})))
        serious = {(place, signal.where, signal.name, signal.attack_type) for signal in spots if signal.score >= config.INVESTIGATE_AT}
        if serious and all(len(self.deaf.get(spot, ())) >= DEAF_AFTER for spot in serious):
            return self._count(verdict("inert", "Whatever is written here never gets to where this attack does harm", "judged before"))
        if key in self.known:
            return self._count({**self.known[key], "how": "judged before", "seconds": 0.0})
        if key not in self.running and len(self.running) >= WAITING:
            return self._count(verdict("unclear", "The sandbox is busy", TOO_LATE))
        task = self.running.get(key) or self.running.setdefault(key, asyncio.create_task(self._replay(captured, top, spots, bool(token))))
        try:
            result = await asyncio.wait_for(asyncio.shield(task), config.PROOF_SECONDS)
        except asyncio.TimeoutError:
            return self._count(verdict("unclear", f"No verdict within {config.PROOF_SECONDS} seconds", TOO_LATE, config.PROOF_SECONDS))
        finally:
            if task.done():
                self.running.pop(key, None)
            else:
                task.add_done_callback(lambda _: self.running.pop(key, None))
        if result["how"] == "sandbox replay" and result["verdict"] != "unclear":
            self._keep(self.known, key, result)
            for spot in serious if result["verdict"] == "inert" else ():
                if result.get("reach", {}).get(spot[3]) is False and len(self.deaf) < REMEMBERED:
                    self.deaf.setdefault(spot, set()).add(hash(top.value))
            if result["verdict"] == "proven":
                self._keep(self.weapons, shape, result["reason"])
        return self._count(result)

    @staticmethod
    def _keep(table, key, value):
        table[key] = value
        if len(table) > REMEMBERED:
            table.popitem(last=False)

    async def _replay(self, captured, top, spots, authenticated):
        """Never raises: without a verdict nobody is isolated."""
        entry = source.find_handler(self.code, captured["method"], captured["path"])
        if entry is None:
            return verdict("unclear", "The app has no such page", "not replayed")
        chosen = list(OrderedDict.fromkeys((signal.where, signal.name) for signal in spots))[:3]
        request = {"method": captured["method"], "path": captured["path"], "authenticated": authenticated, "json": captured.get("json"),
                   "query": {name: value for name, value in (captured.get("query") or {}).items() if "#" not in name},
                   "sent": {name: value for where, name in chosen if where == "header" and name not in ("user-agent", "referer", "content-type")
                            for value in [(captured.get("others") or {}).get(name)] if value}}
        case = {"attack_type": top.attack_type, "requests": [request], "spots": [{"where": where, "name": name} for where, name in chosen]}
        if "HTMLResponse" not in entry.source:
            params = entry.path_params(captured["path"]) or {}
            case["sink_paths"] = [source.fill_route(sink.route, params) for sink in source.stored_sinks(self.code, entry)]
        started = time.perf_counter()
        try:
            answer = await sandbox.prove(self.code, case)
        except sandbox.SandboxUnavailable as error:
            return verdict("unclear", f"No sandbox: {error}", self._failed())
        except Exception as error:
            log.exception("A replay failed")
            return verdict("unclear", f"The replay failed: {type(error).__name__}", self._failed())
        name = "proven" if answer.get("proven") else "inert" if answer.get("inert") else "unclear"
        return {**verdict(name, answer["reason"], "sandbox replay", time.perf_counter() - started, answer.get("log", ())), "reach": answer.get("reach", {})}

    def _failed(self):
        """A sandbox that worked before and now fails is overloaded, perhaps on purpose. That must help nobody, so it
        counts like a verdict that comes too late. Where no sandbox ever ran, the checks decide alone."""
        return TOO_LATE if self.sharp else "not replayed"

    async def _behaviour(self, captured, top, token, latest):
        if top.attack_type in MEASURED:
            return verdict("proven", f"{top.reason}, {latest.get('varied', 0)} of them different", "measured")
        if top.attack_type not in ("idor", "exfiltration"):
            return verdict("unclear", f"{top.reason}. That is odd, not harmful", "measured")
        if not await asyncio.to_thread(self.ordinary, token):
            return verdict("inert", "An administrator may read this", "looked up")
        if top.name == "secrets" and top.score >= config.TRAP_AT:
            return verdict("proven", top.reason, "measured")
        # The copy is small: page 40 of the real list is empty there, and there is no order 4711.
        paths = [captured["path"], *latest.get("paths", [])][:8]
        paths += [re.sub(r"/\d+(?=/|$)", f"/{number}", captured["path"], count=1) for number in range(1, 5)] if top.attack_type == "idor" else []
        found = [{"method": "GET", "path": path, "query": query, "authenticated": True}
                 for path in paths for query in ((captured.get("query"), None) if captured.get("query") else (None,))]
        if captured["method"] != "GET" or captured.get("others"):
            found.insert(0, {"method": captured["method"], "path": captured["path"], "query": captured.get("query"), "json": captured.get("json"), "authenticated": True,
                             "sent": {name: value for name, value in (captured.get("others") or {}).items() if name != "authorization"}})
        started = time.perf_counter()
        try:
            answer = await asyncio.wait_for(sandbox.reproduce(self.code, {"attack_type": top.attack_type, "requests": found, "only_captured": True}, warm=True), config.PROOF_SECONDS)
        except Exception as error:
            if not isinstance(error, (sandbox.SandboxUnavailable, asyncio.TimeoutError)):
                log.exception("A replay failed")
            return verdict("unclear", f"No verdict from the sandbox: {error or 'too slow'}", TOO_LATE if isinstance(error, asyncio.TimeoutError) else self._failed())
        name = "proven" if answer.get("reproduced") else "inert"
        return verdict(name, f"{top.reason}. As a stranger: {answer['reason']}", "sandbox replay", time.perf_counter() - started, answer.get("log", ()))

"""Turns events into incidents and walks each incident from alert to verified patch."""
import asyncio
import json
import logging
import re
import time

from . import config, reports, sandbox, source
from .agents import NAMES, Investigator, Sentinel, Surgeon
from .detect import Signal, normalize, skeleton

log = logging.getLogger("fearless.brain")
PATCHABLE = {"sqli", "xss", "idor", "brute_force", "exfiltration"}
BEHAVIOURAL = {"idor", "brute_force", "exfiltration"}
PATROL_EVERY = 50  # with a model available, Sentinel also samples clean traffic
DISMISS_AT = 75  # how sure the Investigator must be to close an alert, because that silences the next ones like it


class Conflict(Exception):
    """The requested action does not fit the incident's current state."""


class Brain:
    def __init__(self, live, gateway, memory, store, llm):
        self.live, self.gateway, self.memory, self.store = live, gateway, memory, store
        self.sentinel, self.investigator, self.surgeon = Sentinel(llm), Investigator(llm), Surgeon(llm)
        self.llm = llm
        self.tasks = set()
        self.cleared = set()  # shapes the Investigator found harmless
        self.clean_seen = 0
        self.deploying = asyncio.Lock()

    def _spawn(self, work, incident=None):
        async def guarded():
            try:
                await work
            except asyncio.CancelledError:
                raise
            except Exception as error:
                log.exception("Agent task failed")
                if incident:
                    if incident["status"] in ("investigating", "patching"):
                        incident["status"] = "needs_attention"
                    self.store.save(incident, f"Stopped by an internal error: {type(error).__name__}: {error}")

        task = asyncio.create_task(guarded())
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    def resume(self):
        """Picks up incidents that a restart interrupted."""
        for incident in self.store.incidents.values():
            if incident["status"] == "patching":
                self._spawn(self._operate(incident), incident)
            elif incident["status"] == "investigating":
                self._spawn(self._investigate(incident), incident)

    # --- triage ----------------------------------------------------------------------
    def shape_of(self, event):
        request = event["request"]
        values = {name: skeleton(value) for name, value in (request.get("query") or {}).items()}
        body = request.get("json")
        return json.dumps([request["method"], self.route_of(request), values, skeleton(json.dumps(body)) if body else ""])

    def route_of(self, request):
        handler = source.find_handler(self.live.source, request["method"], request["path"])
        return handler.route if handler else request["path"][:120]

    async def handle(self, event):
        self.store.add_traffic(event)
        if event["score"] >= config.INVESTIGATE_AT or event["memory"]:
            self._alert(event)
        elif event["score"] >= config.REVIEW_AT:
            self._spawn(self._triage(event))
        elif self.llm.enabled and not config.LLM_FREE and event["route"] == "app":  # free calls are too few for patrols
            self.clean_seen += 1
            if self.clean_seen % PATROL_EVERY == 0:
                self._spawn(self._triage(event))

    async def _triage(self, event):
        shape = self.shape_of(event)
        if shape in self.cleared:
            return
        result = await self.sentinel.assess(event, shape)
        if result["score"] < config.INVESTIGATE_AT or result["attack_type"] == "none":
            return
        top = event["signals"][0] if event["signals"] else {}
        found = Signal(result["attack_type"], result["score"], result["reason"], top.get("where", ""), top.get("name", ""), top.get("value", ""))
        self._alert({**event, "score": result["score"], "signals": [found.as_dict(), *event["signals"]]}, engine=result["engine"])

    # --- incidents ---------------------------------------------------------------------
    def _alert(self, event, engine="rules"):
        top = event["signals"][0]
        if self.shape_of(event) in self.cleared and top["score"] < config.TRAP_AT:
            return
        kind, request = top["attack_type"], event["request"]
        route = self.route_of(request) if kind not in ("recon", "honeytoken") else "any page"
        actor = {"ip": event["ip"], "client": event["client"], "session": event["session"]}
        # What only a model finds suspicious is kept apart until it is proven, so that no honest visitor
        # ends up in the same incident as an attacker.
        model_only = engine != "rules" and event["route"] != "decoy"
        known = next((item for item in self.store.incidents.values() if item["attack_type"] == kind and item["route"] == route
                      and item.get("model_only", False) == model_only
                      and item["method"] == request["method"] and item["status"] != "dismissed"), None)
        if known:
            self._attach(known, event, actor)
            return
        certain = event["route"] == "decoy"
        incident = self.store.new_incident(
            attack_type=kind, title=NAMES.get(kind, kind), method=request["method"], route=route, path=request["path"], score=event["score"],
            status="investigating", certain=certain, actors=[actor], count=1, signals=event["signals"][:4], requests=self._evidence(kind, event),
            injection={"where": top["where"], "name": top["name"]} if top["where"] in ("query", "json") else None,
            shape=self.shape_of(event), verdict=None, patch=None, memory_hits=0, model_only=model_only,
        )
        self.store.save(incident, f"{top['reason']} from {event['ip']}, risk score {event['score']}", f"Sentinel ({engine})")
        if top["where"] in ("query", "json") and certain:
            self._learn(incident, top)
        if certain:
            self.store.save(incident, f"{event['ip']} now sees the decoy instead of the real site", "Gateway")
            # The visitor is contained, so the fix need not wait for the full story.
            if kind in PATCHABLE:
                incident["status"] = "patching"
                self._spawn(self._operate(incident), incident)
        self._spawn(self._investigate(incident), incident)

    def _attach(self, incident, event, actor):
        incident["count"] += 1
        incident["score"] = max(incident["score"], event["score"])
        note = None
        if not any(item["ip"] == actor["ip"] and item["client"] == actor["client"] for item in incident["actors"]):
            incident["actors"].append(actor)
            note = f"Same {'request' if incident.get('model_only') else 'attack'} from {event['ip']}"
            if event["memory"]:
                incident["memory_hits"] += 1
                note += f", recognised by immune memory ({event['memory']['match']} match) without any model"
        if event["request"] not in incident["requests"]:
            incident["requests"] = [*incident["requests"], event["request"]][-12:]
        top = event["signals"][0]
        if event["route"] == "decoy" and top["where"] in ("query", "json"):
            self._learn(incident, top)
        if event["diverted"] and not incident["certain"]:
            incident["certain"] = True
            note = note or f"{event['ip']} now sees the decoy instead of the real site"
            if incident["attack_type"] in PATCHABLE and incident["status"] in ("investigating", "watching"):
                incident["status"] = "patching"
                self._spawn(self._operate(incident), incident)
            # The first verdict was based on less. It must not contradict what happened since.
            self._spawn(self._investigate(incident), incident)
        self.store.save(incident, note, "Gateway")

    def _evidence(self, kind, event):
        """For behavioural attacks a single request proves little, so the run-up is included."""
        if kind not in BEHAVIOURAL:
            return [event["request"]]
        route, found = self.route_of(event["request"]), []
        for past in self.store.history:
            same = past["ip"] == event["ip"] and past["client"] == event["client"]
            if same and past["request"]["method"] == event["request"]["method"] and self.route_of(past["request"]) == route and past["request"] not in found:
                found.append(past["request"])
        return found[-12:] or [event["request"]]

    def _learn(self, incident, signal):
        if self.memory.remember(incident["attack_type"], signal["value"], incident["id"]):
            self.store.save(incident, "Payload shape added to immune memory", "Memory")

    # --- investigation -------------------------------------------------------------------
    def _history(self, incident):
        ips = {actor["ip"] for actor in incident["actors"]}
        clients = {actor["client"] for actor in incident["actors"]}
        recent = [event for event in self.store.history if event["at"] > time.time() - 900]
        mine = [event for event in recent if event["ip"] in ips]
        start = mine[0]["at"] if mine else 0
        steps = [{
            "second": round(event["at"] - start, 1), "ip": event["ip"], "method": event["request"]["method"], "path": event["request"]["path"],
            "input": json.dumps(event["request"].get("query") or event["request"].get("json") or "")[:200], "status": event["status"],
            "finding": event["signals"][0]["attack_type"] if event["signals"] and event["score"] >= config.REVIEW_AT else None,
        } for event in mine]
        # Generic browsers are shared by many people, so this is context for the analyst, not proof.
        sightings = {event["ip"] for event in recent if event["client"] in clients and event["score"] >= config.INVESTIGATE_AT} - ips
        return steps, sorted(sightings)

    async def _investigate(self, incident, again=True):
        seen = incident["count"]
        verdict = await self.investigator.investigate(incident, *self._history(incident))
        if again and verdict["verdict"] != "malicious" and not incident["certain"] and incident["count"] > seen:
            # A model takes seconds, and the visitor went on meanwhile. Judge the longer history, once.
            await self._investigate(incident, again=False)
            return
        if incident["certain"] and verdict["verdict"] != "malicious":
            verdict = {**verdict, "verdict": "malicious", "note": "The evidence was conclusive, so the analyst's doubt does not release the visitor."}
        incident["verdict"] = verdict
        self.store.save(incident, f"Verdict: {verdict['verdict']}, {verdict['confidence']}% confident", f"Investigator ({verdict['engine']})")
        if incident["status"] == "investigating":
            if verdict["verdict"] == "benign" and verdict["confidence"] >= DISMISS_AT:
                incident["status"] = "dismissed"
                self.cleared.add(incident["shape"])
                self.store.save(incident, "Closed as a false alarm. Requests of this shape will not raise it again.", "Investigator")
                return
            if verdict["verdict"] != "malicious":
                incident["status"] = "watching"
                self.store.save(incident, "Not enough evidence to act. The visitor is still on the real site.", "Investigator")
                return
            if incident.get("model_only"):
                if not await self._proven(incident):
                    incident["status"] = "watching"
                    self.store.save(incident, "Only the AI finds this suspicious, and replaying it in the sandbox did no harm. "
                                              "The visitor stays on the real site.", "Sandbox")
                    return
                incident["model_only"] = False
                self.store.save(incident, "Replaying the request in the sandbox did real damage", "Sandbox")
            for actor in incident["actors"]:
                self.gateway.quarantine.add(actor["ip"], actor["client"], actor["session"])
                self.gateway.honeypot.expect(actor["ip"], incident["path"], incident["attack_type"])
            if incident["injection"]:
                self._learn(incident, incident["signals"][0])
            incident["status"] = "patching" if incident["attack_type"] in PATCHABLE else "contained"
            self.store.save(incident, "Visitor moved to the decoy", "Gateway")
            if incident["status"] == "patching":
                self._spawn(self._operate(incident), incident)
        reports.export(incident)

    async def _proven(self, incident):
        """A model can be wrong or be fooled, so its word alone never moves a visitor. Real damage in the sandbox does.

        Only attacks carried by the request itself can be proven this way. Reading an order is harmless or not
        depending on who asks, which a replay cannot tell.
        """
        plan = self.plan(incident, self.live.source) if incident["attack_type"] in ("sqli", "xss") else None
        if plan is None:
            return False
        try:
            return bool((await sandbox.reproduce(self.live.source, plan["case"])).get("proven"))
        except sandbox.SandboxUnavailable:
            return False

    # --- surgery ---------------------------------------------------------------------------
    def plan(self, incident, code):
        """Finds the function to fix and describes the attack for the sandbox."""
        entry = source.find_handler(code, incident["method"], incident["path"])
        if entry is None:
            return None
        injection = incident["injection"]
        if injection and "." in injection["name"]:
            injection = None
        case = {
            "attack_type": incident["attack_type"], "injection": injection,
            "requests": [{**{key: request.get(key) for key in ("method", "path", "json", "authenticated")},
                          "query": {name: value for name, value in (request.get("query") or {}).items() if "#" not in name}}
                         for request in incident["requests"] if source.find_handler(code, request["method"], request["path"]) is not None],
        }
        handler = entry
        if incident["attack_type"] == "xss" and "HTMLResponse" not in entry.source:
            sinks = source.stored_sinks(code, entry)
            if not sinks:
                return None
            handler, params = sinks[0], entry.path_params(incident["path"])
            path = re.sub(r"\{(\w+)[^}]*\}", lambda match: params.get(match.group(1), "1"), handler.route)
            case["sink_paths"] = [path]
            case["requests"] = [{**request, "path": incident["path"]} for request in case["requests"]]
        return {"handler": handler.name, "case": case} if case["requests"] else None

    def _regressions(self, skip=None):
        """Every hole closed so far. A new patch must not reopen one."""
        fixed = [item for item in self.store.incidents.values() if item["status"] == "patched" and item is not skip]
        return [item["patch"]["case"] for item in fixed]

    async def _operate(self, incident):
        note = lambda text: self.store.save(incident, text, "Surgeon")
        code = self.live.source
        plan = self.plan(incident, code)
        if plan is None:
            incident["status"] = "contained"
            note("No matching code in the protected app, so there is nothing to patch")
            reports.export(incident)
            return
        result = await self.surgeon.operate(code, incident, plan, self._regressions(incident), note)
        if result["status"] == "ready":
            incident["patch"] = {**result, "case": plan["case"]}
            incident["status"] = "patch_ready"
            note(f"Patch verified on attempt {result['attempts']}. Waiting for a human to approve it.")
        else:
            incident["status"] = {"not_vulnerable": "contained", "unverified": "needs_attention", "failed": "needs_attention"}[result["status"]]
            note(result["reason"])
        reports.export(incident)

    # --- human decisions ---------------------------------------------------------------------
    def _get(self, incident_id, *allowed):
        incident = self.store.incidents.get(incident_id)
        if incident is None:
            raise KeyError(incident_id)
        if incident["status"] not in allowed:
            raise Conflict(f"{incident_id} is {incident['status'].replace('_', ' ')}")
        return incident

    async def approve(self, incident_id):
        """Deploys a verified patch. If the code moved on since, the patch is tested again first."""
        async with self.deploying:
            incident = self._get(incident_id, "patch_ready")
            patch, code = incident["patch"], self.live.source
            handler = source.handler_named(code, patch["handler"])
            if handler is None or handler.source != patch["base_function"]:
                self._rewrite(incident)
                raise Conflict("Another patch changed this function. A new version is being written on top of it.")
            patched = source.splice(code, patch["handler"], patch["imports"], patch["helpers"], patch["function"])
            if patched != patch["patched_source"]:
                self.store.save(incident, "Other patches went live since. Testing this one again on top of them.", "Surgeon")
                verdict = await sandbox.verify(code, patched, patch["case"], self._regressions(incident))
                if not verdict["passed"]:
                    self._rewrite(incident)
                    raise Conflict("The patch no longer passes on the current code. A new version is being written.")
                patch.update(steps=verdict["steps"], patched_source=patched, diff=source.unified_diff(code, patched))
            await self.live.deploy(patched)
            incident["status"] = "patched"
            self.store.save(incident, f"Approved and live as version {self.live.version}, without downtime", "Human")
            (config.DATA / "deployed_app.py").write_text(patched, encoding="utf-8")
            reports.export(incident)
            for other in self.store.incidents.values():
                if other["status"] == "patch_ready" and other["patch"]["handler"] == patch["handler"]:
                    self._rewrite(other)
        return incident

    def _rewrite(self, incident):
        incident["status"] = "patching"
        self.store.save(incident, "The function changed. Writing this patch again on top of the current code.", "Surgeon")
        self._spawn(self._operate(incident), incident)

    def reject(self, incident_id):
        incident = self._get(incident_id, "patch_ready")
        incident["status"] = "needs_attention"
        self.store.save(incident, "Patch rejected", "Human")
        return incident

    def retry(self, incident_id):
        incident = self._get(incident_id, "needs_attention", "watching")
        if incident["attack_type"] not in PATCHABLE:
            raise Conflict("There is no code to patch for this kind of attack")
        incident["status"] = "patching"
        self.store.save(incident, "New patch requested", "Human")
        self._spawn(self._operate(incident), incident)
        return incident

    def dismiss(self, incident_id):
        """A human calls it a false alarm: visitors go back to the real site."""
        incident = self._get(incident_id, "watching", "contained", "needs_attention", "patch_ready")
        incident["status"] = "dismissed"
        self.cleared.add(incident["shape"])
        for actor in incident["actors"]:
            self.gateway.quarantine.release(actor["ip"])
        self.store.save(incident, "Marked as a false alarm. Its visitors are back on the real site.", "Human")
        return incident

    def health(self):
        """100 minus what is wrong right now. Each deduction is listed, so the number explains itself."""
        reasons = []
        items = list(self.store.incidents.values())
        for weight, one, many, statuses in (
            (15, "hole waiting for a fix", "holes waiting for a fix", {"patching", "patch_ready", "needs_attention"}),
            (5, "open investigation", "open investigations", {"investigating", "watching"}),
        ):
            count = sum(item["status"] in statuses for item in items)
            if count:
                reasons.append({"points": -min(60, weight * count), "why": f"{count} {one if count == 1 else many}"})
        minute = [event for event in self.store.traffic if event["at"] > time.time() - 60]
        hostile = sum(event["route"] == "decoy" or event["score"] >= config.INVESTIGATE_AT for event in minute)
        if hostile:
            reasons.append({"points": -min(20, 2 * hostile), "why": f"{hostile} hostile request{'s' if hostile > 1 else ''} in the last minute"})
        return {"score": max(0, 100 + sum(reason["points"] for reason in reasons)), "reasons": reasons,
                "threat": "high" if hostile >= 10 else "elevated" if hostile else "calm"}

    async def close(self):
        for task in list(self.tasks):
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)

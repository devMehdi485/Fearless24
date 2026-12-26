"""Turns events into incidents and walks each incident from alert to verified fix.

The fix is a patch of the code where the code is known, and a rule in front of the site where it is not."""
import asyncio
import json
import logging
import re
import time
from functools import partial

from . import config, reports, sandbox, source
from .agents import NAMES, Investigator, Sentinel, Surgeon
from .capture import route_shape
from .detect import Signal, skeleton
from .policy import ENOUGH, FIELDS

log = logging.getLogger("fearless.brain")
REPLAYABLE = {"sqli", "xss", "path_traversal", "command_injection", "prompt_injection", "auth_bypass"}  # carried by the request itself
BEHAVIOURAL = {"idor", "brute_force", "credential_stuffing", "exfiltration"}
PATCHABLE = REPLAYABLE | BEHAVIOURAL
PATROL_EVERY = 50  # with a model available, Sentinel also samples clean traffic
AUTO = "Auto-patch"  # who decided, in the timeline and in the log of decisions
TRIES = 3  # how often a new version that does not start is tried before a person is asked
DISMISS_AT = 75  # how sure the Investigator must be to close an alert, because that silences the next ones like it


class Conflict(Exception):
    """The requested action does not fit the incident's current state."""


class Brain:
    def __init__(self, live, gateway, memory, store, llm, policy=None):
        self.live, self.gateway, self.memory, self.store, self.policy = live, gateway, memory, store, policy
        self.sentinel, self.investigator, self.surgeon = Sentinel(llm), Investigator(llm), Surgeon(llm)
        self.llm = llm
        self.tasks = set()
        self.cleared = set()  # shapes the Investigator found harmless
        self.clean_seen = 0
        self.deploying = asyncio.Lock()
        self.landing = set()  # incidents whose fix auto-patch is putting live right now
        self.guardian = None  # looks after the site's repository, see guardian.py
        self.news = lambda incident, what: None  # told about what a person should know, see alerts.py

    @property
    def observing(self):
        return self.policy is not None and self.policy.observing

    @property
    def remote(self):
        return self.live is not None and self.live.remote

    def _fixable(self, incident):
        if self.remote:
            return bool(incident["injection"]) or incident["attack_type"] in BEHAVIOURAL
        return incident["attack_type"] in PATCHABLE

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
        self._spawn(self.catch_up())

    # --- triage ----------------------------------------------------------------------
    def shape_of(self, event):
        request = event["request"]
        values = {name: skeleton(value) for name, value in (request.get("query") or {}).items()}
        body = request.get("json") or request.get("form") or request.get("text")
        return json.dumps([request["method"], self.route_of(request), values, skeleton(json.dumps(body)) if body else ""])

    def route_of(self, request):
        handler = source.find_handler(self.live.source, request["method"], request["path"])
        return handler.route if handler else route_shape(request["path"])

    async def handle(self, event):
        self.store.add_traffic(event)
        if self.policy and event["route"] == "app" and event["score"] < config.INVESTIGATE_AT:
            self.policy.habits.see(event["request"], event["signals"])
        if event["score"] >= config.INVESTIGATE_AT or event["memory"]:
            self._alert(event)
        elif event["score"] >= config.TRIAGE_AT:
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
        proof = event.get("proof") or {}
        certain = event["route"] == "decoy" and proof.get("verdict", "proven") == "proven" or bool(event.get("would_stop"))
        incident = self.store.new_incident(
            attack_type=kind, title=NAMES.get(kind, kind), method=request["method"], route=route, path=request["path"], score=event["score"],
            status="investigating", certain=certain, actors=[actor], count=1, signals=event["signals"][:4], requests=self._evidence(kind, event),
            injection={"where": top["where"], "name": top["name"]} if top["where"] in FIELDS or kind == "auth_bypass" and top["where"] == "header" else None,
            proof=proof or None, stopped=event["route"] == "decoy",
            spot={"where": top["where"], "name": top["name"]},
            shape=self.shape_of(event), verdict=None, patch=None, memory_hits=0, model_only=model_only,
        )
        self.store.save(incident, f"{top['reason']} from {event['ip']}, risk score {event['score']}", f"Sentinel ({engine})")
        if top["where"] in FIELDS and certain:
            self._learn(incident, top)
        if certain:
            self.store.save(incident, self._consequence(event), "Gateway")
            self.news(incident, "attack")
            # The evidence is conclusive, so the fix need not wait for the full story.
            if self._fixable(incident):
                incident["status"] = "patching"
                self._spawn(self._operate(incident), incident)
        self._spawn(self._investigate(incident), incident)

    def _consequence(self, event):
        if event.get("would_stop"):
            return f"Observe mode: {event['ip']} still reaches the real site. In protect mode this request would have been stopped."
        proof = event.get("proof")
        proven = f"Proven first ({proof['how']}{', %.1f s' % proof['seconds'] if proof['seconds'] else ''}): {proof['reason']}. " if proof else ""
        if event["diverted"]:
            return proven + (f"{event['ip']} is locked out for {config.QUARANTINE_SECONDS // 60} minutes" if self.remote else f"{event['ip']} now sees the decoy instead of the real site")
        if event.get("origin") == "elsewhere":
            source = f"The website {event['website']}" if event.get("website") else "Another page"
            return proven + f"Refused. {source} made the browser at {event['ip']} send this, so whoever sits there is not locked out"
        return proven + ("Refused. The visitor may have followed somebody else's link, so they are not locked out for it" if event.get("origin") == "link" else "Stopped before it reached the site")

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
        incident["latest"] = event["signals"][:4]  # belongs to the request that the console shows
        top, proof = event["signals"][0], event.get("proof") or {}
        incident["stopped"] = incident.get("stopped") or event["route"] == "decoy"
        stopped = event["route"] == "decoy" and proof.get("verdict", "proven") == "proven" or event.get("would_stop")
        if proof.get("verdict") == "proven" and (incident.get("proof") or {}).get("verdict") != "proven":
            incident["proof"] = proof
        if stopped and top["where"] in FIELDS:
            self._learn(incident, top)
        if incident["stopped"] and not stopped and incident["status"] == "watching" and not self._fixable(incident):
            incident["status"], note = "contained", note or "Answered with invented data. The visitor stays on the real site, because asking alone does no harm."
        if stopped and not incident["certain"]:
            incident["certain"] = True
            note = note or self._consequence(event)
            self.news(incident, "attack")
            if self._fixable(incident) and incident["status"] in ("investigating", "watching"):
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

    def _export(self, incident):
        self.store.writer.leave(partial(reports.export, incident), key=("files", incident["id"]))

    def _learn(self, incident, signal):
        if self.memory.remember(incident["attack_type"], signal["value"], incident["id"]):
            self.store.save(incident, "Payload shape added to immune memory", "Memory")

    # --- investigation -------------------------------------------------------------------
    def _history(self, incident):
        ips = {actor["ip"] for actor in incident["actors"]}
        clients = {actor["client"] for actor in incident["actors"]}
        recent = [event for event in self.store.history if event["at"] > time.time() - 900]
        mine = [event for event in recent if event["ip"] in ips]
        answered = {"app": "the real site", "limited": "refused, too many requests", "decoy": "refused by the block page or a decoy" if self.remote else "decoy with invented data"}
        start, people = mine[0]["at"] if mine else 0, {}  # a model needs no addresses to tell visitors apart
        steps = [{
            "second": round(event["at"] - start, 1), "visitor": people.setdefault(event["ip"], len(people) + 1), "method": event["request"]["method"], "path": event["request"]["path"],
            "input": json.dumps(next((event["request"][part] for part in (*FIELDS, "text") if event["request"].get(part)), ""))[:200], "status": event["status"],
            "answered_by": answered[event["route"]],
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
            # A model can be talked into anything. It may close what it raised itself. What the checks found is only closed
            # when the sandbox agrees, and what cannot be replayed stays open for a person.
            harmless = incident.get("model_only")
            if not harmless and verdict["verdict"] != "malicious":
                proven = await self._proven(incident)
                harmless = proven is False
                if proven:
                    verdict["verdict"] = "malicious"
                    self.store.save(incident, "Replaying the request in the sandbox did real damage, whatever the analyst says", "Sandbox")
            if verdict["verdict"] == "benign" and verdict["confidence"] >= DISMISS_AT and harmless:
                incident["status"] = "dismissed"
                self.cleared.add(incident["shape"])
                self.store.save(incident, "Closed as a false alarm. Requests of this shape will not raise it again.", "Investigator")
                return
            if verdict["verdict"] != "malicious":
                incident["status"] = "watching"
                self.store.save(incident, "Not enough evidence to act. The visitor is still on the real site.", "Investigator")
                return
            if incident.get("model_only") or not (self.remote or self.observing):
                proven = await self._proven(incident)
                if incident["status"] != "investigating":  # the visitor went on meanwhile, and proved it
                    return
                if not proven:
                    bait = incident.get("stopped") and not self._fixable(incident)
                    incident["status"] = "contained" if bait else "watching"
                    self.store.save(incident, "Answered with invented data. The visitor stays on the real site, because asking alone does no harm." if bait else
                                              ("Only the AI finds this suspicious, and replaying" if incident.get("model_only") else "Replaying") +
                                              " it in the sandbox did no harm. The visitor stays on the real site.", "Sandbox")
                    self._export(incident)
                    return
                incident["model_only"] = False
                self.store.save(incident, "Replaying the request in the sandbox did real damage", "Sandbox")
            if self.remote or self.observing:
                # On a real site likely is not enough to lock a customer out. A person can, or a rule once it is approved.
                incident["status"] = "patching" if self._fixable(incident) else "watching"
                self.store.save(incident, "Probably an attack, but not proven. The visitor stays on the real site.", "Gateway")
            else:
                self._lock_out(incident)
                incident["status"] = "patching" if self._fixable(incident) else "contained"
                self.store.save(incident, "Visitor moved to the decoy", "Gateway")
            if incident["status"] == "patching":
                self._spawn(self._operate(incident), incident)
        self._export(incident)

    def _lock_out(self, incident):
        for actor in incident["actors"]:
            self.gateway.quarantine.add(actor["ip"], actor["client"], actor["session"])
            self.gateway.honeypot.expect(actor["ip"], incident["path"], incident["attack_type"])
        if incident["injection"]:
            self._learn(incident, incident["signals"][0])

    async def _proven(self, incident):
        """True: it did real damage in the sandbox. False: it did nothing there. None: nobody could try.

        A model can be wrong or be fooled, so its word alone never moves a visitor. Real damage in the sandbox does.

        Only attacks carried by the request itself can be proven this way. Reading an order is harmless or not
        depending on who asks, which a replay cannot tell.
        """
        if (incident.get("proof") or {}).get("verdict") == "proven":
            return True
        plan = self.plan(incident, self.live.source) if incident["attack_type"] in REPLAYABLE and self.live and self.live.source else None
        if plan is None:
            return None
        try:
            result = await sandbox.reproduce(self.live.source, plan["case"])
            if result.get("proven"):
                incident["proof"] = {"verdict": "proven", "reason": result["reason"], "how": "sandbox replay", "seconds": 0, "log": result.get("log", [])[:12]}
            return True if result.get("proven") else None if result.get("reproduced") is None or result["reproduced"] else False
        except sandbox.SandboxUnavailable:
            return None

    # --- surgery ---------------------------------------------------------------------------
    def plan(self, incident, code):
        """Finds the function to fix and describes the attack for the sandbox."""
        entry = source.find_handler(code, incident["method"], incident["path"])
        if entry is None:
            return None
        injection = incident["injection"]
        if injection and "." in injection["name"]:
            injection = None
        claim = next((signal["value"] for signal in incident["signals"] if injection and signal["name"] == injection["name"]), "")
        sent = {"sent": {injection["name"]: claim}} if injection and injection["where"] == "header" else {}
        case = {
            "attack_type": incident["attack_type"], "injection": injection,
            "requests": [{**sent, **{key: request.get(key) for key in ("method", "path", "json", "authenticated")},
                          "query": {name: value for name, value in (request.get("query") or {}).items() if "#" not in name}}
                         for request in incident["requests"] if source.find_handler(code, request["method"], request["path"]) is not None],
        }
        handler = entry
        if incident["attack_type"] == "xss" and "HTMLResponse" not in entry.source:
            sinks = source.stored_sinks(code, entry)
            if not sinks:
                return None
            handler, params = sinks[0], entry.path_params(incident["path"])
            case["sink_paths"] = [source.fill_route(handler.route, params)]
            case["requests"] = [{**request, "path": incident["path"]} for request in case["requests"]]
        return {"handler": handler.name, "case": case} if case["requests"] else None

    def _regressions(self, skip=None):
        """Every hole closed so far. A new patch must not reopen one."""
        fixed = [item for item in self.store.incidents.values() if item["status"] == "patched" and item is not skip]
        return [item["patch"]["case"] for item in fixed]

    async def _operate(self, incident):
        note = lambda text: self.store.save(incident, text, "Surgeon")
        if self.remote:
            if self.guardian and self.guardian.connection and not incident.get("code_fix"):
                self._spawn(self._mend_the_code(incident))
            await self._write_rule(incident, note)
            await self._autopatch(incident)
            return
        code = self.live.source
        plan = self.plan(incident, code)
        if plan is None:
            incident["status"] = "contained"
            note("No matching code in the protected app, so there is nothing to patch")
            self._export(incident)
            return
        result = await self.surgeon.operate(code, incident, plan, self._regressions(incident), note)
        if result["status"] == "ready":
            incident["patch"] = {**result, "case": plan["case"]}
            incident["status"] = "patch_ready"
            note(f"Patch verified on attempt {result['attempts']}. " + ("Auto-patch puts it live." if self.alone else "Waiting for a human to approve it."))
            if not self.alone:
                self.news(incident, "decision")
        else:
            incident["status"] = {"not_vulnerable": "contained", "unverified": "needs_attention", "failed": "needs_attention"}[result["status"]]
            note(result["reason"])
        self._export(incident)
        await self._autopatch(incident)

    @property
    def alone(self):
        """Whether a proven fix goes live without a person. The switch in the console decides."""
        return self.policy is not None and self.policy.autopilot

    async def _autopatch(self, incident):
        """Puts a proven fix live without a person."""
        if not self.alone or incident["status"] != "patch_ready" or incident["patch"].get("thin") or incident["id"] in self.landing:
            return
        self.landing.add(incident["id"])
        try:
            await self.approve(incident["id"], AUTO)
        except Conflict:
            pass  # another fix came first. This one is being written again on top of it, and comes back here
        except sandbox.SandboxUnavailable as error:
            self._once(incident, f"Not live yet, the sandbox could not test it again: {error}")
        except RuntimeError as error:  # the new version did not start, so the old one goes on
            patch = incident["patch"]
            patch["tries"] = patch.get("tries", 0) + 1
            if patch["tries"] >= TRIES:
                incident["status"] = "needs_attention"
                self.news(incident, "decision")
            self.store.save(incident, f"Not live, the version before it goes on: {error}", AUTO)
        else:
            self.news(incident, "fixed")
        finally:
            self.landing.discard(incident["id"])

    async def catch_up(self):
        """Every minute, after a start and when somebody switches to auto-patch: what still waits although nobody has to decide."""
        for incident in [item for item in self.store.incidents.values() if item["status"] == "patch_ready"]:
            if self.alone and incident["patch"].get("thin") and incident["id"] not in self.landing:
                await self._test_again(incident)
            await self._autopatch(incident)

    async def _test_again(self, incident):
        """A rule that was tested on few honest requests. More may be known by now."""
        result = await asyncio.to_thread(self.policy.propose, incident, list(self.store.history))
        if incident["status"] != "patch_ready":  # a person was faster
            return
        if "rule" not in result:
            incident["status"] = "needs_attention"
            self.store.save(incident, f"The rule was tested again on newer requests. {result['reason']}", AUTO)
            self.news(incident, "decision")
        elif not result["thin"]:
            incident["patch"] = self._rule(incident, result)
            self.store.save(incident, f"The rule was tested again. {result['honest']} honest requests are known now, and all of them pass", AUTO)
            self._export(incident)

    def _once(self, incident, text, who=AUTO):
        """The same trouble every minute is one line in the timeline."""
        if text not in [entry["note"] for entry in incident["timeline"][-3:]]:
            self.store.save(incident, text, who)

    async def _mend_the_code(self, incident):
        """The rule in front of the site is quick. The hole itself is closed in the repository."""
        incident["code_fix"] = "looking"
        fix = await self.guardian.respond(incident, lambda text: self.store.save(incident, text, "Guardian"))
        incident["code_fix"] = fix["id"] if fix else "none"
        self.store.save(incident)

    async def _write_rule(self, incident, note):
        """The site's code is out of reach, so the hole is closed in front of it."""
        note("Writing a rule and testing it against the recorded attack and the honest requests of this page")
        result = await asyncio.to_thread(self.policy.propose, incident, list(self.store.history))
        if "rule" in result:
            incident["patch"] = self._rule(incident, result)
            incident["status"] = "patch_ready"
            note("Rule verified. " + ("Waiting for a human to approve it." if not self.alone else "Auto-patch puts it in force." if not result["thin"] else
                                      f"Only {result['honest']} honest requests of this page are known, too few to be sure that it stops nobody else. "
                                      f"Auto-patch tests it again every minute and puts it in force from {ENOUGH} on."))
            if not self.alone:
                self.news(incident, "decision")
        else:
            incident["status"] = "needs_attention"
            note(result["reason"])
        self._export(incident)

    @staticmethod
    def _rule(incident, result):
        rule = result["rule"]
        return {
            "kind": "rule", "rule": rule, "thin": bool(result["thin"]), "engine": "rules", "attempts": 1, "steps": result["steps"], "damage": NAMES[incident["attack_type"]],
            "explanation": f"New rule: {rule['title']}." + (f" Only {result['honest']} honest requests of this page are known so far, so watch its hits." if result["thin"] else ""),
            "diff": json.dumps({key: rule[key] for key in ("id", "kind", "title", "method", "route", "where", "name", "allow", "most") if rule.get(key)}, indent=2),
        }

    # --- decisions, by a person or by auto-patch -----------------------------------------------
    def _get(self, incident_id, *allowed):
        incident = self.store.incidents.get(incident_id)
        if incident is None:
            raise KeyError(incident_id)
        if incident["status"] not in allowed:
            raise Conflict(f"{incident_id} is {incident['status'].replace('_', ' ')}")
        return incident

    async def approve(self, incident_id, who="Human"):
        """Deploys a verified patch. If the code moved on since, the patch is tested again first."""
        async with self.deploying:
            incident = self._get(incident_id, "patch_ready")
            if incident["patch"].get("kind") == "rule":
                self.policy.add(incident["patch"]["rule"], who)
                incident["status"] = "shielded"
                self.store.save(incident, ("Rule tested" if who == AUTO else "Rule approved") + (". It takes effect in protect mode." if self.observing else " and in force"), who)
                self._export(incident)
                return incident
            patch, code = incident["patch"], self.live.source
            handler = source.handler_named(code, patch["handler"])
            if handler is None or handler.source != patch["base_function"]:
                self._rewrite(incident)
                raise Conflict("Another patch changed this function. A new version is being written on top of it.")
            patched = source.splice(code, patch["handler"], patch["imports"], patch["helpers"], patch["function"])
            if patched != patch["patched_source"]:
                self._once(incident, "Other patches went live since. Testing this one again on top of them.", "Surgeon")
                verdict = await sandbox.verify(code, patched, patch["case"], self._regressions(incident))
                if not verdict["passed"]:
                    self._rewrite(incident)
                    raise Conflict("The patch no longer passes on the current code. A new version is being written.")
                patch.update(steps=verdict["steps"], patched_source=patched, diff=source.unified_diff(code, patched))
            await self.live.deploy(patched)
            incident["status"] = "patched"
            self.store.save(incident, f"{'Tested' if who == AUTO else 'Approved'} and live as version {self.live.version}, without downtime", who)
            self.store.audit(who, f"deployed the patch of {incident_id}", incident["title"])
            self.store.writer.leave(partial((config.DATA / "deployed_app.py").write_text, patched, encoding="utf-8"))
            self._export(incident)
            for other in self.store.incidents.values():
                if other["status"] == "patch_ready" and other["patch"]["handler"] == patch["handler"]:
                    self._rewrite(other)
        return incident

    def _rewrite(self, incident):
        incident["status"] = "patching"
        self.store.save(incident, "The function changed. Writing this patch again on top of the current code.", "Surgeon")
        self._spawn(self._operate(incident), incident)

    def reject(self, incident_id, who="Human"):
        incident = self._get(incident_id, "patch_ready")
        incident["status"] = "needs_attention"
        self.store.save(incident, "Fix rejected", who)
        self.store.audit(who, f"rejected the fix of {incident_id}", incident["title"])
        return incident

    def retry(self, incident_id, who="Human"):
        incident = self._get(incident_id, "needs_attention", "watching")
        if not self._fixable(incident):
            raise Conflict("There is nothing to fix for this kind of attack")
        incident["status"] = "patching"
        self.store.save(incident, "New fix requested", who)
        self._spawn(self._operate(incident), incident)
        return incident

    def block(self, incident_id, who="Human"):
        """A human is sure enough to lock the visitors out."""
        incident = self._get(incident_id, "watching", "needs_attention", "patch_ready")
        self._lock_out(incident)
        if incident["status"] == "watching":
            incident["status"] = "contained"
        self.store.save(incident, f"Its visitors are locked out for {config.QUARANTINE_SECONDS // 60} minutes", who)
        self.store.audit(who, f"locked out the visitors of {incident_id}", ", ".join(sorted({actor["ip"] for actor in incident["actors"]})))
        return incident

    def dismiss(self, incident_id, who="Human", whole_field=False):
        """A human calls it a false alarm: visitors go back to the real site, and the same wording passes from now on."""
        incident = self._get(incident_id, "watching", "contained", "needs_attention", "patch_ready", "dismissed")
        incident["status"] = "dismissed"
        self.cleared.add(incident["shape"])
        for actor in incident["actors"]:
            self.gateway.quarantine.release(actor["ip"], [actor["session"]] if actor["session"] else ())
        self.memory.forget(incident_id)
        rule = self.policy.excuse(incident, who, whole_field)
        self.store.save(incident, "Marked as a false alarm. Its visitors are back on the real site." + (f" {rule['title']} ({rule['id']})." if rule else ""), who)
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
        if self.remote and not self.gateway.site_up:
            reasons.append({"points": -40, "why": "the site does not answer"})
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

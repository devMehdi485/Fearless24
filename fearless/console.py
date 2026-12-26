"""The SOC console: API and live feed behind the dashboard.

It listens on its own port, on this machine only unless there are accounts, and is not
reachable through the gateway. Actions need a custom header, which a foreign web page
cannot send. With accounts, viewers can look and admins can decide.
"""
import asyncio
import hmac
import json
import time
from functools import partial

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel

from simulator.attacks import SCENARIOS

from . import config, dataset, reports, sandbox
from .accounts import AccountError
from .brain import Conflict
from .codemods import NoFix
from .fleet import FleetError, look_at, snippets
from .github import DeviceSignIn, GitHubError

PAGES = config.ROOT / "dashboard"
EXPORT_FILES = {"report.md", "fix.patch", "pull-request.md", "rule.json", "evidence.json"}
PAGE_FILES = ("app.js", "code.js", "sites.js", "records.js", "style.css")
OPEN = {"/", *("/" + name for name in PAGE_FILES), "/healthz", "/api/session"}  # what somebody needs to sign in
COOKIE = "fearless24_console"


class SignIn(BaseModel):
    name: str
    password: str
    code: str = ""


class Code(BaseModel):
    code: str


class Visitor(BaseModel):
    visitor: str


class Repository(BaseModel):
    repository: str
    branch: str = ""
    auto: bool = False


class Token(BaseModel):
    token: str


class Switch(BaseModel):
    on: bool


class Price(BaseModel):
    credits: float


class Site(BaseModel):
    url: str
    name: str = ""
    domain: str = ""
    mode: str = "observe"
    port: int = 0
    settings: dict = {}
    repository: str = ""
    branch: str = ""
    auto: bool = False


def build(system):
    app = FastAPI(title="Fearless24 console", docs_url=None, redoc_url=None, openapi_url=None)
    brain, store, gateway, policy, accounts = system.brain, system.store, system.gateway, system.policy, system.accounts
    remote, running, guardian, device = system.live.remote, {}, system.guardian, DeviceSignIn()
    fleet = system.fleet

    @app.middleware("http")
    async def protect(request: Request, call_next):
        host = request.headers.get("host", "").rsplit(":", 1)[0]
        if host not in config.CONSOLE_NAMES:
            return JSONResponse({"detail": "Unknown host"}, 403)
        if request.method != "GET" and request.headers.get("x-fearless24") != "console":
            return JSONResponse({"detail": "Missing console header"}, 403)
        if config.CHILD_KEY:  # the process of one site: the console in front has checked who is asking
            if not hmac.compare_digest(request.headers.get("x-fearless24-key", ""), config.CHILD_KEY) and request.url.path != "/healthz":
                return JSONResponse({"detail": "This console answers to the main one only"}, 403)
            user = request.headers.get("x-fearless24-user", "Human"), request.headers.get("x-fearless24-role", "viewer")
        else:
            user = accounts.who(request.cookies.get(COOKIE)) if accounts.needed else ("Human", "admin")
        if request.url.path not in OPEN:
            if user is None:
                return JSONResponse({"detail": "Please sign in"}, 401)
            if config.TWO_FACTOR and accounts.needed and not accounts.with_second(request.cookies.get(COOKIE)) and not request.url.path.startswith("/api/second-factor"):
                return JSONResponse({"detail": "Set up your second factor first", "second_factor": "missing"}, 403)
            if request.method != "GET" and user[1] != "admin" and not request.url.path.startswith("/api/second-factor"):
                return JSONResponse({"detail": "Your account may look, not decide"}, 403)
        request.state.user = user
        response = await call_next(request)
        if request.method != "GET":
            await store.writer.settled()  # what a person decided is confirmed once it is written, or after ten seconds with a warning on the page
        # Attack payloads are displayed here, so the page may run its own script file and nothing else.
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    async def written():
        """Reading the records comes after what is not written yet. This process also serves the visitors, so it must not simply wait."""
        if not await store.writer.settled():
            raise HTTPException(503, "The disk does not answer at the moment")

    def status():
        llm = system.llm
        return {
            "now": time.time(), "health": brain.health(), "totals": store.totals, "overhead_ms": gateway.median_overhead(),
            "seconds": [row for row in store.seconds if row[0] > time.time() - 120],
            "quarantined": gateway.quarantine.active(), "memory": {"engine": system.memory.name, "size": len(system.memory)},
            "bus": {"engine": system.bus.name, "backlog": system.bus.backlog, "dropped": system.bus.dropped},
            "sandbox": system.sandbox_state, "app_version": system.live.version, "running": sorted(running),
            "honeypot": {"people": system.honeypot.people_engine, "bait": len(system.honeypot.bait)},
            "llm": {"enabled": llm.enabled, "allowed": llm.allowed, "today": llm.used, "per_day": config.LLM_PER_DAY, "provider": config.LLM_PROVIDER, "last_error": llm.last_error, "units": llm.budget.total,
                    "in_use": llm.budget.total - llm.budget.free, "waiting": len(llm.budget.waiting), "stats": llm.stats,
                    "models": {"Sentinel": config.SENTINEL_MODEL, "Investigator": config.INVESTIGATOR_MODEL, "Surgeon": config.SURGEON_MODEL}},
            "github": bool((config.GITHUB_REPO or guardian.connection) and guardian.token()), "autopilot": policy.autopilot, "adaption": bool(config.ADAPTION_API_KEY) and not remote,
            "gateway_port": config.GATEWAY_PORT, "mode": policy.mode, "problems": {**gateway.problems, "unwritten": max(store.writer.stuck, system.memory.writer.stuck), "lines_lost": store.writer.lost},
            "site": {"name": config.SITE_NAME, "remote": remote, "url": config.PROTECT_URL, "up": gateway.site_up}, "empty": remote and not config.PROTECT_URL,
            "proofs": {**system.prover.tally, "ms": round(sorted(gateway.held_back)[int(len(gateway.held_back) * 0.95)]) if gateway.held_back else None} if system.prover else None,
            "deployed": None if remote else {"drained": system.live.drained["requests"], "cut": system.live.drained["cut"], "leaving": len(system.live.leaving)},
            "connections": sum(gateway.open.values()), "alerts": {"on": bool(system.alerts.url), "last_error": system.alerts.last_error},
        }

    @app.get("/healthz")
    async def alive():
        return {"ok": True}

    @app.get("/api/session")
    async def session(request: Request):
        user = request.state.user
        return {"needed": accounts.needed, "name": user[0] if user else "", "role": user[1] if user else "", "second_factor": bool(user) and accounts.has_second(user[0]),
                "second_factor_missing": bool(user and config.TWO_FACTOR and accounts.needed and not accounts.has_second(user[0]))}

    @app.post("/api/session")
    async def sign_in(request: Request, given: SignIn):
        address = request.client.host if request.client else ""
        if accounts.too_many(given.name, address):
            raise HTTPException(429, "Too many attempts. Please wait a minute.")
        right = await asyncio.to_thread(accounts.fits, given.password, accounts.stored(given.name))
        if right and not given.code and accounts.has_second(given.name):
            return JSONResponse({"detail": "Type the code of your authenticator app", "code_needed": True}, 401)
        cookie = accounts.sign_in(given.name, address, right, given.code)
        if cookie is None:
            raise HTTPException(401, "The code is wrong or was used already" if right else "The name or the password is wrong")
        reply = JSONResponse({"status": "signed in"})
        reply.set_cookie(COOKIE, cookie, httponly=True, samesite="strict", secure=bool(config.CONSOLE_HTTPS))
        return reply

    @app.delete("/api/session")
    async def sign_out(request: Request):
        accounts.sign_out(request.cookies.get(COOKIE))
        reply = JSONResponse({"status": "signed out"})
        reply.delete_cookie(COOKIE)
        return reply

    @app.post("/api/second-factor/{step}")
    async def second_factor(request: Request, step: str, given: Code | None = None):
        name = request.state.user[0]
        if not accounts.needed:
            raise HTTPException(409, "There are no accounts yet. Create one first: python run.py add-user NAME")
        try:
            if step == "begin":
                return accounts.begin_second(name)
            if step == "confirm" and given:
                if accounts.too_many(name, "second factor"):
                    raise HTTPException(429, "Too many attempts. Please wait a minute.")
                try:
                    return {"spare": accounts.confirm_second(name, given.code)}
                except AccountError:
                    accounts.failed["name " + name].append(time.monotonic())
                    raise
            if step == "end" and given:
                if accounts.too_many(name, "second factor") or not accounts.second_fits(name, given.code):
                    accounts.failed["name " + name].append(time.monotonic())
                    raise AccountError("This code is not right")
                accounts.end_second(name, name)
                return {"status": "removed"}
        except AccountError as error:
            raise HTTPException(409, str(error))
        raise HTTPException(404, "No such step")

    @app.get("/api/state")
    async def state():
        return {"status": status(), "rules": policy.rules, "code": guardian.public(), "sites": fleet.public() if fleet else [], "dataset": store.get("dataset") or {}, "incidents": [store.public(item) for item in store.incidents.values()],
                "traffic": list(store.traffic)[:80], "honeypot": list(system.honeypot.log)[:80]}

    @app.get("/api/stream")
    async def stream(request: Request):
        cookie = request.cookies.get(COOKIE)

        async def feed():
            queue, trapped, ruled = store.listen(), None, ""
            try:
                due = 0.0
                while True:
                    if time.monotonic() >= due:
                        due = time.monotonic() + 1
                        if accounts.needed and not accounts.who(cookie):  # signed out, removed or expired meanwhile
                            return
                        yield f"event: status\ndata: {json.dumps(status())}\n\n"
                        if ruled != (ruled := json.dumps(policy.rules)):
                            yield f"event: rules\ndata: {ruled}\n\n"
                        newest = system.honeypot.log[0]["at"] if system.honeypot.log else None
                        if newest != trapped:
                            trapped = newest
                            yield f"event: honeypot\ndata: {json.dumps(list(system.honeypot.log)[:80])}\n\n"
                    try:
                        kind, data = await asyncio.wait_for(queue.get(), max(0.01, due - time.monotonic()))
                        yield f"event: {kind}\ndata: {json.dumps(data)}\n\n"
                    except asyncio.TimeoutError:
                        pass
            finally:
                store.listeners.discard(queue)

        return StreamingResponse(feed(), media_type="text/event-stream")

    async def decide(action, incident_id, who, **options):
        try:
            result = action(incident_id, who, **options)
            return store.public(await result if asyncio.iscoroutine(result) else result)
        except KeyError:
            raise HTTPException(404, "No such incident")
        except Conflict as error:
            raise HTTPException(409, str(error))
        except (sandbox.SandboxUnavailable, RuntimeError) as error:
            raise HTTPException(503, f"Not deployed: {error}")

    @app.post("/api/incidents/{incident_id}/{action}")
    async def act(request: Request, incident_id: str, action: str):
        who = request.state.user[0]
        if action == "pull-request":
            incident = store.incidents.get(incident_id)
            if not incident or not incident.get("patch") or incident["status"] not in ("patch_ready", "patched") or incident["patch"].get("kind") == "rule":
                raise HTTPException(409, "There is no verified patch to propose")
            try:
                url = await reports.open_pull_request(incident, connection=guardian.connection, token=guardian.token())
            except reports.PullRequestError as error:
                raise HTTPException(409, str(error))
            store.save(incident, f"Pull request opened: {url}", who)
            store.audit(who, f"opened a pull request for {incident_id}", url)
            return {"url": url}
        if action == "excuse-field":
            return await decide(brain.dismiss, incident_id, who, whole_field=True)
        actions = {"approve": brain.approve, "reject": brain.reject, "retry": brain.retry, "dismiss": brain.dismiss, "block": brain.block}
        if action not in actions:
            raise HTTPException(404, "No such action")
        return await decide(actions[action], incident_id, who)

    @app.post("/api/mode/{mode}")
    async def switch(request: Request, mode: str):
        try:
            policy.switch(mode, request.state.user[0])
            system.catch_up()
        except ValueError as error:
            raise HTTPException(404, str(error))
        return {"mode": policy.mode}

    # --- several sites -------------------------------------------------------------------
    @app.get("/api/brief")
    async def brief():
        """The few numbers of one site for the list of all sites."""
        open_ones = [item for item in store.incidents.values() if item["status"] in ("patch_ready", "needs_attention", "watching", "investigating", "patching")]
        return {"mode": policy.mode, "autopilot": policy.autopilot, "health": brain.health()["score"], "threat": brain.health()["threat"], "site_up": gateway.site_up, "requests": store.totals["requests"],
                "stopped": store.totals["trapped"], "would_stop": store.totals["would_stop"], "overhead_ms": gateway.median_overhead(), "decisions": 0 if policy.autopilot else sum(item["status"] == "patch_ready" for item in open_ones), "open": len(open_ones),
                "repository": (guardian.connection or {}).get("name", ""), "findings": sum(item["id"] not in guardian.ignored for item in guardian.result["findings"]),
                "pull_requests": sum(item["status"] == "proposed" for item in guardian.fixes.values())}

    if fleet:
        async def of_fleet(work):
            try:
                return await work
            except KeyError:
                raise HTTPException(404, "No such site")
            except FleetError as error:
                raise HTTPException(409, str(error))

        @app.get("/api/sites")
        async def sites():
            return {"sites": fleet.public(), "main": {**await brief(), "name": config.SITE_NAME, "empty": status()["empty"], "url": config.PROTECT_URL, "port": config.GATEWAY_PORT}}

        @app.post("/api/sites/check")
        async def check_site(given: Site):
            return await of_fleet(look_at(given.url, given.domain))

        @app.post("/api/sites")
        async def add_site(request: Request, given: Site):
            """The whole set-up in one step: the gate in front of the site, and its repository."""
            who = request.state.user
            child = await of_fleet(fleet.add(given.name, given.url, given.domain, given.mode, given.port, given.settings, who[0]))
            answer = {**child.public(), "problem": ""}
            if given.repository:
                reply = await fleet.http.post(f"http://127.0.0.1:{child.console}/api/code/connect", headers=child.headers(who), json={"repository": given.repository, "branch": given.branch, "auto": given.auto})
                if reply.status_code != 200:  # the site is protected all the same
                    answer["problem"] = f"The site is protected, but its repository was not connected: {reply.json().get('detail')}"
            return answer

        @app.get("/api/sites/{site_id}/guide")
        async def guide(site_id: str):
            if site_id not in fleet.children:
                raise HTTPException(404, "No such site")
            return snippets(fleet.children[site_id].site)

        @app.delete("/api/sites/{site_id}")
        async def remove_site(request: Request, site_id: str):
            await of_fleet(fleet.remove(site_id, request.state.user[0]))
            return {"sites": fleet.public()}

        @app.api_route("/api/sites/{site_id}/{path:path}", methods=["GET", "POST", "DELETE"])
        async def other_site(request: Request, site_id: str, path: str):
            reply = await of_fleet(fleet.pass_on(site_id, request, path, request.state.user))
            cookie = request.cookies.get(COOKIE)

            async def body():
                try:
                    async for piece in reply.aiter_raw():
                        if path == "stream" and accounts.needed and not accounts.who(cookie):
                            return
                        yield piece
                except httpx.HTTPError:
                    pass  # the site's process ended or was restarted. The browser connects again by itself
                finally:
                    await reply.aclose()

            kept = {name: value for name, value in reply.headers.items() if name in ("content-type", "content-disposition")}
            return StreamingResponse(body(), reply.status_code, headers=kept)

    @app.post("/api/autopilot")
    async def steer(request: Request, given: Switch):
        policy.steer(given.on, request.state.user[0])
        system.catch_up()
        return {"autopilot": policy.autopilot}

    # --- the site's code ---------------------------------------------------------------
    async def on_github(work):
        try:
            return await work
        except GitHubError as error:
            raise HTTPException(409, str(error))

    async def writable():
        async with guardian.github() as github:
            return {"who": await github.who(), "repositories": await github.repositories()}

    @app.get("/api/code")
    async def code():
        return guardian.public()

    @app.get("/api/code/repositories")
    async def repositories():
        if not guardian.token():
            raise HTTPException(409, "Connect to GitHub first")
        return await on_github(writable())

    @app.post("/api/code/token")
    async def token(request: Request, given: Token):
        """Typed by the person at the console. It is checked, kept in a file on this machine, and never shown again."""
        if config.GITHUB_TOKEN:
            raise HTTPException(409, "The token comes from .env. Change it there")
        before = guardian.token()
        await asyncio.to_thread(guardian.keep_token, given.token.strip())
        try:
            found = await writable()
        except GitHubError as error:
            await asyncio.to_thread(guardian.keep_token, before)
            raise HTTPException(409, str(error))
        store.audit(request.state.user[0], f"connected GitHub as {found['who']}")
        return found

    @app.delete("/api/code/token")
    async def forget_token(request: Request):
        await asyncio.to_thread(guardian.keep_token, "")
        store.audit(request.state.user[0], "removed the GitHub token")
        return guardian.public()

    @app.post("/api/code/sign-in")
    async def begin_sign_in():
        if not config.GITHUB_CLIENT_ID:
            raise HTTPException(409, "Signing in with a code needs GITHUB_CLIENT_ID in .env. A token works without it")
        return await on_github(device.begin())

    @app.post("/api/code/sign-in/check")
    async def finish_sign_in(request: Request):
        found = await on_github(device.finish())
        if found is None:
            return {"waiting": True}
        await asyncio.to_thread(guardian.keep_token, found)
        listed = await on_github(writable())
        store.audit(request.state.user[0], f"connected GitHub as {listed['who']}")
        return listed

    @app.post("/api/code/connect")
    async def connect(request: Request, given: Repository):
        return await on_github(guardian.connect(given.repository, given.branch.strip(), given.auto, request.state.user[0]))

    @app.post("/api/code/disconnect")
    async def disconnect(request: Request):
        guardian.disconnect(request.state.user[0])
        return guardian.public()

    @app.post("/api/code/auto")
    async def automatic(request: Request, given: Switch):
        try:
            guardian.switch(given.on, request.state.user[0])
        except GitHubError as error:
            raise HTTPException(409, str(error))
        return guardian.public()

    @app.post("/api/code/may/{name}")
    async def permit(request: Request, name: str, given: Switch):
        try:
            guardian.permit(name, given.on, request.state.user[0])
        except KeyError:
            raise HTTPException(404, "No such permission")
        return guardian.public()

    @app.post("/api/code/audit")
    async def look_again():
        guardian.spawn(guardian.look(again=True))
        return {"status": "started"}

    @app.post("/api/code/findings/{finding_id}/{action}")
    async def finding(request: Request, finding_id: str, action: str):
        who = request.state.user[0]
        if not any(item["id"] == finding_id for item in guardian.result["findings"]) or action not in ("fix", "ignore"):
            raise HTTPException(404, "No such finding")
        if action == "ignore":
            guardian.ignore(finding_id, who)
        elif not guardian.connection:
            raise HTTPException(409, "Fixes for the demo shop are written when it is attacked. Connect a repository to fix it before that")
        else:
            guardian.spawn(guardian.mend(finding_id, who=who))
        return {"status": "started" if action == "fix" else "ignored"}

    @app.post("/api/code/fixes/{fix_id}/pull-request")
    async def propose(request: Request, fix_id: str):
        if fix_id not in guardian.fixes:
            raise HTTPException(404, "No such fix")
        try:
            fix = await on_github(guardian.propose(fix_id, request.state.user[0]))
        except NoFix as error:
            raise HTTPException(409, str(error))
        return {"url": fix["pull_request"]["url"]}

    @app.get("/api/code/fixes/{fix_id}/patch")
    async def patch(fix_id: str):
        if fix_id not in guardian.fixes:
            raise HTTPException(404, "No such fix")
        return PlainTextResponse(guardian.fixes[fix_id]["diff"], headers={"content-disposition": f'attachment; filename="{fix_id}.patch"'})

    @app.post("/api/rules/{rule_id}/{action}")
    async def change_rule(request: Request, rule_id: str, action: str):
        try:
            policy.change(rule_id, action, request.state.user[0])
        except KeyError:
            raise HTTPException(404, "No such rule")
        except ValueError as error:
            raise HTTPException(404, str(error))
        return {"rules": policy.rules}

    @app.get("/api/rules")
    async def rules():
        return {"rules": policy.rules}

    @app.post("/api/release")
    async def release(request: Request, given: Visitor):
        """Lets an address back in, for the customer who calls because of a block page."""
        visitor = given.visitor.strip()
        gateway.strikes = {key: at for key, at in gateway.strikes.items() if not key.startswith(visitor + "|")}
        sessions = {event["session"] for event in store.history if event["ip"] == visitor and event["session"]}
        if not gateway.quarantine.release(visitor, sessions):
            raise HTTPException(404, "This address is not locked out")
        store.audit(request.state.user[0], f"let {visitor} back in")
        return {"quarantined": gateway.quarantine.active()}

    @app.get("/api/requests/{reference}")
    async def look_up(reference: str):
        """The request behind the reference on a block page."""
        event = next((event for event in store.history if event["id"] == reference.strip().lower()), None)
        if event is None:
            raise HTTPException(404, "No request with this reference is remembered")
        return event

    @app.get("/api/audit")
    async def audit():
        await written()
        whole, count, broken_at = store.audit_intact()
        return {"audit": store.audited(), "accounts": accounts.list(), "intact": whole, "entries": count, "broken_at": broken_at}

    @app.get("/api/audit/export")
    async def audit_export():
        await written()
        return PlainTextResponse("".join(store.audit_lines()), media_type="application/x-ndjson", headers={"content-disposition": "attachment; filename=decisions.jsonl"})

    @app.get("/api/summary")
    async def summary(days: int = 30):
        days = max(1, min(days, 365))
        store.tick()
        await written()
        return PlainTextResponse(reports.summary(store, policy, days), headers={"content-disposition": f'attachment; filename="summary-{days}-days.md"'})

    @app.get("/api/incidents/{incident_id}/files/{name}")
    async def download(incident_id: str, name: str):
        if incident_id not in store.incidents or name not in EXPORT_FILES:
            raise HTTPException(404, "No such file")
        store.writer.leave(partial(reports.export, store.incidents[incident_id]), key=("files", incident_id))
        await written()
        path = config.EXPORTS / incident_id / name
        if not path.exists():
            raise HTTPException(404, "Not available for this incident")
        return FileResponse(path, media_type="text/plain", filename=f"{incident_id}-{name}")

    @app.post("/api/simulate/{name}")
    async def simulate(name: str):
        if remote:  # the exploits are real, and this site belongs to real people
            raise HTTPException(409, "The simulation only runs against the demo shop, never against a real site")
        if name not in SCENARIOS:
            raise HTTPException(404, "No such scenario")
        if name in running:
            raise HTTPException(409, "This scenario is already running")

        async def play():
            try:
                store.emit("simulation", {"name": name, "result": await SCENARIOS[name]()})
            except Exception as error:
                store.emit("simulation", {"name": name, "result": f"Stopped: {type(error).__name__}: {error}"})
            finally:
                running.pop(name, None)

        running[name] = asyncio.create_task(play())
        return {"started": name}

    @app.get("/api/dataset")
    async def training_state():
        return store.get("dataset") or {}

    @app.post("/api/dataset/{action}")
    async def training_data(request: Request, action: str, given: Price | None = None):
        """The way of the examples: export, upload, price, improve, follow, check. Each step is remembered, so a restart loses nothing."""
        known, who = store.get("dataset") or {}, request.state.user[0]
        exported, improved = config.EXPORTS / "sentinel-dataset.jsonl", config.EXPORTS / "sentinel-improved.jsonl"
        if remote and action not in ("export", "check"):
            raise HTTPException(409, "These examples hold what real visitors wrote. They stay on this machine.")
        needed = {"estimate": "dataset_id", "improve": "price", "follow": "result_id", "check": "exported"}.get(action)
        if needed and not known.get(needed):
            raise HTTPException(409, {"dataset_id": "Upload the examples first", "price": "Ask for the price first", "result_id": "Nothing is being improved", "exported": "Export the examples first"}[needed])
        try:
            if action == "export":
                known = {"exported": await asyncio.to_thread(dataset.save, dataset.examples(store), exported) | {"at": time.time()}}  # new examples, so what Adaption has is old
                await asyncio.to_thread(improved.unlink, missing_ok=True)
            elif action == "upload":
                found = await asyncio.to_thread(dataset.upload, exported)
                known = {"exported": known.get("exported") or {}, **found, "uploaded_at": time.time()}
                store.audit(who, "sent the training examples to Adaption", f"{(known['exported'] or {}).get('examples', '?')} examples, dataset {found['dataset_id']}")
            elif action == "estimate":
                known["price"] = await asyncio.to_thread(dataset.estimate, known["dataset_id"])
            elif action == "improve":
                if known.get("result_id"):
                    raise HTTPException(409, "This is running already, or done")
                if given is None or given.credits != known["price"]["credits"]:
                    raise HTTPException(409, "Confirm the price that is shown")
                known |= await asyncio.to_thread(dataset.improve, known["dataset_id"], given.credits)
                store.audit(who, "started an improvement run at Adaption", f"about {given.credits:g} credits")
            elif action == "follow":
                known["result"] = await asyncio.to_thread(dataset.follow, known["result_id"], improved)
            elif action == "check":
                known["check"] = await asyncio.to_thread(dataset.check, improved if (known.get("result") or {}).get("done") and improved.exists() else exported)
            else:
                raise HTTPException(404, "No such action")
        except dataset.UploadError as error:
            raise HTTPException(409, str(error))
        store.put("dataset", known)
        store.emit("dataset", known)
        return known

    @app.post("/api/reset")
    async def reset():
        if remote:
            raise HTTPException(409, "There is no demo to reset")
        if running:
            raise HTTPException(409, "Wait for the simulation to finish")
        await system.reset()
        return {"status": "reset"}

    @app.get("/{name:path}")
    async def page(name: str):
        if name not in ("", *PAGE_FILES):
            raise HTTPException(404)
        return FileResponse(PAGES / (name or "index.html"))

    return app

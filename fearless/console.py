"""The SOC console: API and live feed behind the dashboard.

It listens on its own port on this machine only and is not reachable through the
gateway. Actions need a custom header, which a foreign web page cannot send.
"""
import asyncio
import json
import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse

from simulator.attacks import SCENARIOS

from . import config, dataset, reports, sandbox
from .brain import Conflict

PAGES = config.ROOT / "dashboard"
EXPORT_FILES = {"report.md", "fix.patch", "pull-request.md", "evidence.json"}


def build(system):
    app = FastAPI(title="Fearless24 console", docs_url=None, redoc_url=None, openapi_url=None)
    brain, store, gateway = system.brain, system.store, system.gateway
    running = {}

    @app.middleware("http")
    async def protect(request: Request, call_next):
        host = request.headers.get("host", "").rsplit(":", 1)[0]
        if host not in ("127.0.0.1", "localhost"):
            return JSONResponse({"detail": "Unknown host"}, 403)
        if request.method != "GET" and request.headers.get("x-fearless24") != "console":
            return JSONResponse({"detail": "Missing console header"}, 403)
        response = await call_next(request)
        # Attack payloads are displayed here, so the page may run its own script file and nothing else.
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    def status():
        llm = system.llm
        return {
            "now": time.time(), "health": brain.health(), "totals": store.totals, "overhead_ms": gateway.median_overhead(),
            "seconds": [row for row in store.seconds if row[0] > time.time() - 120],
            "quarantined": gateway.quarantine.active(), "memory": {"engine": system.memory.name, "size": len(system.memory)},
            "bus": {"engine": system.bus.name, "backlog": system.bus.backlog, "dropped": system.bus.dropped},
            "sandbox": system.sandbox_state, "app_version": system.live.version, "running": sorted(running),
            "honeypot": {"people": system.honeypot.people_engine, "bait": len(system.honeypot.bait)},
            "llm": {"enabled": llm.enabled, "provider": config.LLM_PROVIDER, "last_error": llm.last_error, "units": llm.budget.total,
                    "in_use": llm.budget.total - llm.budget.free, "waiting": len(llm.budget.waiting), "stats": llm.stats,
                    "models": {"Sentinel": config.SENTINEL_MODEL, "Investigator": config.INVESTIGATOR_MODEL, "Surgeon": config.SURGEON_MODEL}},
            "github": bool(config.GITHUB_REPO and config.GITHUB_TOKEN), "adaption": bool(config.ADAPTION_API_KEY),
            "gateway_port": config.GATEWAY_PORT,
        }

    @app.get("/api/state")
    async def state():
        return {"status": status(), "incidents": [store.public(item) for item in store.incidents.values()],
                "traffic": list(store.traffic)[:80], "honeypot": list(system.honeypot.log)[:80]}

    @app.get("/api/stream")
    async def stream():
        async def feed():
            queue, trapped = store.listen(), None
            try:
                due = 0.0
                while True:
                    if time.monotonic() >= due:
                        due = time.monotonic() + 1
                        yield f"event: status\ndata: {json.dumps(status())}\n\n"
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

    async def decide(action, incident_id):
        try:
            result = action(incident_id)
            return store.public(await result if asyncio.iscoroutine(result) else result)
        except KeyError:
            raise HTTPException(404, "No such incident")
        except Conflict as error:
            raise HTTPException(409, str(error))
        except (sandbox.SandboxUnavailable, RuntimeError) as error:
            raise HTTPException(503, f"Not deployed: {error}")

    @app.post("/api/incidents/{incident_id}/{action}")
    async def act(incident_id: str, action: str):
        if action == "pull-request":
            incident = store.incidents.get(incident_id)
            if not incident or not incident.get("patch") or incident["status"] not in ("patch_ready", "patched"):
                raise HTTPException(409, "There is no verified patch to propose")
            try:
                url = await reports.open_pull_request(incident)
            except reports.PullRequestError as error:
                raise HTTPException(409, str(error))
            store.save(incident, f"Pull request opened: {url}", "Human")
            return {"url": url}
        actions = {"approve": brain.approve, "reject": brain.reject, "retry": brain.retry, "dismiss": brain.dismiss}
        if action not in actions:
            raise HTTPException(404, "No such action")
        return await decide(actions[action], incident_id)

    @app.get("/api/incidents/{incident_id}/files/{name}")
    async def download(incident_id: str, name: str):
        if incident_id not in store.incidents or name not in EXPORT_FILES:
            raise HTTPException(404, "No such file")
        path = reports.export(store.incidents[incident_id]) / name
        if not path.exists():
            raise HTTPException(404, "Not available for this incident")
        return FileResponse(path, media_type="text/plain", filename=f"{incident_id}-{name}")

    @app.post("/api/simulate/{name}")
    async def simulate(name: str):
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

    @app.post("/api/dataset/{action}")
    async def training_data(action: str):
        if action == "export":
            return dataset.export(store, config.EXPORTS / "sentinel-dataset.jsonl")
        if action == "upload":
            try:
                return await asyncio.to_thread(dataset.upload, config.EXPORTS / "sentinel-dataset.jsonl")
            except dataset.UploadError as error:
                raise HTTPException(409, str(error))
        raise HTTPException(404, "No such action")

    @app.post("/api/reset")
    async def reset():
        if running:
            raise HTTPException(409, "Wait for the simulation to finish")
        await system.reset()
        return {"status": "reset"}

    @app.get("/{name:path}")
    async def page(name: str):
        if name not in ("", "app.js", "style.css"):
            raise HTTPException(404)
        return FileResponse(PAGES / (name or "index.html"))

    return app

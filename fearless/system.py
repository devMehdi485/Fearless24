"""Wires all layers together and owns their life cycle."""
import asyncio
import hashlib
import logging
import shutil
import socket
import sys
import threading
import time
from functools import partial

import uvicorn

from target_app import seed

from . import bus as event_bus
from . import config, door, sandbox, source, websocket
from .accounts import Accounts
from .alerts import Alerts
from .brain import Brain
from .fleet import Fleet, wait_for_end
from .gateway import Gateway
from .guardian import Guardian
from .honeypot import Honeypot
from .llm import ModelClient
from .memory import ImmuneMemory
from .policy import Habits, Policy
from .proof import Prover
from .store import Store
from .targets import LiveApp, RemoteSite

log = logging.getLogger("fearless")
ORIGINAL = config.ROOT / "target_app" / "app.py"


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()[:16]


class System:
    def __init__(self):
        self.sandbox_state = {"ready": False, "detail": "Starting"}
        self.background = []

    async def start(self, llm=None):
        config.DATA.mkdir(parents=True, exist_ok=True)
        config.EXPORTS.mkdir(parents=True, exist_ok=True)
        self.store = Store(config.DATA / "fearless.db")
        self.accounts = Accounts(self.store)
        if config.CONSOLE_HOST not in ("127.0.0.1", "::1", "localhost") and not self.accounts.needed:
            raise SystemExit("The console would be open to the network. Create an account first: python run.py add-user NAME")
        if config.GATEWAY_HOST not in ("127.0.0.1", "::1", "localhost") and not config.PROTECT_URL and config.DEMO:
            raise SystemExit("The demo shop is vulnerable on purpose, so it stays on this computer. Set PROTECT_URL to protect a real site, or DEMO=0 to add sites in the console.")
        self.live_db, original = config.DATA / "live.db", ""
        if config.PROTECT_URL or not config.DEMO:
            self.live = RemoteSite(config.PROTECT_URL)
        else:
            await sandbox.sweep()
            original = self._demo_shop()
        self.policy, self.alerts = Policy(self.store), Alerts()
        self.llm = llm or ModelClient(store=self.store)
        self.memory = ImmuneMemory(config.QDRANT_URL, config.DATA / "memory")
        self.bus = await event_bus.connect(config.REDIS_URL)
        self.honeypot = Honeypot(self.llm, self.live_db, self.store.writer)
        await asyncio.gather(self.live.start(), self.honeypot.start(original))
        self.prover = Prover(original, self.honeypot.ordinary) if original else None
        self.gateway = Gateway(self.live, self.honeypot, self.memory, self.bus, self.policy, self.prover)
        self.brain = Brain(self.live, self.gateway, self.memory, self.store, self.llm, self.policy)
        self.brain.news = self.alerts.incident
        local = None if self.live.remote else lambda: {config.GITHUB_FILE: self.live.source}
        self.fleet = None if config.CHILD_KEY else Fleet(self.store)  # the process of one site looks after no others
        self.guardian = self.brain.guardian = Guardian(self.store, self.llm, self.alerts, self.store.history, local, alone=lambda: self.policy.autopilot and not self.policy.observing)
        self.background = [asyncio.create_task(item) for item in (
            self.bus.consume(self._consume), self._watch_sandbox(), self.honeypot.invent_people(), self.alerts.run(), self._upkeep(), self.guardian.run(), *([self.fleet.run()] if self.fleet else []))]
        self.brain.resume()
        return self

    def _demo_shop(self):
        if not self.live_db.exists() or seed.outdated(self.live_db):  # a newer shop has new tables, and its people are invented anyway
            seed.create(self.live_db, seed.fake_people(200, seed=1))
        # Approved patches survive a restart. The original in target_app/ is never modified.
        original, deployed = ORIGINAL.read_text(encoding="utf-8"), config.DATA / "deployed_app.py"
        patched = [item for item in self.store.incidents.values() if item["status"] == "patched" and (item.get("patch") or {}).get("handler")]
        code = original
        if deployed.exists():
            code = deployed.read_text(encoding="utf-8")
            if self.store.get("shop_version") not in (None, digest(original)) or not {item.name for item in source.handlers(original)} <= {item.name for item in source.handlers(code)}:
                code = self._carry_over(original, patched)
                deployed.write_text(code, encoding="utf-8")
        self.store.put("shop_version", digest(original))
        self.live = LiveApp(code, self.live_db, seed.files("nova-supplier-demo"))
        self.live.version += len(patched) if deployed.exists() else 0  # count on from where the last run stopped
        return original

    def _carry_over(self, code, patched):
        """The shop itself was updated. Every patch that still fits goes on top of the new code, the others are written again."""
        for incident in patched:
            patch, handler = incident["patch"], source.handler_named(code, incident["patch"]["handler"])
            try:
                if handler is None or handler.source != patch["base_function"]:
                    raise source.PatchRejected("the function changed")
                code = source.splice(code, patch["handler"], patch["imports"], patch["helpers"], patch["function"])
            except source.PatchRejected as error:
                incident["status"] = "patching"
                self.store.save(incident, f"The shop was updated and this patch no longer fits: {error}. It is written again.", "System")
        return code

    async def _upkeep(self):
        """Once a minute: write statistics and habits, watch whether the site answers, delete what is too old."""
        was_up, cleaned = True, 0.0
        while True:
            await asyncio.sleep(config.UPKEEP_SECONDS)
            try:
                self.store.tick()
                self.policy.tick()
                self.catch_up(code=False)
                if self.gateway.site_up != was_up:
                    was_up = self.gateway.site_up
                    self.alerts.tell("site_up" if was_up else "site_down")
                if config.RETENTION_DAYS and time.monotonic() - cleaned > 86400:
                    cleaned = time.monotonic()
                    for incident in self.store.forget(config.RETENTION_DAYS):
                        self.store.writer.leave(partial(shutil.rmtree, config.EXPORTS / incident["id"], ignore_errors=True))
                    self.store.writer.leave(partial(self.honeypot.forget, config.RETENTION_DAYS))
            except Exception:
                log.exception("The upkeep did not finish and runs again in a minute")

    def catch_up(self, code=True):
        """Fixes that waited for a person or for another try go live now, if the switch is on auto-patch."""
        if self.policy.autopilot:
            self.brain._spawn(self.brain.catch_up())
            if code and self.guardian.connection:
                self.guardian.spawn(self.guardian.follow())

    async def _consume(self, event):
        try:
            await self.brain.handle(event)
        except Exception:  # one odd event must not stop the brain
            log.exception("Event %s could not be handled", event.get("id"))

    async def _watch_sandbox(self):
        if self.live.remote:
            self.sandbox_state = {"ready": False, "detail": "Not needed, rules are tested on recorded requests"}
            await sandbox.sweep()  # a workshop that was cut short
            return
        while True:
            try:
                await sandbox.prepare()
                sandbox.judges().keep(config.WARM_SANDBOXES)
                if not self.prover.sharp:
                    self.sandbox_state = {"ready": False, "detail": "Trying out what the fields of the site can do"}
                    await self.prover.learn(self.store)
                self.sandbox_state = {"ready": True, "detail": "Docker, no network, read-only"}
            except sandbox.SandboxUnavailable as error:
                self.sandbox_state = {"ready": False, "detail": str(error)}
            await asyncio.sleep(30)

    async def reset(self):
        """Back to the vulnerable original, with an empty memory. For repeating the demo, never for a real site."""
        if self.live.remote:
            raise RuntimeError("There is no demo to reset")
        await self.brain.close()
        self.store.reset()
        self.memory.forget_all()
        self.brain.cleared.clear()
        self.brain.sentinel.seen.clear()
        self.gateway.quarantine.until.clear()
        self.gateway.strikes.clear()
        self.prover.forget()
        self.gateway.behaviour.clear()
        self.gateway.leaks.clear()
        self.policy.rules.clear()
        self.policy.habits = Habits()
        self.honeypot.reset()
        (config.DATA / "deployed_app.py").unlink(missing_ok=True)
        await self.live.stop()
        await self.honeypot.stop()
        seed.create(self.live_db, seed.fake_people(200, seed=1))
        self.live.current.source = ORIGINAL.read_text(encoding="utf-8")
        self.live.version = 1
        await asyncio.gather(self.live.start(), self.honeypot.start(self.live.source))

    async def stop(self):
        for task in self.background:
            task.cancel()
        await asyncio.gather(*self.background, return_exceptions=True)
        if self.fleet:
            await self.fleet.close()
        await self.brain.close()
        await self.guardian.close()
        await self.bus.close()
        await sandbox.judges().close()
        await asyncio.gather(self.live.stop(), self.honeypot.stop())
        await self.gateway.close()
        await self.llm.close()
        await self.alerts.close()
        self.policy.tick()
        self.store.close()
        self.memory.close()


async def serve():
    sys.setswitchinterval(0.0005)  # a long check in a thread gives way to other visitors ten times sooner than usual
    from .console import build

    system = await System().start()
    encrypted = {"ssl_certfile": config.TLS_CERT, "ssl_keyfile": config.TLS_KEY} if config.TLS_CERT and config.TLS_KEY else {}
    servers = [
        # Fearless24 decides itself which proxy to believe, so uvicorn must leave the visitor's address alone.
        uvicorn.Server(uvicorn.Config(app, host=host, port=port, log_level="warning", access_log=False, server_header=False, date_header=True,
                                      proxy_headers=False, timeout_graceful_shutdown=2, timeout_keep_alive=75, http=http, ws=live, **tls))
        for app, host, port, http, live, tls in ([(system.gateway.app, config.GATEWAY_HOST, config.GATEWAY_PORT, door.protocol(system.gateway), websocket.protocol(system.gateway), encrypted)] if system.live.url else [])
        + [(build(system), config.CONSOLE_HOST, config.CONSOLE_PORT, "h11", "none", {} if config.CONSOLE_HOST in ("127.0.0.1", "::1", "localhost") else encrypted)]
    ]
    if config.PROTECT_URL or config.DEMO:
        print(f"\n  {config.SITE_NAME}, protected:  {'https' if encrypted else 'http'}://{config.GATEWAY_HOST}:{config.GATEWAY_PORT}")
    print(f"  SOC dashboard:       http://{config.CONSOLE_HOST}:{config.CONSOLE_PORT}\n")
    if config.PROTECT_URL:
        print(f"  Real site:        {config.PROTECT_URL}\n  Mode:             {system.policy.mode}")
    print("  Agents:           " + (f"models on {config.LLM_PROVIDER}" if system.llm.enabled else "rules only (no model key in .env)" if system.llm.allowed
                                    else "rules only (MODELS_SEE_TRAFFIC is not set)"))
    print(f"  Event bus:        {system.bus.name}\n  Immune memory:    {system.memory.name}\n\n  Ctrl+C stops everything.\n", flush=True)
    tasks = []
    for server in servers:
        handed_over = [socket.socket(fileno=int(config.GATEWAY_SOCKET))] if config.GATEWAY_SOCKET and server.config.port == config.GATEWAY_PORT else None
        tasks.append(asyncio.create_task(server.serve(sockets=handed_over)))
    if config.CHILD_KEY:
        ended, loop = asyncio.Event(), asyncio.get_running_loop()
        threading.Thread(target=lambda: (wait_for_end(), loop.call_soon_threadsafe(ended.set)), daemon=True).start()
        tasks.append(asyncio.create_task(ended.wait()))
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for server in servers:
            server.should_exit = True
        await asyncio.gather(*tasks, return_exceptions=True)
        await system.stop()

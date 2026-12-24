"""Wires all layers together and owns their life cycle."""
import asyncio
import logging

import uvicorn

from target_app import seed

from . import bus as event_bus
from . import config, sandbox
from .brain import Brain
from .gateway import Gateway
from .honeypot import Honeypot
from .llm import ModelClient
from .memory import ImmuneMemory
from .store import Store
from .targets import LiveApp

log = logging.getLogger("fearless")
ORIGINAL = config.ROOT / "target_app" / "app.py"


class System:
    def __init__(self):
        self.sandbox_state = {"ready": False, "detail": "Starting"}
        self.background = []

    async def start(self, llm=None):
        config.DATA.mkdir(parents=True, exist_ok=True)
        config.EXPORTS.mkdir(parents=True, exist_ok=True)
        self.live_db = config.DATA / "live.db"
        if not self.live_db.exists():
            seed.create(self.live_db, seed.fake_people(200, seed=1))
        # Approved patches survive a restart. The original in target_app/ is never modified.
        deployed = config.DATA / "deployed_app.py"
        original = ORIGINAL.read_text(encoding="utf-8")
        self.llm = llm or ModelClient()
        self.store = Store(config.DATA / "fearless.db")
        self.memory = ImmuneMemory(config.QDRANT_URL, config.DATA / "memory")
        self.bus = await event_bus.connect(config.REDIS_URL)
        self.live = LiveApp(deployed.read_text(encoding="utf-8") if deployed.exists() else original, self.live_db)
        if deployed.exists():  # count on from where the last run stopped
            self.live.version += sum(item["status"] == "patched" for item in self.store.incidents.values())
        self.honeypot = Honeypot(self.llm, self.live_db)
        await asyncio.gather(self.live.start(), self.honeypot.start(original))
        self.gateway = Gateway(self.live, self.honeypot, self.memory, self.bus)
        self.brain = Brain(self.live, self.gateway, self.memory, self.store, self.llm)
        self.background = [asyncio.create_task(item) for item in (
            self.bus.consume(self._consume), self._watch_sandbox(), self.honeypot.invent_people())]
        self.brain.resume()
        return self

    async def _consume(self, event):
        try:
            await self.brain.handle(event)
        except Exception:  # one odd event must not stop the brain
            log.exception("Event %s could not be handled", event.get("id"))

    async def _watch_sandbox(self):
        while True:
            try:
                await sandbox.prepare()
                self.sandbox_state = {"ready": True, "detail": "Docker, no network, read-only"}
            except sandbox.SandboxUnavailable as error:
                self.sandbox_state = {"ready": False, "detail": str(error)}
            await asyncio.sleep(30)

    async def reset(self):
        """Back to the vulnerable original, with an empty memory. For repeating the demo."""
        await self.brain.close()
        self.store.reset()
        self.memory.forget_all()
        self.brain.cleared.clear()
        self.brain.sentinel.seen.clear()
        self.gateway.quarantine.until.clear()
        self.gateway.behaviour.__init__()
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
        await self.brain.close()
        await self.bus.close()
        await asyncio.gather(self.live.stop(), self.honeypot.stop())
        await self.gateway.close()
        await self.llm.close()
        self.memory.close()
        self.store.close()


async def serve():
    from .console import build

    system = await System().start()
    servers = [
        uvicorn.Server(uvicorn.Config(app, host=config.HOST, port=port, log_level="warning", access_log=False, server_header=False,
                                      timeout_graceful_shutdown=2))
        for app, port in ((system.gateway.app, config.GATEWAY_PORT), (build(system), config.CONSOLE_PORT))
    ]
    print(f"\n  Shop, protected:  http://{config.HOST}:{config.GATEWAY_PORT}\n  SOC dashboard:    http://{config.HOST}:{config.CONSOLE_PORT}\n")
    print("  Agents:           " + (f"models on {config.LLM_PROVIDER}" if system.llm.enabled else "rules and codemods only (no OPENROUTER_API_KEY in .env)"))
    print(f"  Event bus:        {system.bus.name}\n  Immune memory:    {system.memory.name}\n\n  Ctrl+C stops everything.\n", flush=True)
    tasks = [asyncio.create_task(server.serve()) for server in servers]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for server in servers:
            server.should_exit = True
        await asyncio.gather(*tasks, return_exceptions=True)
        await system.stop()

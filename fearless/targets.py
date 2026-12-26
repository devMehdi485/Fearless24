"""Runs the protected app and swaps in patched versions without downtime."""
import asyncio
import itertools
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from . import programs
from .config import CONSOLE_PORT, DATA, DRAIN_SECONDS, GATEWAY_PORT, HOST

# The app exits when its stdin closes, so it can never outlive Fearless24.
LAUNCH = (
    "import os,sys,threading,uvicorn\n"
    "threading.Thread(target=lambda:(sys.stdin.read(),os._exit(0)),daemon=True).start()\n"
    f"uvicorn.run('app:app',host='{HOST}',port=int(sys.argv[1]),log_level='critical')\n"
)
# The app never sees Fearless24's own keys.
PASSED_ON = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "HOME", "USERPROFILE", "LANG", "VIRTUAL_ENV")


class Toolbox:
    """The locked container that holds the files and the shell of a shop. The shop's weak spots are real, so what they
    reach must not be this computer. It has no network and no rights, and ends together with Fearless24."""

    # Runs one command per line, side by side. Ends when it hears nothing for two minutes.
    KEEPER = """import json, os, select, subprocess, sys, threading
quiet = threading.Lock()
def work(number, arguments):
    try:
        done = subprocess.run(arguments, stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
        code, text = done.returncode, done.stdout[:20000].decode("utf-8", "replace")
    except Exception:
        code, text = None, ""
    with quiet:
        print(json.dumps([number, code, text]), flush=True)
heard, first = b"", True
while select.select([0], [], [], 120)[0] and (piece := os.read(0, 65536)):
    *lines, heard = (heard + piece).split(b"\\n")
    for line in filter(bytes.strip, lines):
        if first:
            for name, text in json.loads(line).items():
                path = os.path.join("/srv/shop", name)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                open(path, "w").write(text)
            first = False
        else:
            threading.Thread(target=work, args=json.loads(line), daemon=True).start()
"""
    BEAT = 30

    def __init__(self, label, files):
        self.name, self.files = f"fearless24-{label}-{secrets.token_hex(4)}", files
        self.process = self.beat = self.answers = self.door = None
        self.key, self.port, self.numbers, self.waiting = secrets.token_hex(16), 0, itertools.count(1), {}

    @property
    def settings(self):
        return {"NOVASHOP_FILES": "/srv/shop", "NOVASHOP_TOOLS": json.dumps(["door", str(self.port), self.key])}

    async def open(self):
        """The door the shop knocks at, on this computer only. It can be used before the container is there."""
        self.door = await asyncio.start_server(self._serve, HOST, 0, limit=2**20)
        self.port = self.door.sockets[0].getsockname()[1]

    async def _serve(self, reader, writer):
        number = next(self.numbers)
        try:
            key, *arguments = json.loads(await asyncio.wait_for(reader.readline(), 5))
            if not secrets.compare_digest(str(key), self.key) or not self.process or self.process.returncode is not None:
                return
            answer = self.waiting[number] = asyncio.get_running_loop().create_future()
            self.process.stdin.write(json.dumps([number, arguments]).encode() + b"\n")
            writer.write(json.dumps(await asyncio.wait_for(answer, 12)).encode())
            await writer.drain()
        except (ValueError, TypeError, OSError, asyncio.TimeoutError):
            pass  # the shop hears nothing and says that the service is closed
        finally:
            self.waiting.pop(number, None)
            writer.close()

    async def _listen(self, process):
        while line := await process.stdout.readline():
            number, code, text = json.loads(line)
            waiting = self.waiting.get(number)
            if waiting and not waiting.done():
                waiting.set_result([code, text])
        if process is self.process and self.door:  # somebody ended it from inside. The shop gets a new one
            await asyncio.sleep(1)
            await self.start()

    async def start(self):
        """Without Docker the shop's file and delivery pages stay closed. Everything else works."""
        from . import sandbox

        try:
            tag = await sandbox.prepare()
            if self.beat:
                self.beat.cancel()
                self.name = self.name.rpartition("-")[0] + "-" + secrets.token_hex(4)
            self.process = await programs.start(
                "docker", "run", "--name", self.name, *sandbox.LIMITS, "--tmpfs", "/srv/shop:size=4m,mode=1777", tag, "python", "-c", self.KEEPER,
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, limit=2**20)
            self.answers = asyncio.create_task(self._listen(self.process))
            self.process.stdin.write(json.dumps(self.files).encode() + b"\n")
            await self.process.stdin.drain()
            self.beat = asyncio.create_task(self._beat(self.process.stdin))
        except (sandbox.SandboxUnavailable, OSError):
            pass

    async def _beat(self, stdin):
        while not stdin.is_closing():
            await asyncio.sleep(self.BEAT)
            try:
                stdin.write(b"\n")
                await stdin.drain()
            except (ConnectionError, OSError):
                return

    async def stop(self):
        if self.door:
            self.door.close()
            self.door = None
        if self.process:
            for task in (self.beat, self.answers):
                if task:
                    task.cancel()
            self.process.stdin.close()
            try:
                await asyncio.wait_for(self.process.wait(), 10)
            except asyncio.TimeoutError:
                self.process.kill()
            self.process = None


class AppProcess:
    def __init__(self, label, source, database, settings=None):
        self.label, self.source, self.database, self.settings = label, source, Path(database), settings or {}
        self.process = self.folder = None
        self.url = ""
        self.requests = 0  # that are still being answered

    async def start(self):
        base = DATA / "run"
        base.mkdir(parents=True, exist_ok=True)
        self.folder = Path(tempfile.mkdtemp(prefix=self.label + "-", dir=base))
        (self.folder / "app.py").write_text(self.source, encoding="utf-8")
        with socket.socket() as probe:
            probe.bind((HOST, 0))
            port = probe.getsockname()[1]
        env = {key: value for key, value in os.environ.items() if key.upper() in PASSED_ON}
        env.update(NOVASHOP_DB=str(self.database.resolve()), PYTHONDONTWRITEBYTECODE="1", **self.settings)
        self.process = subprocess.Popen(
            [sys.executable, "-c", LAUNCH, str(port)], cwd=self.folder, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.url = f"http://{HOST}:{port}"
        async with httpx.AsyncClient(trust_env=False, timeout=2, verify=False) as client:  # plain local HTTP
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline and self.process.poll() is None:
                try:
                    if (await client.get(self.url + "/health")).status_code == 200:
                        return self
                except httpx.TransportError:
                    await asyncio.sleep(0.1)
        await self.stop()
        raise RuntimeError(f"{self.label} did not start")

    async def stop(self):
        if self.process:
            self.process.stdin.close()
            try:
                await asyncio.to_thread(self.process.wait, 5)
            except subprocess.TimeoutExpired:
                self.process.kill()
            self.process = None
        if self.folder:
            shutil.rmtree(self.folder, ignore_errors=True)
            self.folder = None


class RemoteSite:
    """A site that runs elsewhere, in whatever language. Its code is out of reach, so it gets rules instead of patches."""

    remote, source, version = True, "", 0

    def __init__(self, url):
        self.url = url
        if not url:  # no site yet, they are added in the console
            return
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.path or parts.query:
            raise SystemExit("PROTECT_URL must look like http://127.0.0.1:3000 or https://origin.example.com, without a path")
        if parts.hostname in (HOST, "localhost") and (parts.port or 80) in (GATEWAY_PORT, CONSOLE_PORT):
            raise SystemExit("PROTECT_URL points at Fearless24 itself. It must be the address of the site behind it.")

    @staticmethod
    def busy():
        return lambda: None

    async def start(self):
        pass

    async def stop(self):
        pass


class LiveApp:
    """The app visitors reach. deploy() starts the new version, switches over, then stops the old one."""

    remote = False

    def __init__(self, source, database, files=None):
        self.database = Path(database)
        self.toolbox = Toolbox("shop", files) if files else None
        self.settings = self.toolbox.settings if files else {}
        self.current = AppProcess("live", source, database, self.settings)
        self.version = 1
        self.lock = asyncio.Lock()
        self.leaving = set()
        self.drained = {"requests": 0, "cut": 0}  # what old versions still answered after a deployment

    @property
    def source(self):
        return self.current.source

    @property
    def url(self):
        return self.current.url

    def busy(self):
        """Counts a request in, and returns what counts it out again."""
        process, over = self.current, []
        process.requests += 1

        def done():
            if not over:
                over.append(True)
                process.requests -= 1
        return done

    async def start(self):
        if self.toolbox:
            await self.toolbox.open()
            self.settings.update(self.toolbox.settings)  # the running version and every later one share these
            self.box = asyncio.create_task(self.toolbox.start())
        await self.current.start()

    async def deploy(self, source):
        async with self.lock:
            candidate = AppProcess("live", source, self.database, self.settings)
            await candidate.start()  # raises, and changes nothing, if the new version is broken
            previous, self.current = self.current, candidate
            self.version += 1
        task = asyncio.create_task(self._leave(previous))
        self.leaving.add(task)
        task.add_done_callback(self.leaving.discard)

    async def _leave(self, previous):
        """New requests already go to the new version. The old one answers what it has begun, then it ends."""
        self.drained["requests"] += previous.requests
        deadline = time.monotonic() + DRAIN_SECONDS
        try:
            await asyncio.sleep(0.2)
            while previous.requests and time.monotonic() < deadline:
                await asyncio.sleep(0.1)
        finally:
            self.drained["cut"] += previous.requests
            await asyncio.shield(previous.stop())

    async def stop(self):
        for task in self.leaving:
            task.cancel()
        await asyncio.gather(*self.leaving, return_exceptions=True)
        await self.current.stop()
        if self.toolbox:
            await asyncio.gather(self.box, return_exceptions=True)
            await self.toolbox.stop()

"""Runs the protected app and swaps in patched versions without downtime."""
import asyncio
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from .config import CONSOLE_PORT, DATA, GATEWAY_PORT, HOST

# The app exits when its stdin closes, so it can never outlive Fearless24.
LAUNCH = (
    "import os,sys,threading,uvicorn\n"
    "threading.Thread(target=lambda:(sys.stdin.read(),os._exit(0)),daemon=True).start()\n"
    f"uvicorn.run('app:app',host='{HOST}',port=int(sys.argv[1]),log_level='critical')\n"
)
# The app never sees Fearless24's own keys.
PASSED_ON = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "HOME", "USERPROFILE", "LANG", "VIRTUAL_ENV")


class AppProcess:
    def __init__(self, label, source, database):
        self.label, self.source, self.database = label, source, Path(database)
        self.process = self.folder = None
        self.url = ""

    async def start(self):
        base = DATA / "run"
        base.mkdir(parents=True, exist_ok=True)
        self.folder = Path(tempfile.mkdtemp(prefix=self.label + "-", dir=base))
        (self.folder / "app.py").write_text(self.source, encoding="utf-8")
        with socket.socket() as probe:
            probe.bind((HOST, 0))
            port = probe.getsockname()[1]
        env = {key: value for key, value in os.environ.items() if key.upper() in PASSED_ON}
        env.update(NOVASHOP_DB=str(self.database.resolve()), PYTHONDONTWRITEBYTECODE="1")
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
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.path or parts.query:
            raise SystemExit("PROTECT_URL must look like http://127.0.0.1:3000 or https://origin.example.com, without a path")
        if parts.hostname in (HOST, "localhost") and (parts.port or 80) in (GATEWAY_PORT, CONSOLE_PORT):
            raise SystemExit("PROTECT_URL points at Fearless24 itself. It must be the address of the site behind it.")
        self.url = url

    async def start(self):
        pass

    async def stop(self):
        pass


class LiveApp:
    """The app visitors reach. deploy() starts the new version, switches over, then stops the old one."""

    remote = False

    def __init__(self, source, database):
        self.database = Path(database)
        self.current = AppProcess("live", source, database)
        self.version = 1
        self.lock = asyncio.Lock()

    @property
    def source(self):
        return self.current.source

    @property
    def url(self):
        return self.current.url

    async def start(self):
        await self.current.start()

    async def deploy(self, source):
        async with self.lock:
            candidate = AppProcess("live", source, self.database)
            await candidate.start()  # raises, and changes nothing, if the new version is broken
            previous, self.current = self.current, candidate
            self.version += 1
        await asyncio.sleep(0.5)  # let requests already in flight finish
        await previous.stop()

    async def stop(self):
        await self.current.stop()

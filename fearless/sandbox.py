"""Runs the patch judge in a locked-down container.

No network, read-only file system, no privileges, capped memory, CPU and processes.
There is deliberately no fallback that runs AI-written code on the host: without
Docker a patch stays unverified and cannot be approved.
"""
import asyncio
import hashlib
import json
import secrets
import weakref

from . import programs
from .config import DATA, ROOT

SANDBOX_DIR = ROOT / "sandbox"
TARGET_DIR = ROOT / "target_app"
TIMEOUT = 90
OWNER = hashlib.sha256(str(DATA.resolve()).encode()).hexdigest()[:12]  # tells the containers of this installation from others
LIMITS = [
    "--label", f"fearless24={OWNER}", "--rm", "-i", "--network", "none", "--read-only", "--tmpfs", "/work:size=64m,mode=1777", "--memory", "512m",
    "--memory-swap", "512m", "--cpus", "2", "--pids-limit", "256", "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
]

_locks = weakref.WeakKeyDictionary()


def _lock(name):
    """The locks of the running event loop, because asyncio locks cannot be shared between loops."""
    locks = _locks.setdefault(asyncio.get_running_loop(), {})
    if not locks:
        locks.update(slots=asyncio.Semaphore(2), proofs=asyncio.Semaphore(3), build=asyncio.Lock())  # a visitor's proof never waits for a patch
    return locks[name]


class SandboxUnavailable(Exception):
    pass


def image_tag():
    digest = hashlib.sha256()
    for name in ("Dockerfile", "runner.py", "visitor.py"):
        digest.update((SANDBOX_DIR / name).read_bytes().replace(b"\r\n", b"\n"))
    return f"fearless24-sandbox:{digest.hexdigest()[:12]}"


async def _docker(*args, stdin=None, timeout=30):
    try:
        process = await programs.start(
            "docker", *args, stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError as error:
        raise SandboxUnavailable("Docker is not installed") from error
    try:
        out, err = await asyncio.wait_for(process.communicate(stdin), timeout)
    except asyncio.TimeoutError as error:
        process.kill()
        await process.wait()
        raise SandboxUnavailable(f"docker {args[0]} took longer than {timeout} s") from error
    return process.returncode, out.decode(errors="replace"), err.decode(errors="replace")


async def prepare():
    """Builds the image if it is missing. Returns its tag."""
    async with _lock("build"):
        tag = image_tag()
        code, _, err = await _docker("image", "inspect", tag)
        if code == 0:
            return tag
        if "no such image" not in err.lower() and "no such object" not in err.lower():
            raise SandboxUnavailable("Docker is not running")
        code, _, err = await _docker("build", "-q", "-t", tag, str(SANDBOX_DIR), timeout=300)
        if code:
            raise SandboxUnavailable("the sandbox image did not build: " + err.strip()[-300:])
        return tag


class Judges:
    """Containers that have loaded everything and wait for a job, so that a verdict takes half a second.

    A judge takes the next job as long as nothing foreign ran inside. Once a visitor's text got to a shell, or a patch was
    tried, it is thrown away: whatever ran there could have changed it."""

    SPARE = 2  # judges beyond the reserve that stay after a rush

    def __init__(self):
        self.idle, self.starting, self.wanted, self.asking, self.error = [], set(), 0, 0, ""
        self.news = asyncio.Condition()

    async def _start(self):
        judge, error = None, ""
        try:
            name = "fearless24-judge-" + secrets.token_hex(6)
            process = await programs.start("docker", "run", "--name", name, *LIMITS, await prepare(), limit=2**24,
                                           stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            process.container = name
            try:
                line = await asyncio.wait_for(process.stdout.readline(), 60)
            except asyncio.TimeoutError:
                line = b""
            if line.strip() == b"READY":
                judge = process
            else:
                dismiss(process)
                error = (await process.stderr.read()).decode(errors="replace").strip()[-300:] or "Docker did not start a container within a minute"
        except (SandboxUnavailable, OSError) as problem:
            error = str(problem) if isinstance(problem, SandboxUnavailable) else "Docker is not installed"
        async with self.news:
            self.error = error
            self.starting.discard(asyncio.current_task())  # whoever wakes up now sees what is really still on its way
            if judge:
                self.idle.append(judge)
            self.news.notify_all()

    def keep(self, count=None):
        """Starts as many as are missing, for the callers that wait and for the reserve."""
        self.wanted = self.wanted if count is None else count
        self.idle = [process for process in self.idle if process.returncode is None]
        for _ in range(self.wanted + self.asking - len(self.idle) - len(self.starting)):
            task = asyncio.create_task(self._start())
            self.starting.add(task)
            task.add_done_callback(self.starting.discard)

    async def take(self):
        self.asking += 1
        try:
            async with self.news:
                self.keep()
                while not self.idle:
                    await self.news.wait()
                    if not self.error:
                        self.keep()
                    elif not self.idle and not self.starting:  # one container that failed says little while another is on its way
                        raise SandboxUnavailable(self.error)
                return self.idle.pop(0)
        finally:
            self.asking -= 1
            self.keep()

    async def give_back(self, process):
        if not self.wanted or len(self.idle) >= self.wanted + self.SPARE:
            dismiss(process)
            return
        async with self.news:
            self.idle.append(process)
            self.news.notify_all()

    async def close(self):
        self.wanted = 0
        await asyncio.gather(*self.starting, return_exceptions=True)
        for process in self.idle:
            process.stdin.close()  # a judge ends when its input does
        await asyncio.gather(*[asyncio.wait_for(process.wait(), 10) for process in self.idle], return_exceptions=True)
        self.idle.clear()
        if endings := [task for task in _endings if task.get_loop() is asyncio.get_running_loop()]:
            await asyncio.wait(endings, timeout=10)  # containers that were thrown away a moment ago


_judges = weakref.WeakKeyDictionary()
_endings = set()


def judges():
    return _judges.setdefault(asyncio.get_running_loop(), Judges())


def dismiss(process):
    """Ends a container without waiting for it."""
    async def end():
        if process.returncode is None:
            process.kill()
            await process.wait()
        try:
            await _docker("rm", "-f", process.container)
        except SandboxUnavailable:
            pass

    task = asyncio.create_task(end())
    _endings.add(task)
    task.add_done_callback(_endings.discard)


async def sweep():
    """Removes containers that an earlier run of this installation left behind, for example after a power cut."""
    try:
        _, out, _ = await _docker("ps", "-aq", "--filter", f"label=fearless24={OWNER}")
        if out.split():
            await _docker("rm", "-f", *out.split())
    except SandboxUnavailable:
        pass


async def _judge(job, seconds, slot):
    """Gives one job to one container. Returns its answer, or None when it took too long."""
    async with _lock(slot):
        process = await judges().take()
        clean = False
        try:
            if slot == "slots":  # testing patches is heavy, and must not slow down a visitor who waits for a verdict
                await _docker("update", "--cpu-shares", "128", process.container)
            process.stdin.write(json.dumps(job).encode() + b"\n")
            await process.stdin.drain()
            answer = (await asyncio.wait_for(process.stdout.readline(), seconds)).decode(errors="replace")
            clean = job["patched"] is None and '"clean": true' in answer
            if answer:
                return answer
            await process.wait()
            return f"The sandbox crashed (exit {process.returncode}): " + (await process.stderr.read()).decode(errors="replace").strip()[-200:]
        except asyncio.TimeoutError:
            return None
        except (ConnectionError, OSError) as error:
            return f"The sandbox went away: {type(error).__name__}"
        finally:
            if clean:
                await judges().give_back(process)
            else:
                dismiss(process)


async def prove(code, case):
    """What one request does to this code, compared with a harmless one. Returns "proven", "inert", "reason" and "log"."""
    return await verify(code, None, case, prove=True)


async def reproduce(code, case, warm=False):
    """Does this attack work against this code? Returns a verdict with "reproduced" and "reason"."""
    return await verify(code, None, case, warm=warm)


async def verify(original, patched, case, regressions=(), prove=False, warm=False):
    """Returns the judge's verdict on a candidate patch."""
    nonce = secrets.token_hex(16)
    job = {
        "nonce": nonce, "original": original, "patched": patched, "case": case, "regressions": list(regressions), "prove": prove,
        "files": {item: (TARGET_DIR / item).read_text(encoding="utf-8") for item in ("seed.py", "normal_behaviour.py")},
    }
    answer = await _judge(job, TIMEOUT, "proofs" if prove or warm else "slots")
    if answer is None:
        return {"passed": False, "reason": f"The sandbox run exceeded {TIMEOUT} s", "steps": []}
    try:
        verdict = json.loads(answer)
    except ValueError:
        return {"passed": False, "reason": answer, "steps": []}
    if verdict.pop("nonce", None) != nonce:
        return {"passed": False, "reason": "The verdict was tampered with", "steps": []}
    return verdict

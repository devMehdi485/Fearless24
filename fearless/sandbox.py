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

from .config import ROOT

SANDBOX_DIR = ROOT / "sandbox"
TARGET_DIR = ROOT / "target_app"
TIMEOUT = 90
LIMITS = [
    "--rm", "-i", "--network", "none", "--read-only", "--tmpfs", "/work:size=64m,mode=1777", "--memory", "512m",
    "--memory-swap", "512m", "--cpus", "2", "--pids-limit", "256", "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
]

_locks = weakref.WeakKeyDictionary()


def _lock(name):
    """The locks of the running event loop, because asyncio locks cannot be shared between loops."""
    locks = _locks.setdefault(asyncio.get_running_loop(), {})
    if not locks:
        locks.update(slots=asyncio.Semaphore(2), build=asyncio.Lock())
    return locks[name]


class SandboxUnavailable(Exception):
    pass


def image_tag():
    digest = hashlib.sha256()
    for name in ("Dockerfile", "runner.py"):
        digest.update((SANDBOX_DIR / name).read_bytes().replace(b"\r\n", b"\n"))
    return f"fearless24-sandbox:{digest.hexdigest()[:12]}"


async def _docker(*args, stdin=None, timeout=30):
    try:
        process = await asyncio.create_subprocess_exec(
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


async def reproduce(code, case):
    """Does this attack work against this code? Returns a verdict with "reproduced" and "reason"."""
    return await verify(code, None, case)


async def verify(original, patched, case, regressions=()):
    """Returns the judge's verdict on a candidate patch."""
    tag = await prepare()
    nonce, name = secrets.token_hex(16), "fearless24-judge-" + secrets.token_hex(6)
    job = {
        "nonce": nonce, "original": original, "patched": patched, "case": case, "regressions": list(regressions),
        "files": {item: (TARGET_DIR / item).read_text(encoding="utf-8") for item in ("seed.py", "normal_behaviour.py")},
    }
    async with _lock("slots"):
        try:
            code, out, err = await _docker("run", "--name", name, *LIMITS, tag, stdin=json.dumps(job).encode(), timeout=TIMEOUT)
        except SandboxUnavailable:
            await _docker("rm", "-f", name)
            return {"passed": False, "reason": f"The sandbox run exceeded {TIMEOUT} s", "steps": []}
    if code == 125:
        raise SandboxUnavailable(err.strip()[-300:])
    try:
        verdict = json.loads(out.strip().splitlines()[-1])
    except (IndexError, ValueError):
        return {"passed": False, "reason": f"The sandbox crashed (exit {code}): {err.strip()[-200:]}", "steps": []}
    if verdict.pop("nonce", None) != nonce:
        return {"passed": False, "reason": "The verdict was tampered with", "steps": []}
    return verdict

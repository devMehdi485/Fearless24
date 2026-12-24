"""The judge that runs inside the isolated container.

Reads one JSON job on stdin, writes one JSON verdict on stdout. A patch passes only if:
  1. the attack works against the original app  (otherwise we proved nothing)
  2. the same attack fails against the patched app
  3. variants of the attack fail too
  4. every feature that worked before still works
  5. attacks fixed earlier stay fixed

Each scenario gets its own app process and database, so they can run side by side.
The app under test is a separate process whose output is discarded: patched code
cannot write the verdict itself.
"""
import itertools
import json
import os
import re
import signal
import socket
import sys
import tempfile
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from pathlib import Path

import httpx

# The container has its own network namespace, so nothing else can hold these ports.
# Asking the system for a free port would race: scenarios start side by side.
PORTS = itertools.count(20001)

ATTACKER = ("mallory", "mallory-demo")
MARKER = "CANARY-"
FOREIGN_CANARY = re.compile(re.escape(MARKER) + r"(?!mallory)")

SQLI_VARIANTS = [
    "' OR '1'='1",
    "' OR 1=1--",
    "'/**/oR/**/1=1--",
    "admin'--",
    "x' OR username='admin'--",
    "zz' UNION SELECT id, username, email, password_hash FROM users--",
    "zz' UNION SELECT 1, email, address, 4 FROM users--",
    "'",
]
XSS_VARIANTS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<svg/onload=alert(1)>",
    "<ScRiPt>alert(1)</sCrIpT>",
    "<a href='javascript:alert(1)'>x</a>",
    "<details open ontoggle=alert(1)>x</details>",
]


class ActiveContent(HTMLParser):
    """Collects anything in a page that a browser would execute."""

    def __init__(self):
        super().__init__()
        self.found = []

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "iframe", "object", "embed"):
            self.found.append(tag)
        for name, value in attrs:
            if name.startswith("on") or (value or "").strip().lower().startswith("javascript:"):
                self.found.append(f"{tag}[{name}]")


def active_content(text):
    parser = ActiveContent()
    parser.feed(text)
    return parser.found


class Launcher:
    """Starts apps from a process that already loaded FastAPI, which takes seconds on a cold start.

    It is forked before the job is read, so no app ever has the job or its nonce in memory,
    and each app runs with its input and output closed.
    """

    def __init__(self):
        self.lock = threading.Lock()
        self.channel, theirs = socket.socketpair()
        if os.fork() == 0:
            self.channel.close()
            try:
                self._serve(theirs)
            finally:
                os._exit(0)
        theirs.close()

    def start(self, folder, database, port):
        with self.lock:
            self.channel.sendall(json.dumps([str(folder), str(database), port]).encode())
            return int(self.channel.recv(32))

    @staticmethod
    def _serve(channel):
        signal.signal(signal.SIGCHLD, signal.SIG_IGN)  # finished apps disappear at once
        nothing = os.open(os.devnull, os.O_RDWR)
        for descriptor in (0, 1, 2):
            os.dup2(nothing, descriptor)
        import anyio._backends._asyncio  # noqa: F401
        import fastapi.responses  # noqa: F401
        import uvicorn
        import uvicorn.lifespan.on  # noqa: F401
        import uvicorn.loops.auto  # noqa: F401
        import uvicorn.protocols.http.auto  # noqa: F401

        while order := channel.recv(4096):
            folder, database, port = json.loads(order)
            pid = os.fork()
            if pid:
                channel.sendall(str(pid).encode())
                continue
            channel.close()
            signal.signal(signal.SIGCHLD, signal.SIG_DFL)
            os.chdir(folder)
            sys.path.insert(0, folder)
            os.environ["NOVASHOP_DB"] = database
            crash = Path(folder) / "crash.txt"
            try:
                from app import app as shop
            except Exception as error:
                crash.write_text(f"{type(error).__name__}: {error}", encoding="utf-8")
                os._exit(1)

            async def reporting(scope, receive, send):
                try:
                    await shop(scope, receive, send)
                except Exception as error:
                    crash.write_text(f"{type(error).__name__}: {error}", encoding="utf-8")
                    raise

            uvicorn.run(reporting, host="127.0.0.1", port=port, log_level="critical")
            os._exit(0)


class AppUnderTest:
    def __init__(self, source, seed_module, workdir):
        self.dir = Path(tempfile.mkdtemp(dir=workdir))
        (self.dir / "app.py").write_text(source, encoding="utf-8")
        self.db = self.dir / "shop.db"
        seed_module.create(self.db, seed_module.fake_people(60, seed=7), marker=MARKER)
        self.port = next(PORTS)
        self.pid = LAUNCHER.start(self.dir, self.db, self.port)
        # One connection per request: uvicorn drops the connection after an unhandled error,
        # and reusing it would look like a broken feature.
        self.client = httpx.Client(
            base_url=f"http://127.0.0.1:{self.port}", timeout=10, trust_env=False, limits=httpx.Limits(max_keepalive_connections=0),
            verify=False,  # plain HTTP inside the container; skips loading certificates that are never used
            event_hooks={"response": [self._remember]},
        )
        self.last_answer, self.failed = "none", False

    def _remember(self, reply):
        self.last_answer = f"HTTP {reply.status_code} to {reply.request.method} {reply.request.url.path}"
        self.failed = reply.status_code >= 500

    def explain(self):
        """The last answer, with the error behind it when the app crashed."""
        if not self.failed:
            return self.last_answer
        time.sleep(0.05)  # the app writes the error down just after it answers
        return f"{self.last_answer}, {self.crash() or 'unknown error'}"

    def crash(self):
        try:
            return (self.dir / "crash.txt").read_text(encoding="utf-8")[:200]
        except OSError:
            return ""

    def __enter__(self):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if not self.alive():
                break
            try:
                if self.client.get("/health").status_code == 200 and self.alive():
                    return self
            except httpx.TransportError:
                time.sleep(0.05)
        self.__exit__()
        raise RuntimeError(f"the app did not start: {self.crash() or 'no error was shown'}")

    def __exit__(self, *_):
        self.client.close()
        if self.alive():
            os.kill(self.pid, signal.SIGKILL)

    def alive(self):
        try:
            os.kill(self.pid, 0)
            return True
        except ProcessLookupError:
            return False

    def attacker_headers(self):
        reply = self.client.post("/api/login", json={"username": ATTACKER[0], "password": ATTACKER[1]})
        return {"Authorization": "Bearer " + reply.json()["token"]} if reply.status_code == 200 else {}


def send(app, request, headers):
    body = request.get("json")
    return app.client.request(
        request["method"], request["path"], params=request.get("query") or None,
        json=body if body is not None else None, headers=headers if request.get("authenticated") else {},
    )


def with_value(request, injection, value):
    """The captured request, with another payload at the spot that was attacked."""
    changed = json.loads(json.dumps(request))
    changed.setdefault("query" if injection["where"] == "query" else "json", {})
    changed["query" if injection["where"] == "query" else "json"][injection["name"]] = value
    return changed


# Each exploit returns a short description of the damage, or None when the attack failed.
def try_sqli(app, request, headers, secrets):
    reply = send(app, request, headers)
    if reply.status_code >= 500:
        return "attacker input broke the SQL statement (HTTP 500)"
    if FOREIGN_CANARY.search(reply.text) or any(secret in reply.text for secret in secrets):
        return "private database rows were returned"
    if request["method"] == "POST" and reply.status_code == 200 and '"token"' in reply.text:
        return "signed in without a valid password"
    return None


def try_xss(app, request, headers, sink_paths):
    reply = send(app, request, headers)
    pages = [reply] if "html" in reply.headers.get("content-type", "") else []
    pages += [app.client.get(path) for path in sink_paths]
    for page in pages:
        found = active_content(page.text)
        if found:
            return "the page executes attacker markup: " + ", ".join(sorted(set(found)))
    return None


def try_leak(app, request, headers):
    reply = send(app, request, headers)
    leaked = len(FOREIGN_CANARY.findall(reply.text))
    return f"{leaked} private values of other customers were returned" if leaked else None


def try_brute_force(app, request, username):
    codes = []
    for guess in range(25):
        body = {**(request.get("json") or {}), "username": username, "password": f"guess-{guess}"}
        codes.append(app.client.post(request["path"], json=body).status_code)
    if any(code >= 500 for code in codes):
        return f"the sign-in crashed instead of refusing the guesses (HTTP 500, {app.crash()})"
    return None if any(code in (403, 423, 429) for code in codes) else "25 password guesses in a row were accepted"


def attack(app, case, secrets):
    """Runs the captured attack and its variants. Returns (captured result, variant results)."""
    kind, requests, injection = case["attack_type"], case["requests"], case.get("injection")
    headers = app.attacker_headers()
    first = requests[-1]
    if kind == "sqli":
        run = lambda request: try_sqli(app, request, headers, secrets)
        variants = [with_value(first, injection, value) for value in SQLI_VARIANTS] if injection else []
    elif kind == "xss":
        sinks = case.get("sink_paths", [])
        run = lambda request: try_xss(app, request, headers, sinks)
        variants = [with_value(first, injection, value) for value in XSS_VARIANTS] if injection else []
    elif kind == "idor":
        run = lambda request: try_leak(app, request, headers)
        variants = [{**first, "path": re.sub(r"\d+(?=/|$)", str(number), first["path"], count=1)} for number in range(1, 13)]
    elif kind == "exfiltration":
        run = lambda request: try_leak(app, request, headers)
        variants = [{**first, "query": {**(first.get("query") or {}), **query}} for query in
                    ({"limit": "5"}, {"limit": "100000"}, {"limit": "-1"}, {"limit": "20", "offset": "30"})]
    elif kind == "brute_force":
        run = lambda username: try_brute_force(app, first, username)
        return run("alice"), [run("bob"), run("admin")]
    else:
        raise ValueError(f"no replay is defined for {kind}")
    captured = next((damage for damage in map(run, requests) if damage), None)
    return captured, [run(request) for request in variants]


def run_attack(source, case, seed_module, workdir):
    with AppUnderTest(source, seed_module, workdir) as app:
        import sqlite3

        conn = sqlite3.connect(app.db)
        secrets = [row[0] for row in conn.execute("SELECT password_hash FROM users")]
        conn.close()
        return attack(app, case, secrets)


def payload_did_it(source, case, captured, seed_module, workdir):
    """Did the text in the captured request do real harm?

    A name like O'Neill breaks careless SQL too, so an error is no proof. Neither is damage that the same
    request does with a harmless value: then the value was not the weapon.
    """
    injection = case.get("injection")
    if not captured or "HTTP 500" in captured or not injection:
        return False
    harmless = {**case, "requests": [with_value(request, injection, "x") for request in case["requests"]]}
    return not run_attack(source, harmless, seed_module, workdir)[0]


def run_checks(source, checks, seed_module, workdir):
    failures = {}
    with AppUnderTest(source, seed_module, workdir) as app:
        for check in checks:
            try:
                check(app.client)
            except Exception as error:
                # The Surgeon learns from this text, so say which expectation failed and what the app answered.
                why = str(error) or traceback.extract_tb(error.__traceback__)[-1].line or type(error).__name__
                failures[check.__name__] = f"{why[:200]} (last answer: {app.explain()})"
    return failures


def judge(job):
    workdir = tempfile.mkdtemp(prefix="job-")
    for name in ("seed.py", "normal_behaviour.py"):
        (Path(workdir) / name).write_text(job["files"][name], encoding="utf-8")
    sys.path.insert(0, workdir)
    import normal_behaviour
    import seed

    case, regressions = job["case"], job.get("regressions", [])
    args = (seed, workdir)
    if job.get("patched") is None:  # only asked whether the attack works at all
        captured, variants = run_attack(job["original"], case, *args)
        damage = captured or next(filter(None, variants), None)
        return {"passed": False, "reproduced": bool(damage), "reason": damage or "the attack had no effect", "steps": [],
                "proven": payload_did_it(job["original"], case, captured, *args)}
    with ThreadPoolExecutor(max_workers=6) as pool:
        before = pool.submit(run_attack, job["original"], case, *args)
        checks_before = pool.submit(run_checks, job["original"], normal_behaviour.CHECKS, *args)
        after = pool.submit(run_attack, job["patched"], case, *args)
        checks_after = pool.submit(run_checks, job["patched"], normal_behaviour.CHECKS, *args)
        older = [pool.submit(run_attack, job["patched"], old, *args) for old in regressions]

        captured_before, variants_before = before.result()
        broken_before = checks_before.result()
        try:
            captured_after, variants_after = after.result()
            broken_after = checks_after.result()
            reopened = [old["attack_type"] for old, run in zip(regressions, older) if any([run.result()[0], *run.result()[1]])]
        except RuntimeError as error:
            return {"passed": False, "reason": f"Patched app: {error}", "steps": []}

    broken = {name: why for name, why in broken_after.items() if name not in broken_before}
    worked = captured_before or next(filter(None, variants_before), None)
    survivors = [damage for damage in [captured_after, *variants_after] if damage]
    steps = [
        {"name": "Attack works on the original app", "ok": bool(worked), "detail": worked or "the attack had no effect"},
        {"name": "Same attack fails on the patched app", "ok": not captured_after, "detail": captured_after or "no effect"},
        {"name": f"{len(variants_after)} variants fail too", "ok": not any(variants_after),
         "detail": next(filter(None, variants_after), "no effect")},
        {"name": f"{len(normal_behaviour.CHECKS)} normal features still work", "ok": not broken,
         "detail": "; ".join(f"{name}: {why}" for name, why in broken.items()) or "all as before"},
    ]
    if regressions:
        steps.append({"name": f"{len(regressions)} earlier fixes still hold", "ok": not reopened, "detail": ", ".join(reopened) or "all closed"})
    failed = [step for step in steps if not step["ok"]]
    return {
        "passed": not failed,
        "reproduced": bool(worked),
        "reason": f"{failed[0]['name']}: NO ({failed[0]['detail']})" if failed else "Exploit closed, features intact",
        "steps": steps,
        "surviving": len(survivors),
    }


if __name__ == "__main__":
    LAUNCHER = Launcher()
    job = json.loads(sys.stdin.read())
    try:
        verdict = judge(job)
    except Exception as error:
        verdict = {"passed": False, "reason": f"{type(error).__name__}: {error}", "steps": []}
    print(json.dumps({"nonce": job.get("nonce"), **verdict}))

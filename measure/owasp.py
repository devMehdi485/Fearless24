"""How many attacks that somebody else chose are stopped: the regression tests of the OWASP Core Rule Set.

    git clone https://github.com/coreruleset/coreruleset        (Apache licence, not part of this project)
    pip install pyyaml
    python measure/owasp.py coreruleset

Every test goes as raw bytes to the real gateway, over a connection on this computer: observe mode, no model, no memory,
no sandbox, a stand-in site behind it, and every request from a visitor without a past. Takes about a minute.

The rules in signatures.py were written with one half of these tests. The other half was not looked at until the rules
were finished. Only that half says something about attacks that are new to Fearless24.
"""
import asyncio
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GROUPS = {"942": "SQL injection", "941": "cross-site scripting", "930": "local files", "931": "remote files", "932": "shell commands", "933": "PHP", "934": "SSRF, templates, Node.js", "944": "Java"}
# Tests whose content was seen before the split. They count as seen, whichever half they would belong to.
SHOWN = set("""
920400-1 930110-10 930130-12 930130-2 930130-6 930130-7 930140-1 930140-14 930140-17 930140-3 930140-5 930140-9 932130-21 932130-23 932140-123
932140-17 932140-27 932140-53 932140-71 932140-76 932140-79 932140-82 932160-14 932160-6 932180-12 932180-33 932230-56 932235-13 932235-61 932235-7
932250-22 932260-10 932260-51 932270-31 932280-8 932340-16 932340-23 932340-4 932380-26 933100-58 933100-71 933110-25 933220-33 934100-10 934130-3
934190-3 934190-8 934200-11 941100-8 941110-6 941110-8 941130-3 941140-4 941160-10 941160-16 941160-18 941180-1 941180-2 941180-8 941190-5 941200-4
941210-1 941210-2 941220-1 941310-1 941310-2 941310-25 941390-10 941390-3 942100-1 942100-2 942100-3 942100-4 942100-5 942140-15 942140-4 942140-9
942151-24 942151-29 942151-3 942151-34 942151-40 942151-43 942151-5 942151-71 942160-15 942160-26 942170-5 942190-23 942190-49 942320-13 942320-2
942360-36 942420-3 942420-4 942420-7 942420-8 942421-2 942421-5 942421-6 942550-13 942550-17 942550-32 942550-6 942560-1 942570-1 942570-6 942570-7
944100-1 944110-2 944120-11 944120-46 944130-101 944130-108 944130-12 944130-121 944130-137 944130-152 944130-185 944130-220 944130-25 944130-250
944130-252 944130-255 944130-267 944130-290 944130-301 944130-304 944130-340 944130-341 944130-353 944130-367 944130-384 944130-387 944130-389
944130-390 944130-415 944130-6 944130-9 944130-99 944140-19 944140-3 944150-1 944150-17
""".split())


def unseen(test):
    return test["id"] not in SHOWN and hashlib.sha256(test["id"].encode()).digest()[0] % 2 == 1


# --- reading the tests ----------------------------------------------------------------------------
def read(folder):
    """The tests as requests, with what the rule set expects of them. Data only, nothing in them is run."""
    import yaml

    loader, levels, tests = getattr(yaml, "CSafeLoader", yaml.SafeLoader), {}, []
    for rules in folder.glob("rules/*.conf"):
        for part in re.split(r"(?=\bid:\d{6})", rules.read_text(encoding="utf-8")):
            if (number := re.match(r"id:(\d{6})", part)) and (level := re.search(r"paranoia-level/(\d)", part)):
                levels[int(number[1])] = int(level[1])
    for file in sorted(folder.glob("tests/regression/tests/REQUEST-*/*.yaml")):
        try:
            content = yaml.load(file.read_text(encoding="utf-8"), loader) or {}
        except OSError as error:  # a virus scanner may keep some of these files closed
            print(f"{file.name} cannot be read: {error}", file=sys.stderr)
            continue
        for test in content.get("tests") or []:
            steps, expected = [], set()
            for stage in test["stages"]:
                expected |= set(((stage.get("output") or {}).get("log") or {}).get("expect_ids") or [])
                steps.append({name: stage["input"].get(name) for name in ("method", "uri", "version", "headers", "data", "encoded_request", "autocomplete_headers")})
            tests.append({"id": f"{content['rule_id']}-{test['test_id']}", "group": file.parent.name[8:11], "steps": steps, "attack": bool(expected),
                          "level": min((levels[rule] for rule in expected if rule in levels), default=None)})
    return tests


# --- sending them ----------------------------------------------------------------------------------
def raw(step):
    if step["encoded_request"]:
        return base64.b64decode(step["encoded_request"])
    body = (step["data"] if step["data"] is not None else "")
    body = body.encode("utf-8") if isinstance(body, str) else str(body).encode()
    headers = {str(k): "" if v is None else str(v) for k, v in (step["headers"] or {}).items()}
    if step["autocomplete_headers"] is not False:  # what the project's own test program fills in
        have = {name.lower() for name in headers}
        if body and "content-type" not in have:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if (body or step["method"] in ("POST", "PUT", "PATCH")) and not have & {"content-length", "transfer-encoding"}:
            headers["Content-Length"] = str(len(body))
        if "connection" not in have:
            headers["Connection"] = "close"
    first = f"{step['method'] or 'GET'} {step['uri'] or '/'} {step['version'] or 'HTTP/1.1'}\r\n"
    return (first + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n").encode("utf-8") + body

async def send(port, payload):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(payload)
        await writer.drain()
        return int((await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 4)).split(b" ", 2)[1])
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError, ValueError, IndexError):
        return 0
    finally:
        writer.close()


async def visit(tests, folder):
    import httpx
    import uvicorn

    from fearless import config
    from fearless.gateway import Gateway
    from fearless.policy import Policy
    from fearless.store import Store

    assert not config.LLM_API_KEY, "This measures the checks alone, without a model"

    class Site:
        remote, url, source = True, "http://site.invalid", ""
        busy = staticmethod(lambda: lambda: None)

    class Nobody:
        """No decoy and no memory."""
        url = ""

        def __getattr__(self, _):
            return lambda *_: None

    class Bus(list):
        publish = list.append

    class Body(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"fine"

    store, seen = Store(folder / "fearless.db"), Bus()
    gate = Gateway(Site(), Nobody(), Nobody(), seen, Policy(store))
    await gate.http.aclose()
    gate.http = httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(200, headers={"content-type": "text/html"}, stream=Body())))
    server = uvicorn.Server(uvicorn.Config(gate.app, host="127.0.0.1", port=0, log_level="critical", access_log=False, server_header=False, proxy_headers=False))
    running = asyncio.create_task(server.serve())
    while not server.started:
        await asyncio.sleep(0.05)
    port = server.servers[0].sockets[0].getsockname()[1]

    async def look(step):
        seen.clear()
        gate.behaviour.clear()
        status = await send(port, raw(step))
        event = seen[-1] if seen else None
        if event is None:
            return 3 if 400 <= status < 500 else 0  # no valid request at all, so it was refused before the checks
        return 3 if event["would_stop"] else 2 if event["score"] >= config.INVESTIGATE_AT else 1 if event["score"] >= config.REVIEW_AT else 0

    honest = {"method": "GET", "uri": "/get?var=hello", "version": "HTTP/1.1", "headers": {"Host": "localhost", "User-Agent": "Mozilla/5.0", "Accept": "*/*"}, "data": None, "encoded_request": None, "autocomplete_headers": None}
    assert await look(honest) == 0 and seen, "An honest request must pass and be checked, or this measures nothing"
    for test in tests:
        test["result"] = max([await look(step) for step in test["steps"]])
    assert not gate.problems["own_errors"]
    server.should_exit = True
    await running
    store.close()


# --- counting ----------------------------------------------------------------------------------------
def table(title, tests):
    print(f"\n{title:34}{'tests':>7}{'stopped':>9}{'reported':>10}{'noticed':>9}{'missed':>8}")

    def line(name, some):
        if some:
            count = Counter(test["result"] for test in some)
            print(f"{name:34}{len(some):7}{count[3]:9}{count[2]:10}{count[1]:9}{count[0]:8}   stopped {count[3] / len(some):6.1%}   stopped or reported {(count[3] + count[2]) / len(some):6.1%}")

    basic = [test for test in tests if test["level"] == 1]
    for group, name in GROUPS.items():
        line(name, [test for test in basic if test["group"] == group])
    line("BASIC LEVEL", basic)
    line("BASIC LEVEL WITHOUT JAVA", [test for test in basic if test["group"] != "944"])
    line("ALL LEVELS", tests)


if __name__ == "__main__":
    if len(sys.argv) < 2 or not (Path(sys.argv[1]) / "tests" / "regression").is_dir():
        raise SystemExit(__doc__)
    if "--read" in sys.argv:  # in a Python that has pyyaml
        json.dump(read(Path(sys.argv[1])), sys.stdout)
        raise SystemExit
    try:
        everything = read(Path(sys.argv[1]))
    except ImportError:  # perhaps another Python on this computer has it
        everything = json.loads(subprocess.run([os.environ.get("PYTHON_WITH_YAML", "python"), "-I", __file__, sys.argv[1], "--read"], stdout=subprocess.PIPE, check=True).stdout)
    data = Path(tempfile.mkdtemp(prefix="owasp"))
    os.environ.update({name: " " for name in ("A2AGENT_API_KEY", "OPENROUTER_API_KEY", "FEATHERLESS_API_KEY", "REDIS_URL", "QDRANT_URL", "GITHUB_TOKEN", "ADAPTION_API_KEY", "ALERT_WEBHOOK")})
    os.environ.update(PROTECT_URL="http://site.invalid", START_MODE="observe", REQUESTS_PER_MINUTE="0", CONNECTIONS_PER_ADDRESS="0", FEARLESS_DATA=str(data), FEARLESS_EXPORTS=str(data / "exports"))
    sys.path.insert(0, str(ROOT))
    attacks = [test for test in everything if test["attack"] and test["group"] in GROUPS]
    began = time.monotonic()
    asyncio.run(visit(attacks, data))
    print(f"{len(attacks)} attacks in {time.monotonic() - began:.0f} s")
    table("THE HALF NEVER LOOKED AT", [test for test in attacks if unseen(test)])
    table("the half the rules were made with", [test for test in attacks if not unseen(test)])

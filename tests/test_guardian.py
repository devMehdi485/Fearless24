"""A site that Fearless24 knows nothing about, with its repository. The live attack is stopped at the gate, traced to its
line in the code, fixed, proven and proposed. GitHub is a stand-in on this computer, everything else is real.

The site is vulnerable on purpose, so it runs in a container that is reachable from this computer only.
"""
import json
import secrets
import socket
import subprocess
import time

import httpx
import pytest

from fake_github import TOKEN, FakeGitHub
from fearless import sandbox, workshop
from projects import PYTHON
from test_end_to_end import Running
from test_real_site import Visitor, act, incident

THEFT = "zzz' UNION SELECT reader || ' reads ' || title FROM orders--"


class Site:
    """The project from the repository, running for its visitors."""

    def __init__(self, files):
        import asyncio

        image = asyncio.run(sandbox.prepare())
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        self.name, self.url = "fearless24-test-site-" + secrets.token_hex(4), f"http://127.0.0.1:{self.port}"
        start = "tar xof - && exec python -m uvicorn shop.main:app --host 0.0.0.0 --port 8000"
        self.process = subprocess.Popen(["docker", "run", "-i", "--rm", "--name", self.name, "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "512m", "-p", f"127.0.0.1:{self.port}:8000",
                                         "--tmpfs", "/tmp:size=32m,mode=1777", "--tmpfs", "/app:size=32m,mode=1777", "-w", "/app", image, "sh", "-c", start], stdin=subprocess.PIPE)
        self.process.stdin.write(workshop.pack(files))
        self.process.stdin.close()
        for _ in range(100):
            try:
                if httpx.get(self.url, trust_env=False).status_code == 200:
                    return
            except httpx.TransportError:
                time.sleep(0.2)
        raise RuntimeError("The test site did not start")

    def stop(self):
        subprocess.run(["docker", "rm", "-f", self.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.process.wait(20)


@pytest.fixture(scope="module")
def place(tmp_path_factory):
    try:
        site = Site(PYTHON)
    except sandbox.SandboxUnavailable as error:
        pytest.skip(str(error))
    github = FakeGitHub(books=PYTHON)
    system = Running(tmp_path_factory.mktemp("guardian"), gateway=18095, console=19015, PROTECT_URL=site.url, SITE_NAME="Bookshop", START_MODE="protect", GITHUB_API=github.url, GITHUB_WEB=github.url,
                     GITHUB_CLIENT_ID="test-app", AUDIT_MINUTES="1", UPKEEP_SECONDS="1")
    system.site, system.github = site, github
    system.visitor = lambda address: Visitor(18095, address)
    try:
        system.until(lambda s: True, 60, "start-up")
        yield system
    finally:
        system.stop()
        site.stop()
        github.stop()


def code(system):
    return system.console.get("/api/code").json()


def test_github_is_connected_by_a_code_without_copying_a_token(place):
    assert place.console.get("/api/code/repositories").status_code == 409
    shown = act(place, "/api/code/sign-in")
    assert shown["code"] == "WXYZ-1234" and act(place, "/api/code/sign-in/check") == {"waiting": True}
    place.github.agreed = True  # the person typed the code on GitHub
    listed = act(place, "/api/code/sign-in/check")
    assert listed == {"who": "owner", "repositories": [{"name": "owner/books", "branch": "main", "private": True, "language": "", "homepage": ""}]}
    act(place, "/api/code/token", 409, json={"token": "wrong"})  # and a wrong token does not replace the good one
    assert place.console.get("/api/code/repositories").status_code == 200
    assert TOKEN not in json.dumps(place.state()) and TOKEN not in (place.folder / "output.txt").read_text(encoding="utf-8")


def test_the_repository_is_read_and_its_weak_places_are_listed(place):
    act(place, "/api/code/connect", 409, json={"repository": "owner/nothing-here"})
    act(place, "/api/code/connect", json={"repository": f"https://github.com/owner/books.git", "auto": True})
    found = place.until(lambda s: s["code"]["findings"], 40, "the audit")["code"]
    assert found["repository"]["name"] == "owner/books" and found["commit"] == place.github.refs["owner/books"]["main"][:12] and found["languages"] == ["python"]
    assert {"sqli", "xss", "path_traversal", "command_injection", "idor"} <= {item["kind"] for item in found["findings"]}


def test_a_live_attack_becomes_a_tested_pull_request(place):
    honest = place.visitor("192.0.2.31")
    for word in ("Sand", "Sea", "S", "a") * 3:
        assert honest.get("/books", params={"title": word}).status_code == 200
    thief = place.visitor("203.0.113.40")
    answer = thief.get("/books", params={"title": THEFT})
    assert answer.status_code == 403 and "ada reads" not in answer.text
    place.until(lambda s: any(item["status"] == "proposed" for item in s["code"]["fixes"]), 90, "the pull request")
    pull = place.github.pulls["owner/books"][0]
    proposed, before = place.github.files(place.github.refs["owner/books"][pull["head"]]), PYTHON
    assert [path for path in before if proposed[path] != before[path]] == ["shop/store.py"] and set(proposed) == set(before)
    assert "LIKE ?" in proposed["shop/store.py"] and place.github.refs["owner/books"]["main"] != place.github.refs["owner/books"][pull["head"]]
    assert "Tested" in pull["body"] and pull["draft"] is False and "UNION" not in pull["body"] and "203.0.113.40" not in pull["body"]
    timeline = [entry["note"] for entry in incident(place, "sqli", "patch_ready", "shielded", "needs_attention")["timeline"]]
    assert any("shop/store.py, line" in note for note in timeline) and any("Pull request opened" in note for note in timeline)


def test_the_proof_can_be_read_in_the_console(place):
    fix = next(item for item in code(place)["fixes"] if item["finding"]["kind"] == "sqli")
    assert fix["level"] == "proven" and all(step["ok"] for step in fix["steps"]) and fix["log"] and fix["log_after"]
    assert place.console.get(f"/api/code/fixes/{fix['id']}/patch").text.startswith("--- a/shop/store.py")


def test_a_place_nobody_attacked_yet_can_be_fixed_too(place):
    act(place, "/api/code/auto", json={"on": False})
    target = next(item for item in code(place)["findings"] if item["kind"] == "command_injection")
    act(place, f"/api/code/findings/{target['id']}/fix")
    done = place.until(lambda s: any(item["finding"]["id"] == target["id"] and item["status"] == "ready" for item in s["code"]["fixes"]), 60, "the fix")
    fix = next(item for item in done["code"]["fixes"] if item["finding"]["id"] == target["id"])
    assert fix["level"] == "proven" and len(place.github.pulls["owner/books"]) == 1  # nobody asked for the pull request yet
    assert act(place, f"/api/code/fixes/{fix['id']}/pull-request")["url"].endswith("/pull/2")
    act(place, f"/api/code/fixes/{fix['id']}/pull-request", 409)


def test_merging_closes_the_finding_and_a_push_is_read(place):
    place.github.merge("owner/books", 1)
    place.github.push("owner/books", {"shop/new.py": "import pickle\nfrom flask import Flask, request\napp = Flask(__name__)\n@app.route('/load', methods=['POST'])\ndef load():\n    return str(pickle.loads(request.data))\n"})
    act(place, "/api/code/audit")
    found = place.until(lambda s: any(item["kind"] == "deserialization" for item in s["code"]["findings"]), 40, "the new code")["code"]
    assert not any(item["kind"] == "sqli" for item in found["findings"])
    done = place.until(lambda s: any(item["status"] == "merged" for item in s["code"]["fixes"]), 80, "the merge")["code"]
    assert next(item for item in done["fixes"] if item["finding"]["kind"] == "sqli")["pull_request"]["state"] == "merged"


def test_what_a_person_calls_harmless_stays_quiet(place):
    target = next(item for item in code(place)["findings"] if item["kind"] == "open_redirect")
    act(place, f"/api/code/findings/{target['id']}/ignore")
    act(place, "/api/code/audit")
    place.until(lambda s: not s["code"]["busy"], 30, "the audit")
    assert target["id"] not in {item["id"] for item in code(place)["findings"]}
    assert any("called" in entry["action"] and target["id"] in entry["action"] for entry in place.console.get("/api/audit").json()["audit"])

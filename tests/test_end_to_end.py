"""Starts the real program and plays the whole story over HTTP, without any model.

Needs Docker. Takes about a minute and a half.
"""
import json
import os
import subprocess
import sys
import time

import httpx
import pytest

from fearless import sandbox
from fearless.config import ROOT

GATEWAY, CONSOLE = 18080, 19000
HEADERS = {"x-fearless24": "console"}


class Running:
    python, root, windows = staticmethod(lambda: sys.executable), staticmethod(lambda: ROOT), staticmethod(lambda: os.name == "nt")

    @staticmethod
    def environment(folder, **settings):
        env = {**os.environ, "FEARLESS_DATA": str(folder / "data"), "FEARLESS_EXPORTS": str(folder / "exports"), "PYTHONIOENCODING": "utf-8"}
        # A space counts as set, so a developer's own .env cannot leak keys or services into the test.
        env.update(dict.fromkeys(("A2AGENT_API_KEY", "OPENROUTER_API_KEY", "FEATHERLESS_API_KEY", "REDIS_URL", "QDRANT_URL", "GITHUB_TOKEN", "GITHUB_REPO", "ADAPTION_API_KEY"), " "))
        env["AUTOPILOT"] = "0"  # most stories are about a person who decides. Those in test_autopatch.py are not
        if os.environ.get("TEST_WITH_SERVICES"):  # the same story over Redis Streams and a Qdrant server
            env.update(REDIS_URL="redis://127.0.0.1:6379/9", QDRANT_URL="http://127.0.0.1:6333")
        return {**env, **settings}

    def __init__(self, folder, gateway=GATEWAY, console=CONSOLE, **settings):
        env = self.environment(folder, GATEWAY_PORT=str(gateway), CONSOLE_PORT=str(console), **settings)
        self.folder = folder
        self.output = (folder / "output.txt").open("w", encoding="utf-8")
        self.process = subprocess.Popen([sys.executable, "run.py"], cwd=ROOT, env=env, stdout=self.output, stderr=subprocess.STDOUT)
        self.console = httpx.Client(base_url=f"http://127.0.0.1:{console}", headers=HEADERS, timeout=60, trust_env=False)
        self.shop = httpx.Client(base_url=f"http://127.0.0.1:{gateway}", timeout=30, trust_env=False,
                                 headers={"x-forwarded-for": "192.0.2.200", "user-agent": "Mozilla/5.0 Checker"})

    def state(self):
        return self.console.get("/api/state").json()

    def until(self, condition, seconds, what):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                state = self.state()
                if condition(state):
                    return state
            except httpx.TransportError:
                assert self.process.poll() is None, (self.folder / "output.txt").read_text(encoding="utf-8")
            time.sleep(0.4)
        pytest.fail(f"Timed out waiting for {what}: " + json.dumps([(i["id"], i["title"], i["status"], i["timeline"][-1]) for i in self.state()["incidents"]], indent=1))

    @staticmethod
    def kill_child(port):
        """Ends whatever listens on a port, the hard way."""
        for line in subprocess.run(["netstat", "-ano" if os.name == "nt" else "-tlnp"], capture_output=True, text=True).stdout.splitlines():
            parts = line.split()
            if f"127.0.0.1:{port}" in parts[:4] and ("LISTENING" in parts or "LISTEN" in parts):
                os.kill(int(parts[-1].split("/")[0]), 9 if os.name != "nt" else 15)
                return

    def settled(self, seconds=90):
        return self.until(lambda s: not any(i["status"] in ("patching", "investigating") for i in s["incidents"]), seconds, "the agents")

    def stop(self):
        self.console.close()
        self.shop.close()
        self.process.terminate()
        self.process.wait(10)
        self.output.close()


@pytest.fixture(scope="module")
def story(tmp_path_factory):
    """Attack, then approve every patch. The tests below inspect what happened."""
    system = Running(tmp_path_factory.mktemp("story"))
    try:
        state = system.until(lambda s: s["status"]["sandbox"]["ready"] or "Docker" in s["status"]["sandbox"]["detail"], 60, "start-up")
        if not state["status"]["sandbox"]["ready"]:
            pytest.skip(state["status"]["sandbox"]["detail"])
        engines = {state["status"]["bus"]["engine"], state["status"]["memory"]["engine"]}
        expected = {"Redis Streams", "Qdrant server"} if os.environ.get("TEST_WITH_SERVICES") else {"In-process queue", "Qdrant (embedded)"}
        assert engines == expected
        assert system.console.post("/api/reset").status_code == 200  # a shared Qdrant may remember an earlier run
        system.until(lambda s: not s["incidents"] and s["status"]["memory"]["size"] == 0, 20, "the reset")
        started = time.monotonic()
        phase = lambda name: print(f"{name}: {time.monotonic() - started:.0f} s")
        assert system.console.post("/api/simulate/everything").status_code == 200
        system.until(lambda s: "everything" not in s["status"]["running"], 120, "the simulation")
        phase("attacks over")
        system.attacked = system.settled()
        phase("patches ready")

        system.conflicts = 0
        for _ in range(24):
            ready = [item for item in system.state()["incidents"] if item["status"] == "patch_ready"]
            if not ready:
                break
            reply = system.console.post(f"/api/incidents/{ready[0]['id']}/approve")
            assert reply.status_code in (200, 409), reply.text
            system.conflicts += reply.status_code == 409
            system.settled()
        system.final = system.state()
        phase("patches live")
        yield system
    finally:
        system.stop()


def by_target(state):
    return {(item["attack_type"], f"{item['method']} {item['route']}"): item for item in state["incidents"]}


HOLES = [
    ("sqli", "GET /api/products"), ("sqli", "POST /api/login"), ("xss", "POST /api/products/{product_id}/reviews"), ("xss", "GET /search"),
    ("idor", "GET /api/orders/{order_id}"), ("exfiltration", "GET /api/customers"), ("brute_force", "POST /api/login"),
    ("credential_stuffing", "POST /api/login"), ("path_traversal", "GET /api/manuals"), ("command_injection", "GET /api/delivery"),
    ("prompt_injection", "POST /api/assistant"), ("auth_bypass", "GET /api/admin/sales"),
]


@pytest.mark.parametrize("hole", HOLES, ids=lambda hole: f"{hole[0]} {hole[1]}")
def test_hole_is_found_and_patched(story, hole):
    found = by_target(story.attacked)
    assert hole in found, sorted(found)
    assert found[hole]["status"] == "patch_ready", found[hole]["timeline"]
    assert by_target(story.final)[hole]["status"] == "patched", by_target(story.final)[hole]["timeline"]


def test_no_honest_shopper_was_diverted(story):
    actors = {actor["ip"] for item in story.attacked["incidents"] for actor in item["actors"]}
    assert not [ip for ip in actors | set(story.attacked["status"]["quarantined"]) if ip.startswith("192.0.2.")]
    assert story.attacked["status"]["totals"]["requests"] > 150


def test_a_known_attack_is_recognised_from_a_new_address(story):
    item = by_target(story.attacked)["sqli", "GET /api/products"]
    assert item["memory_hits"] >= 1 and any(actor["ip"].startswith("198.51.100.") for actor in item["actors"])


def test_no_verdict_contradicts_the_outcome(story):
    for item in story.attacked["incidents"]:
        assert item["verdict"]["verdict"] == "malicious" and "too thin" not in item["verdict"]["summary"], (item["id"], item["verdict"])


def test_the_honeypot_names_what_each_attacker_does(story):
    seen = {(entry["path"].rstrip("0123456789"), entry["attack_type"]) for entry in story.state()["honeypot"]}
    assert {("/api/orders/", "idor"), ("/api/customers", "exfiltration"), ("/api/login", "brute_force")} <= seen, seen


def test_stolen_bait_gives_the_thief_away(story):
    item = next(item for item in story.attacked["incidents"] if item["attack_type"] == "honeytoken")
    assert "decoy password" in item["signals"][0]["reason"]


def test_attackers_only_saw_invented_people(story):
    """Everything the decoy served must be fake: none of the shop's real customers may appear."""
    reply = story.shop.get("/api/products", params={"search": "' UNION SELECT id, username, email, address FROM users--"},
                           headers={"x-forwarded-for": "203.0.113.254"})
    emails = [row["description"] for row in reply.json()["products"]]
    assert len(emails) > 50
    # The demo's admin name is public, and mallory is the account the attackers signed in with.
    assert {email for email in emails if email.endswith("@example.com")} <= {"admin@example.com", "mallory@example.com"}


def test_the_live_code_resists_every_captured_attack(story):
    import asyncio

    original = (ROOT / "target_app" / "app.py").read_text(encoding="utf-8")
    deployed = (story.folder / "data" / "deployed_app.py").read_text(encoding="utf-8")
    from test_sandbox import CASES

    async def judge():
        return await asyncio.gather(*[sandbox.verify(original, deployed, case) for _, case in CASES.values()])

    for name, verdict in zip(CASES, asyncio.run(judge())):
        assert verdict["passed"], (name, verdict["reason"])


def test_the_shop_still_works_through_the_gateway(story):
    from target_app.normal_behaviour import CHECKS

    for check in CHECKS:
        check(story.shop)


def test_the_original_source_is_untouched(story):
    assert "'%{search}%'" in (ROOT / "target_app" / "app.py").read_text(encoding="utf-8")


def test_exports_are_complete(story):
    item = by_target(story.final)["sqli", "GET /api/products"]
    folder = story.folder / "exports" / item["id"]
    assert {path.name for path in folder.iterdir()} == {"report.md", "evidence.json", "fix.patch", "pull-request.md"}
    assert "+        \"SELECT id, name, description, price FROM products WHERE public = 1 AND name LIKE ?\"" in (folder / "fix.patch").read_text(encoding="utf-8")
    data = story.console.post("/api/dataset/export").json()["exported"]
    assert data["attacks"] >= 8 and data["honest"] >= 8


def test_passwords_are_not_stored(story):
    text = "".join(path.read_text(encoding="utf-8", errors="ignore") for path in (story.folder / "exports").rglob("*.*")) + json.dumps(story.final)
    assert "alice-demo" not in text and "mallory-demo" not in text and "summer20" not in text


def test_the_console_is_out_of_reach(story):
    assert story.shop.get("/api/state").status_code == 404
    assert story.console.post("/api/reset", headers={"x-fearless24": ""}).status_code == 403
    assert story.console.get("/api/state", headers={"host": "evil.example"}).status_code == 403


def test_checks_are_fast(story):
    assert 0 < story.attacked["status"]["overhead_ms"] < 5

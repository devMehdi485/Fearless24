"""The real program with a model that calls everybody an attacker.

Small models do make this mistake. An honest customer must not pay for it, and a real
attack that the rules underrate must still be caught. Needs Docker, takes about 40 seconds.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from test_end_to_end import Running

ANSWERS = {
    "You are Sentinel": {"score": 97, "attack_type": "sqli", "reason": "Everybody is an attacker."},
    "You are Investigator": {"verdict": "malicious", "confidence": 99, "summary": "Everybody is an attacker.", "kill_chain": []},
}


@pytest.fixture(scope="module")
def paranoid(tmp_path_factory):
    asked = []

    class Model(BaseHTTPRequestHandler):
        def do_POST(self):
            system = json.loads(self.rfile.read(int(self.headers["content-length"])))["messages"][0]["content"]
            agent = next((name for name in ANSWERS if system.startswith(name)), "other")
            asked.append(agent)
            body = json.dumps({"choices": [{"message": {"content": json.dumps(ANSWERS.get(agent, "no"))}}]}).encode()
            self.send_response(200)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Model)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    system = Running(
        tmp_path_factory.mktemp("paranoid"), gateway=18081, console=19001, OPENROUTER_API_KEY="test",
        OPENROUTER_BASE_URL=f"http://127.0.0.1:{server.server_port}", LLM_PER_MINUTE="0",
        SENTINEL_MODEL="paranoid", INVESTIGATOR_MODEL="paranoid", SURGEON_MODEL="paranoid", DECOY_MODEL="paranoid",
    )
    system.asked = asked
    try:
        state = system.until(lambda s: s["status"]["sandbox"]["ready"] or "Docker" in s["status"]["sandbox"]["detail"], 60, "start-up")
        if not state["status"]["sandbox"]["ready"]:
            pytest.skip(state["status"]["sandbox"]["detail"])
        yield system
    finally:
        system.stop()
        server.shutdown()


def test_honest_visitors_never_pay_for_a_paranoid_model(paranoid):
    assert paranoid.console.post("/api/simulate/shoppers").status_code == 200
    paranoid.until(lambda s: "shoppers" not in s["status"]["running"], 60, "the shoppers")
    state = paranoid.settled()
    assert {"You are Sentinel", "You are Investigator"} <= set(paranoid.asked)  # the model did accuse them
    assert state["incidents"] and {item["status"] for item in state["incidents"]} == {"watching"}
    assert state["status"]["quarantined"] == [] and state["honeypot"] == []
    assert state["status"]["memory"]["size"] == 0  # nothing honest was learned as an attack


def test_a_real_attack_the_rules_underrate_is_proven_and_trapped(paranoid):
    attacker = {"x-forwarded-for": "203.0.113.77", "user-agent": "curl/8.10"}
    login = {"username": "admin' or username glob 'admin", "password": "x"}
    paranoid.shop.post("/api/login", json=login, headers=attacker)
    first = next(item for item in paranoid.console.get("/api/state").json()["traffic"] if item["ip"] == "203.0.113.77")
    assert first["route"] == "decoy"  # proven before it reached the shop, so the very first try won nothing real
    state = paranoid.until(lambda s: any(i["status"] == "patch_ready" for i in s["incidents"]), 150, "the patch")  # a busy computer runs the sandbox ten times slower
    caught = next(item for item in state["incidents"] if item["status"] == "patch_ready")
    assert caught["proof"]["verdict"] == "proven" and any("Proven first" in entry["note"] for entry in caught["timeline"])
    assert state["status"]["quarantined"] == ["203.0.113.77"]

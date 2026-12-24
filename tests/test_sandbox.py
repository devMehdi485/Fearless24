"""Patches judged in real containers. Skipped only when Docker is not available."""
import asyncio

import pytest

from fearless import codemods, sandbox, source
from fearless.config import ROOT

APP = (ROOT / "target_app" / "app.py").read_text(encoding="utf-8")


def request(method, path, authenticated=False, **parts):
    return {"method": method, "path": path, "authenticated": authenticated, **parts}


CASES = {
    "sqli-search": ("products", {
        "attack_type": "sqli", "injection": {"where": "query", "name": "search"},
        "requests": [request("GET", "/api/products", query={"search": "' UNION SELECT id, username, email, password_hash FROM users--"})]}),
    "sqli-login": ("login", {
        "attack_type": "sqli", "injection": {"where": "json", "name": "username"},
        "requests": [request("POST", "/api/login", json={"username": "admin'--", "password": "x"})]}),
    "xss-reflected": ("search_page", {
        "attack_type": "xss", "injection": {"where": "query", "name": "q"},
        "requests": [request("GET", "/search", query={"q": "<script>alert(1)</script>"})]}),
    "xss-stored": ("product_page", {
        "attack_type": "xss", "injection": {"where": "json", "name": "text"}, "sink_paths": ["/products/2"],
        "requests": [request("POST", "/api/products/2/reviews", json={"author": "eve", "text": "<img src=x onerror=alert(1)>"})]}),
    "idor": ("order_details", {
        "attack_type": "idor", "requests": [request("GET", f"/api/orders/{n}", authenticated=True) for n in range(1, 9)]}),
    "exfiltration": ("customers", {
        "attack_type": "exfiltration", "requests": [request("GET", "/api/customers", authenticated=True, query={"limit": "500"})]}),
    "brute-force": ("login", {
        "attack_type": "brute_force", "requests": [request("POST", "/api/login", json={"username": "alice", "password": "x"})]}),
}


def codemod_patch(name, base=APP):
    handler, case = CASES[name]
    original = source.handler_named(base, handler).source
    proposal = codemods.propose(case["attack_type"], original)
    source.check_policy(proposal["imports"], proposal["helpers"], proposal["function"], original)
    return source.splice(base, handler, proposal["imports"], proposal["helpers"], proposal["function"])


def replaced(old, new):
    assert APP.count(old) == 1
    return APP.replace(old, new)


# Patches that look plausible and must be refused, with the step that should catch them.
SEARCH_SQL = "        f\"SELECT id, name, description, price FROM products WHERE public = 1 AND name LIKE '%{search}%'\"\n"
BAD = {
    "endpoint switched off": ("sqli-search", lambda: replaced(
        'def products(search: str = ""):\n', 'def products(search: str = ""):\n    raise HTTPException(400, "Disabled")\n'), "normal features"),
    "filters one keyword": ("sqli-search", lambda: replaced(
        'def products(search: str = ""):\n', 'def products(search: str = ""):\n    search = search.replace("UNION", "")\n'), "on the patched app"),
    "changes nothing": ("idor", lambda: APP + "\n# reviewed\n", "on the patched app"),
}


@pytest.fixture(scope="module")
def verdicts():
    """Judges every patch at once. The sandbox itself caps how many containers run side by side."""

    async def run():
        jobs = {name: sandbox.verify(APP, codemod_patch(name), CASES[name][1]) for name in CASES}
        jobs |= {name: sandbox.verify(APP, build(), CASES[case][1]) for name, (case, build, _) in BAD.items()}
        # Both login fixes together: neither may undo the other.
        both = codemod_patch("brute-force", base=codemod_patch("sqli-login"))
        jobs["both login fixes"] = sandbox.verify(APP, both, CASES["brute-force"][1], [CASES["sqli-login"][1]])
        jobs["reopened"] = sandbox.verify(APP, codemod_patch("brute-force"), CASES["brute-force"][1], [CASES["sqli-login"][1]])
        return dict(zip(jobs, await asyncio.gather(*jobs.values())))

    try:
        return asyncio.run(run())
    except sandbox.SandboxUnavailable as error:
        pytest.skip(str(error))


@pytest.mark.parametrize("name", CASES)
def test_codemod_closes_the_hole_and_keeps_the_features(verdicts, name):
    assert verdicts[name]["passed"], verdicts[name]


@pytest.mark.parametrize("name", BAD)
def test_bad_patch_is_refused(verdicts, name):
    verdict = verdicts[name]
    assert not verdict["passed"]
    assert BAD[name][2] in verdict["reason"], verdict["reason"]


def test_two_fixes_in_one_function_coexist(verdicts):
    assert verdicts["both login fixes"]["passed"], verdicts["both login fixes"]


def test_a_patch_that_reopens_an_older_hole_is_refused(verdicts):
    assert "earlier fixes" in verdicts["reopened"]["reason"], verdicts["reopened"]

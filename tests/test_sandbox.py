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


def test_a_crash_is_reported_with_its_cause():
    """The Surgeon can only correct an error it is shown."""
    handler = source.handler_named(APP, "customers").source
    broken = source.splice(APP, "customers", "", "", handler.replace("dict(row)", "dict(row).missing"))
    verdict = asyncio.run(sandbox.verify(APP, broken, CASES["exfiltration"][1]))
    assert not verdict["passed"] and "AttributeError: 'dict' object has no attribute 'missing'" in verdict["reason"]


def test_only_a_harmful_payload_counts_as_proof():
    def case(kind, method, path, where, name, value, authenticated=False):
        parts = {where: {"username": "admin", "password": "x", name: value} if path == "/api/login" else {name: value}}
        return {"attack_type": kind, "injection": {"where": where, "name": name}, "requests": [request(method, path, authenticated, **parts)]}

    own_order = {"attack_type": "sqli", "injection": None, "requests": [request("GET", "/api/orders/1", authenticated=True)]}
    expected = [
        (case("sqli", "POST", "/api/login", "json", "username", "admin' or username glob 'admin"), True),
        (case("xss", "GET", "/search", "query", "q", "<script>alert(1)</script>"), True),
        (case("sqli", "GET", "/api/products", "query", "search", "O'Neill"), False),  # breaks the SQL, harms nobody
        (case("xss", "GET", "/search", "query", "q", "5 > 4 & <3"), False),
        (own_order, False),  # private for others, not for the customer who asks
        ({**own_order, "injection": {"where": "query", "name": "ref"}, "requests": [{**own_order["requests"][0], "query": {"ref": "mail"}}]}, False),
    ]

    async def run():
        return await asyncio.gather(*[sandbox.reproduce(APP, item) for item, _ in expected])

    assert [verdict["proven"] for verdict in asyncio.run(run())] == [proven for _, proven in expected]


def test_the_sandbox_works_from_a_second_event_loop():
    async def crowd():
        return await asyncio.gather(*[sandbox.reproduce(APP, CASES["sqli-login"][1]) for _ in range(4)])

    assert all(verdict["proven"] for _ in range(2) for verdict in asyncio.run(crowd()))

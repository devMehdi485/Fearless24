"""The parts a real site needs around the detection: privacy, limits, accounts, alerts, upkeep. No Docker, no model, no network."""
import asyncio
import hashlib
import hmac
import json
import time

import httpx
import pytest
from starlette.requests import Request as WebRequest

from fearless import accounts as accounts_module
from fearless import config
from fearless.accounts import AccountError, Accounts
from fearless.alerts import Alerts
from fearless.capture import _read_body, capture, is_secret, redact, route_shape, tracked_address, unknown_proxy, visitor_address
from fearless.detect import Behaviour, inspect, refused, sign_in
from fearless.gateway import Gateway
from fearless.llm import LLMError, ModelClient, quote_untrusted
from fearless.policy import Habits, Policy, variants
from fearless.store import Store


@pytest.fixture
def store(tmp_path):
    store = Store(tmp_path / "fearless.db")
    yield store
    store.close()


# --- what is kept ----------------------------------------------------------------------
def test_secret_fields_go_by_their_name():
    secret = ("password", "newPassword", "user[password]", "pass", "api_key", "apiKey", "cardNumber", "card_number", "cvc", "access_token", "OTP", "password2")
    assert all(map(is_secret, secret)), [name for name in secret if not is_secret(name)]
    assert not any(map(is_secret, ("passenger", "compass", "tokenize", "card", "search", "spinner", "shipping", "sessions", "keyboard")))


def test_a_password_with_a_quote_is_hidden_and_an_attack_in_it_is_not():
    def kept(password):
        captured = {"method": "POST", "path": "/login", "query": {}, "authenticated": False, "headers": {}, "json": {"user": {"name": "ann", "password": password}}}
        stored, signals = redact(captured, inspect(captured))
        return json.dumps(stored) + json.dumps([signal.as_dict() for signal in signals])

    assert "me-77" not in kept("it's me-77") and "xx'x xx-xx" in kept("it's me-77")
    assert "UNION" in kept("' UNION SELECT secret FROM users--")
    assert "$ne" in kept({"$ne": None})


def test_cookies_are_checked_but_never_kept():
    def kept(cookie):
        request = WebRequest({"type": "http", "method": "GET", "path": "/", "query_string": b"", "headers": [(b"host", b"shop.example"), (b"cookie", cookie), (b"x-api-token", b"it's t0ken-9")]})
        captured = capture(request, b"", "")
        stored, signals = redact(captured, inspect(captured))
        return json.dumps(stored) + json.dumps([signal.as_dict() for signal in signals])

    assert "s3cret" not in kept(b"session=s3cret-77; theme=dark") and "t0ken" not in kept(b"session=s3cret-77")
    assert "s3cret" not in kept(b"session=\"s3cret\" #new; theme=dark")  # only a hint, so it is masked
    attacked = kept("session=s3cret-77; lang=fr' union select 1,2 from users--".encode())
    assert "union select" in attacked and "s3cret" not in attacked


def test_the_body_is_recognised_by_its_content():
    attack = b'{"q": "\' OR 1=1--"}'
    for claimed in ("application/json", "image/png", "text/plain", ""):
        assert _read_body(attack, claimed)["json"]
    form = _read_body(b"q=one&q=two&n=%3Cscript%3E", "application/x-www-form-urlencoded")["form"]
    assert form == {"q#1": "one", "q": "two", "n": "<script>"}  # both are checked, whichever the site reads
    parts = (b'--b\r\nContent-Disposition: form-data; name="note"\r\n\r\n<script>\r\n--b\r\nContent-Disposition: form-data; name="f"; '
             b'filename="../../etc/passwd"\r\nContent-Type: image/png\r\n\r\n\x00\xff\r\n--b--\r\n')
    read = _read_body(parts, "multipart/form-data; boundary=b")
    assert read["form"] == {"note": "<script>"} and read["files"] == [{"field": "f", "name": "../../etc/passwd", "type": "image/png", "size": 2}]
    kinds = {signal.attack_type for signal in inspect({"method": "POST", "path": "/", "headers": {}, **read})}
    assert {"xss", "path_traversal"} <= kinds
    assert _read_body(bytes(range(256)), "image/png") == {"binary": 256}
    for inside, found in ((b"<?php system($_GET[1]); ?>", True), (b"<?= system($_GET[1]) ?>", True), (b"\x00<?=\x91\xffabc\x00", False)):  # the last one is chance
        photo = b'--b\r\nContent-Disposition: form-data; name="f"; filename="cat.jpg"\r\n\r\n\xff\xd8' + inside + b"\xff\xd9\r\n--b--\r\n"
        read = _read_body(photo, "multipart/form-data; boundary=b")
        assert any(signal.score >= config.TRAP_AT for signal in inspect({"method": "POST", "path": "/", "headers": {}, **read})) == found


def test_deep_or_broken_json_hides_nothing():
    attack = "' UNION SELECT secret FROM users--"
    for value in (attack, "".join(f"\\u{ord(letter):04x}" for letter in attack)):
        bodies = [f'{"[" * depth}"{value}"{"]" * depth}' for depth in (10, 70, 900, 5000)] + [f'{{"a": "{value}", }}', '{"a":' * 900 + f'"{value}"' + "}" * 900]
        for body in bodies:
            captured = {"method": "POST", "path": "/", "query": {}, "authenticated": False, "headers": {}, **_read_body(body.encode(), "application/json")}
            signals = inspect(captured)
            assert signals and signals[0].score >= config.TRAP_AT, body[:40]
            redact(captured, signals)
    assert "json" in _read_body(b'{"a": [{"b": {"c": [1, 2]}}]}', "application/json")


def test_of_an_endless_request_only_the_start_and_the_evidence_are_kept():
    many = {f"k{n}": n for n in range(50_000)} | {"deep": {"note": "x' OR 1=1--"}}
    for sent in (many, {"q": "word " * 100_000 + "' UNION SELECT secret FROM users--"}, {"q": ["y" * 9000] * 400}):
        captured = {"method": "POST", "path": "/", "query": {}, "authenticated": False, "headers": {}, "json": sent}
        signals = inspect(captured)
        stored, _ = redact(captured, signals)
        assert len(json.dumps(stored)) < 700_000
        if signals:
            assert inspect(stored)[0].score >= config.TRAP_AT  # the agents can still replay the attack


def test_models_get_no_personal_data():
    text = quote_untrusted({"note": "Write to awa.k@example.org or call +226 70 12 34 56, card 4111 1111 1111 1111, order 1234, ' OR 1=1--"})
    assert not any(part in text for part in ("awa.k", "70 12 34", "4111")) and "order 1234" in text and "OR 1=1--" in text


# --- who is asking ----------------------------------------------------------------------
class Request:
    def __init__(self, peer, forwarded=""):
        self.client, self.headers = type("Peer", (), {"host": peer}), {"x-forwarded-for": forwarded} if forwarded else {}


def test_only_our_own_proxies_are_believed(monkeypatch):
    import ipaddress
    monkeypatch.setattr(config, "TRUSTED_PROXIES", [ipaddress.ip_network(item) for item in ("127.0.0.1", "10.0.0.0/8")])
    assert visitor_address(Request("203.0.113.1", "1.2.3.4")) == "203.0.113.1"  # a stranger may claim anything
    assert visitor_address(Request("127.0.0.1", "1.2.3.4, 203.0.113.1, 10.0.0.7")) == "203.0.113.1"
    assert visitor_address(Request("127.0.0.1")) == "127.0.0.1"
    assert unknown_proxy(Request("172.18.0.1", "1.2.3.4")) and not unknown_proxy(Request("10.0.0.7", "1.2.3.4"))
    assert not unknown_proxy(Request("8.8.8.8", "1.2.3.4")) and not unknown_proxy(Request("172.18.0.1"))
    assert tracked_address("2001:db8:1:2:aaaa::1") == tracked_address("2001:db8:1:2:bbbb::9") == "2001:db8:1:2::/64"


def test_pages_that_differ_only_by_a_number_are_one_page():
    assert route_shape("/orders/17/items/9") == "/orders/{id}/items/{id}"
    assert route_shape("/u/3f2504e0-4f89-41d3-9a0c-0305e82c3301") == "/u/{id}" and route_shape("/blog/a-short-title") == "/blog/a-short-title"


# --- behaviour on sites unlike the demo --------------------------------------------------
def test_sign_ins_are_found_in_many_forms():
    post = lambda **body: {"method": "POST", "path": "/login", "headers": {"referer": "https://site.example/login?next=/"}, **body}
    assert sign_in(post(form={"user[email]": "Awa@x.org", "user[password]": "x"})) == "awa@x.org"
    assert sign_in(post(json={"user": {"email": "awa", "password": "x"}})) == "awa" and sign_in(post(form={"q": "x"})) is None
    form = post(form={"email": "awa", "password": "x"})
    assert refused(form, 200, {"content-type": "text/html"}) and refused(form, 302, {"location": "/login?error=1"}) and refused(form, 422, {})
    assert not refused(form, 302, {"location": "/account"}) and not refused(post(json={"email": "a", "password": "x"}), 200, {"content-type": "application/json"})


def test_a_busy_page_raises_its_own_limit():
    class Clock:
        now = 0.0

        def __call__(self):
            return self.now

    clock, habits = Clock(), Habits()
    watch = Behaviour(clock, {"records": 20}, habits.usual, habits.learn)
    file = lambda n: {"method": "GET", "path": f"/files/{n}", "authenticated": True}

    def reads(visitor, many):
        return max((signal.score for n in range(0, many * 2, 2) for signal in watch.observe(visitor, file(n), 200, 100)), default=0)

    assert reads("clerk 0", 30) >= 60  # odd at first
    for number in range(1, 40):  # on this site clerks open thirty files a minute
        reads(f"clerk {number}", 30)
        clock.now += 61
    assert habits.usual("records", "/files/{id}") == 30
    assert reads("clerk 41", 45) == 0 and reads("thief", 200) >= config.TRAP_AT


def test_one_attacker_does_not_teach_the_site():
    habits = Habits()
    for peak in [4] * 40 + [5000]:
        habits.learn("records", "/files/{id}", peak)
    assert habits.usual("records", "/files/{id}") == 4


def test_scanning_for_pages_is_noticed_and_missing_pictures_are_not():
    ask = lambda path: {"method": "GET", "path": path, "headers": {}}
    watch = Behaviour()
    assert not any(watch.observe("reader", ask(f"/img/{n}.png"), 404, 10) for n in range(100))
    scores = [max((signal.score for signal in watch.observe("scanner", ask(f"/old-{n}"), 404, 10)), default=0) for n in range(60)]
    assert scores[20] == 0 and scores[24] == 60 and scores[-1] >= config.TRAP_AT


# --- rules ---------------------------------------------------------------------------------
INCIDENT = {"id": "INC-009", "attack_type": "sqli", "method": "GET", "path": "/find", "route": "/find", "title": "SQL injection", "score": 95, "status": "patching",
            "actors": [{"ip": "203.0.113.1", "client": "c", "session": ""}], "injection": {"where": "query", "name": "q"}, "spot": {"where": "query", "name": "q"},
            "signals": [{"name": "q", "value": "x' OR 1=1--"}], "requests": [{"method": "GET", "path": "/find", "query": {"q": "x' OR 1=1--"}, "headers": {}}]}


def ask(value, name="q", path="/find", **more):
    return {"method": "GET", "path": path, "query": {name: value}, "headers": {}, "authenticated": False, **more}


def test_a_rule_is_as_strict_as_the_honest_visitors_allow(store):
    policy = Policy(store)
    vague = policy.propose(INCIDENT, [])
    assert vague["thin"] and vague["rule"]["allow"] is None and all(step["ok"] for step in vague["steps"])
    for number in range(30):
        policy.habits.see(ask(str(number)))
    strict = policy.propose(INCIDENT, [])
    assert not strict["thin"] and "a number" in strict["rule"]["title"]
    policy.habits.see(ask("O'Neill"), [signal.as_dict() for signal in inspect(ask("O'Neill"))])
    mild = policy.propose(INCIDENT, [])["rule"]  # one real customer writes this, so no strict form fits any more
    assert mild["allow"] is None and policy.breaks(mild, ask("O'Neill"), inspect(ask("O'Neill"))) is None
    assert all(policy.breaks(mild, ask(value), inspect(ask(value))) for value in ("x' OR 2=2--", "x'||'y", "' and 1 in (select 1)"))


def test_twenty_words_do_not_prove_that_nobody_writes_an_apostrophe(store):
    policy = Policy(store)
    for number in range(299):
        policy.habits.see(ask(f"blue lamp {number}"))
    assert policy.propose(INCIDENT, [])["rule"]["allow"] is None
    policy.habits.see(ask("blue lamp"))
    assert "words without quotes" in policy.propose(INCIDENT, [])["rule"]["title"]


def test_a_rule_that_would_stop_honest_visitors_is_never_offered(store):
    def recorded(value):
        return [{"route": "app", "score": 0, "ip": "192.0.2.1", "client": "x", "request": ask(value), "at": 0, "size": 1}] * 3

    assert Policy(store).propose(INCIDENT, recorded("O'Neill"))["rule"]["least"] == 35
    result = Policy(store).propose(INCIDENT, recorded("how do I stop ' OR 1=1-- in my shop?"))
    assert "rule" not in result and "honest requests still pass" in result["reason"]


def test_a_limit_leaves_room_for_honest_visitors(store):
    def reads(ip, many):
        return [{"route": "app", "score": 0, "ip": ip, "client": "c", "request": ask("", path=f"/files/{n}"), "at": 100 + n / 10, "size": 1} for n in range(many)]

    theft = {**INCIDENT, "attack_type": "idor", "injection": None, "path": "/files/3"}
    good = Policy(store).propose(theft, reads("203.0.113.1", 40) + reads("192.0.2.1", 6))
    assert good["rule"]["most"] == 12 and good["rule"]["route"] == "/files/{id}"
    assert "rule" not in Policy(store).propose(theft, reads("203.0.113.1", 40) + reads("192.0.2.1", 30))  # cannot be told apart


def test_the_disguises_used_to_test_a_rule_are_real():
    for label, value in variants("x' UNION SELECT a FROM b--").items():
        assert inspect(ask(value))[0].score >= config.TRAP_AT, label


def test_an_exception_is_as_narrow_as_it_says(store):
    policy = Policy(store)
    alarm = {**INCIDENT, "attack_type": "xss", "signals": [{"attack_type": "xss", "where": "query", "name": "q", "value": "<script>a(1)</script>"}]}
    passes = lambda value, **more: not policy.heed(ask(value, **more), inspect(ask(value, **more)))
    policy.excuse(alarm, "awa")
    assert passes("<script>a(2)</script>") and not passes("<script src=//evil.example></script>") and not passes("<script>a(1)</script>", path="/other")
    policy.excuse(alarm, "awa", whole_field=True)
    assert passes("<script src=chart.js></script>", authenticated=True) and not passes("<script src=chart.js></script>")
    assert policy.heed(ask("' OR 1=1--", authenticated=True), inspect(ask("' OR 1=1--")))  # another kind of attack in the same field
    assert len(Policy(store).rules) == 2 and [entry["who"] for entry in store.audited()] == ["awa", "awa"]


# --- the gateway keeps its nerve -------------------------------------------------------------
def gateway(store, monkeypatch, **replaced):
    class Site:
        remote, url, source = True, "http://site.invalid", ""
        busy = staticmethod(lambda: lambda: None)

    class Decoy:
        url = ""

        def bait_in(self, *_):
            return None

        async def page(self, *_):
            return None

        def record(self, *_):
            pass

        def adopt_session(self, *_):
            pass

    class Quiet:
        def recognise(self, *_):
            return None

    class Bus:
        def __init__(self):
            self.events = []

        def publish(self, event):
            self.events.append(event)

    policy = Policy(store)
    policy.mode = "protect"
    gate = Gateway(Site(), Decoy(), Quiet(), Bus(), policy)
    gate.http = httpx.AsyncClient(transport=httpx.MockTransport(replaced.get("site", lambda request: answer())))
    return gate


def answer(status=200, body=b"fine", **headers):
    """Like a real server: the body arrives in pieces, after the headers."""
    async def pieces():
        yield body

    return httpx.Response(status, content=pieces(), headers=headers)


def through(gate, *requests):
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(gate.app, client=("127.0.0.1", 1)), base_url="http://site.example") as visitor:
            return [await visitor.request(method, path, **options) for method, path, options in requests]

    return asyncio.run(run())


def test_cookies_and_headers_in_any_language_pass_unchanged(store, monkeypatch):
    """A cookie holding Chinese text once turned every page into an error 500."""
    seen, cookie, name = [], "pref=你好; city=Orléans".encode(), 'attachment; filename="reçu.pdf"'.encode()

    def site(request):
        seen.append(dict(request.headers.raw))
        reply = answer()
        reply.headers = httpx.Headers([(b"content-disposition", name)])
        return reply

    gate = gateway(store, monkeypatch, site=site)
    reply, = through(gate, ("GET", "/", {"headers": {b"cookie": cookie, b"x-forwarded-host": "é".encode()}}))
    assert reply.status_code == 200 and seen[0][b"cookie"] == cookie
    assert dict(reply.headers.raw)[b"content-disposition"] == name


def test_a_defect_in_the_checks_does_not_take_the_site_down(store, monkeypatch):
    gate = gateway(store, monkeypatch)
    monkeypatch.setattr("fearless.gateway.inspect", lambda captured: 1 / 0)
    assert through(gate, ("GET", "/", {}))[0].text == "fine" and gate.problems["own_errors"] == 1


def test_a_flood_from_one_address_is_cut_off(store, monkeypatch):
    monkeypatch.setattr(config, "REQUESTS_PER_MINUTE", 10)
    monkeypatch.setattr("fearless.gateway.time.time", lambda: 6000.0)
    gate = gateway(store, monkeypatch)
    flood = [("GET", "/", {"headers": {"x-forwarded-for": "203.0.113.1"}})] * 15
    answers = [reply.status_code for reply in through(gate, *flood, ("GET", "/", {"headers": {"x-forwarded-for": "192.0.2.1"}}))]
    assert answers == [200] * 10 + [429] * 5 + [200] and gate.problems["flooding"] == 5


def test_compression_does_not_hide_how_much_was_read(store, monkeypatch):
    import gzip
    packed = gzip.compress(b'{"rows": "' + b"a" * 60_000 + b'"}')
    gate = gateway(store, monkeypatch, site=lambda request: answer(body=packed, **{"content-encoding": "gzip", "content-type": "application/json"}))
    reply = through(gate, ("GET", "/api/list", {}))[0]
    assert reply.json()["rows"] == "a" * 60_000 and reply.headers["content-encoding"] == "gzip" and gate.bus.events[0]["size"] > 60_000 > len(packed)


def test_a_block_page_repeats_nothing_the_visitor_sent(store, monkeypatch):
    reply = through(gateway(store, monkeypatch), ("GET", "/x", {"params": {"q": "<script>alert(1)</script>"}, "headers": {"accept": "text/html"}}))[0]
    assert reply.status_code == 403 and "alert" not in reply.text


# --- people ------------------------------------------------------------------------------------
def test_accounts(store, monkeypatch):
    book = Accounts(store)
    assert not book.needed
    for name, password in (("awa", "short"), ("a b;", "long enough password")):
        with pytest.raises(AccountError):
            book.add(name, password)
    book.add("Awa", "a test password 1")
    assert book.needed and "a test password 1" not in str(store.db.execute("SELECT * FROM users").fetchall())
    enter = lambda name, password: book.sign_in(name, "192.0.2.1", book.fits(password, book.stored(name)))
    assert enter("awa", "wrong") is None and enter("nobody", "a test password 1") is None
    cookie = enter("AWA", "a test password 1")
    assert book.who(cookie) == ("awa", "admin") and book.who("invented") is None and book.who(None) is None
    book.remove("awa")
    assert book.who(cookie) is None  # at once, not when the session ends
    for _ in range(accounts_module.GUESSES):
        enter("paul", "wrong")
    assert book.too_many("paul", "192.0.2.9") and not book.too_many("ines", "192.0.2.9")


def test_the_console_asks_who_you_are(store):
    from fearless.console import build

    class Anything:
        def __getattr__(self, name):
            return Anything()

        def __call__(self, *_, **__):
            return []

    system, book = Anything(), Accounts(store)
    system.store, system.accounts, system.policy, system.live = store, book, Policy(store), type("Live", (), {"remote": True})
    book.add("awa", "a test password 1")
    book.add("paul", "a test password 2", "viewer")

    async def run():
        transport = httpx.ASGITransport(build(system))
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:9000", headers={"x-fearless24": "console"}) as client:
            enter = lambda name, password: client.post("/api/session", json={"name": name, "password": password})
            assert (await client.get("/healthz")).json() == {"ok": True} and (await client.get("/")).status_code == 200
            assert (await client.get("/api/audit")).status_code == 401 and (await client.post("/api/mode/protect")).status_code == 401
            assert (await enter("paul", "nope")).status_code == 401
            cookie = (await enter("paul", "a test password 2")).headers["set-cookie"]
            assert "HttpOnly" in cookie and "samesite=strict" in cookie.lower()
            assert (await client.get("/api/audit")).status_code == 200 and (await client.post("/api/mode/protect")).status_code == 403
            await client.delete("/api/session")
            assert (await client.get("/api/audit")).status_code == 401
            await enter("awa", "a test password 1")
            assert (await client.post("/api/mode/protect")).json() == {"mode": "protect"}
            assert store.audited()[0] | {"at": 0} == {"at": 0, "who": "awa", "action": "switched to protect mode", "detail": ""}
            assert (await client.post("/api/mode/protect", headers={"x-fearless24": ""})).status_code == 403
            assert (await client.get("/api/audit", headers={"host": "evil.example"})).status_code == 403

    asyncio.run(run())


# --- alerts, costs, upkeep ------------------------------------------------------------------------
def test_an_alert_is_signed_and_says_nothing_about_visitors():
    received = []

    def receive(request):
        received.append(request)
        return httpx.Response(200)

    async def run():
        alerts = Alerts("https://hooks.example/x", "shared", httpx.MockTransport(receive))
        for _ in range(3):
            alerts.incident(INCIDENT, "attack")  # told once
        alerts.incident(INCIDENT, "decision")
        for number in range(100):
            alerts.incident({**INCIDENT, "id": f"INC-{number}"}, "attack")
        task = asyncio.create_task(alerts.run())
        while not alerts.waiting.empty():
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.05)
        task.cancel()

    asyncio.run(run())
    body = received[0].content
    assert received[0].headers["x-fearless24-signature"] == "sha256=" + hmac.new(b"shared", body, hashlib.sha256).hexdigest()
    assert "INC-009" in json.loads(body)["text"] and b"203.0.113" not in body and b"1=1" not in body
    assert len(received) == 30 and "held back" in json.loads(received[-1].content)["text"]


def test_alerts_only_travel_encrypted():
    with pytest.raises(SystemExit):
        Alerts("http://hooks.example/x", "")


def test_the_daily_limit_holds_across_a_restart(store, monkeypatch):
    monkeypatch.setattr(config, "LLM_API_KEY", "test-key")
    monkeypatch.setattr(config, "LLM_PER_DAY", 3)
    sent = []

    def respond(request):
        sent.append(1)
        return httpx.Response(200, json={"choices": [{"message": {"content": "fine"}}]})

    async def run(client, times):
        for _ in range(times):
            await client.chat("t", "m", 1, "s", "u")

    asyncio.run(run(ModelClient(httpx.MockTransport(respond), store), 2))
    with pytest.raises(LLMError, match="limit of 3 model calls"):
        asyncio.run(run(ModelClient(httpx.MockTransport(respond), store), 2))
    assert len(sent) == 3


def test_models_see_a_real_site_only_with_permission(monkeypatch):
    monkeypatch.setattr(config, "LLM_API_KEY", "test-key")
    monkeypatch.setattr(config, "MODELS_SEE_TRAFFIC", 0)
    assert not ModelClient().enabled


def test_old_incidents_are_deleted_and_open_ones_are_not(store):
    fields = {"requests": [], "status": "patched"}
    old, waiting, new = store.new_incident(**fields), store.new_incident(**{**fields, "status": "patch_ready"}), store.new_incident(**fields)
    for incident in (old, waiting, new):
        store.save(incident)
    old["updated_at"] = waiting["updated_at"] = time.time() - 40 * 86400
    assert [item["id"] for item in store.forget(30)] == ["INC-001"] and set(store.incidents) == {"INC-002", "INC-003"}
    del store.incidents["INC-003"], store.incidents["INC-002"]
    assert store.new_incident(**fields)["id"] == "INC-004"  # numbers are never used again


def test_the_vulnerable_demo_shop_never_opens_to_the_network(monkeypatch, tmp_path):
    from fearless.system import System

    monkeypatch.setattr(config, "DATA", tmp_path)
    monkeypatch.setattr(config, "PROTECT_URL", "")
    monkeypatch.setattr(config, "GATEWAY_HOST", "0.0.0.0")
    with pytest.raises(SystemExit, match="vulnerable on purpose"):
        asyncio.run(System().start())
    monkeypatch.setattr(config, "CONSOLE_HOST", "0.0.0.0")
    with pytest.raises(SystemExit, match="Create an account"):
        asyncio.run(System().start())


def test_a_site_address_must_make_sense():
    from fearless.targets import RemoteSite

    for wrong in ("site.example", "ftp://site.example", "http://site.example/shop", f"http://127.0.0.1:{config.GATEWAY_PORT}", f"http://localhost:{config.CONSOLE_PORT}"):
        with pytest.raises(SystemExit):
            RemoteSite(wrong)
    assert RemoteSite("https://origin.example.com").url == "https://origin.example.com"


# --- the log of decisions and the second factor --------------------------------------------
def test_nobody_changes_the_log_of_decisions_unnoticed(tmp_path):
    def fresh(name):
        store = Store(tmp_path / name / "fearless.db") if (tmp_path / name).mkdir() is None else None
        for number in range(5):
            store.audit("chief", f"approved rule {number}")
        assert store.audit_intact() == (True, 5, None)
        return store

    for number, change in enumerate(("UPDATE audit SET who = 'somebody' WHERE rowid = 3", "DELETE FROM audit WHERE rowid = 2", "DELETE FROM audit WHERE rowid = 5",  # the last one too
                                     "INSERT INTO audit (at, who, action, detail, seal) SELECT at, who, 'nothing', detail, seal FROM audit WHERE rowid = 5", "DELETE FROM audit")):
        store = fresh(str(number))
        with store.db:
            store.db.execute(change)
        assert store.audit_intact()[0] is False, change
        store.close()


def test_an_older_log_is_sealed_when_it_is_first_opened(tmp_path):
    import sqlite3

    old = sqlite3.connect(tmp_path / "fearless.db")
    old.executescript("CREATE TABLE audit (at REAL, who TEXT, action TEXT, detail TEXT); INSERT INTO audit VALUES (1.5, 'a', 'b', 'c'), (2.5, 'd', 'e', 'f');")
    old.close()
    store = Store(tmp_path / "fearless.db")
    store.audit("chief", "one more")
    assert store.audit_intact() == (True, 3, None) and len(list(store.audit_lines())) == 3
    store.close()
    again = Store(tmp_path / "fearless.db")
    assert again.audit_intact()[0]
    again.close()


def test_one_time_codes_are_the_ones_of_the_standard():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # the test vectors of RFC 6238
    assert [accounts_module.one_time_code(secret, seconds // 30) for seconds in (59, 1111111109, 1234567890, 20000000000)] == ["287082", "081804", "005924", "353130"]


def test_the_second_factor(store, monkeypatch):
    now = [1_700_000_000.0]
    monkeypatch.setattr(accounts_module.time, "time", lambda: now[0])
    accounts = Accounts(store)
    accounts.add("chief", "a-long-test-password")
    before = accounts.sign_in("chief", "192.0.2.1", True)
    secret = accounts.begin_second("chief")["secret"]
    code = lambda: accounts_module.one_time_code(secret, int(now[0] // 30))
    with pytest.raises(AccountError):
        accounts.confirm_second("chief", "000000")
    assert accounts.sign_in("chief", "192.0.2.1", True)  # not confirmed, so not asked for yet
    spare = accounts.confirm_second("chief", code())
    assert accounts.who(before) is None  # whoever was in without it signs in again
    assert accounts.sign_in("chief", "192.0.2.1", True) is None and accounts.sign_in("chief", "192.0.2.1", True, code()) is None  # that code was used
    now[0] += 60
    cookie = accounts.sign_in("chief", "192.0.2.1", True, code()[:3] + " " + code()[3:])
    assert accounts.who(cookie) == ("chief", "admin") and accounts.with_second(cookie)
    assert accounts.sign_in("chief", "192.0.2.1", True, spare[0]) and accounts.sign_in("chief", "192.0.2.1", True, spare[0]) is None  # once
    assert secret not in "".join(store.audit_lines()) and spare[1] not in json.dumps(store.get("second factor chief"))


def test_a_new_password_ends_old_sessions(store):
    accounts, command_line = Accounts(store), Accounts(store)
    accounts.add("chief", "a-long-test-password")
    cookie = accounts.sign_in("chief", "192.0.2.1", True)
    assert accounts.who(cookie)
    command_line.add("chief", "another-long-password")
    assert accounts.who(cookie) is None


def test_totals_survive_a_power_cut(tmp_path):
    store, event = Store(tmp_path / "fearless.db"), {"id": "x", "at": time.time(), "ip": "192.0.2.1", "client": "", "status": 200, "route": "decoy", "diverted": True, "score": 95, "overhead_ms": 1, "memory": None,
                                                     "signals": [{"attack_type": "sqli", "reason": ""}], "request": {"method": "GET", "path": "/"}}
    store.add_traffic(event)
    store.tick()
    idle = Store(tmp_path / "fearless.db")  # the command line, while the program runs
    store.add_traffic(event)
    store.tick()
    idle.close()
    store.db.close()  # no orderly end
    again = Store(tmp_path / "fearless.db")
    assert again.totals["requests"] == 2 and again.totals["trapped"] == 2
    again.close()


# --- what a visitor may not claim, and what other systems read along ---------------------------
def bare_gateway(store, **live):
    from types import SimpleNamespace

    gate = Gateway(SimpleNamespace(**{"remote": True, "url": "http://127.0.0.1:1", "busy": lambda: lambda: None, **live}), SimpleNamespace(bait_in=lambda values, token: None, url="", record=lambda *_: None), SimpleNamespace(recognise=lambda _: None),
                   SimpleNamespace(publish=lambda event: None), Policy(store))
    return gate


def test_a_visitor_cannot_speak_for_the_servers_in_front(store, monkeypatch):
    gate = bare_gateway(store)
    sent = [(b"host", b"bank.example"), (b"x-original-url", b"/admin"), (b"X-Middleware-Subrequest".lower(), b"middleware"), (b"remote-user", b"root"), (b"cf-connecting-ip", b"10.0.0.1"), (b"x-requested-with", b"fetch")]
    request = WebRequest({"type": "http", "method": "GET", "path": "/", "query_string": b"", "scheme": "https", "server": ("x", 1), "client": ("198.51.100.7", 5), "headers": sent})
    passed = dict(gate._headers(request, "198.51.100.7", True))
    assert not {"x-original-url", "x-middleware-subrequest", "remote-user"} & set(passed) and passed["cf-connecting-ip"] == b"198.51.100.7" and passed["x-requested-with"] == b"fetch"
    monkeypatch.setattr(config, "PASS_HEADERS", {"remote-user"})
    assert dict(gate._headers(request, "198.51.100.7", True))["remote-user"] == b"root"


@pytest.mark.parametrize("closed,mode,status", [(0, "protect", 502), (1, "protect", 503), (1, "observe", 502)])
def test_what_happens_when_a_check_breaks_is_the_owners_choice(store, monkeypatch, closed, mode, status):
    gate = bare_gateway(store)
    gate.policy.switch(mode, "chief")
    monkeypatch.setattr(config, "FAIL_CLOSED", closed)
    monkeypatch.setattr(gate, "judge", lambda *_: 1 / 0)

    async def ask():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(gate.app), base_url="http://x") as visitor:
            reply = await visitor.get("/")
        await gate.close()
        return reply.status_code

    assert asyncio.run(ask()) == status and gate.problems["own_errors"] == 1  # 502: it went on to the site, which does not exist here


def test_other_systems_can_read_along(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "EVENT_LOG", str(tmp_path / "events.jsonl"))
    store = Store(tmp_path / "fearless.db")
    event = {"id": "x", "at": time.time(), "ip": "192.0.2.1", "client": "", "status": 403, "route": "decoy", "diverted": True, "score": 95, "overhead_ms": 1, "memory": None, "signals": [{"attack_type": "sqli", "reason": "100% sure\nreally"}],
             "request": {"method": "GET", "path": "/é"}}
    store.add_traffic(event)
    store.add_traffic({**event, "route": "app", "score": 0, "signals": []})
    store.audit("chief", "approved a rule")
    store.close()
    lines = [json.loads(line) for line in (tmp_path / "events.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [line["kind"] for line in lines] == ["traffic", "decision"] and lines[0]["path"] == "/é" and lines[0]["finding"] == "100% sure\nreally" and lines[1]["who"] == "chief"

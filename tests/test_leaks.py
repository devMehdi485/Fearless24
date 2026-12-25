"""What an answer carries out, whoever asked for it and however they got it."""
import base64
import json
import time

import pytest

from fearless.capture import short_hash
from fearless.detect import Behaviour
from fearless.leaks import Leaks

JSON = "application/json"


def asked(path="/api/things", method="GET", signed_in=True, **query):
    return {"method": method, "path": path, "query": query, "authenticated": signed_in, "headers": {}}


def look(leaks, data, token="t" * 20, path="/api/things", kind=JSON, **how):
    page = data if isinstance(data, bytes) else json.dumps(data).encode()
    return leaks.look(asked(path), token, short_hash(token) if token else "", 200, kind, page, **how)


@pytest.fixture
def leaks():
    return Leaks(short_hash)


def people(count):
    return [{"name": f"P{number}", "email": f"p{number}@example.com"} for number in range(count)]


def test_people_are_counted_once_each(leaks):
    assert look(leaks, people(40) + people(40))["people"] == 40
    assert look(leaks, b"<a href='mailto:help@shop.example'>help@shop.example</a> @home @2x @media", kind="text/html")["people"] == 1
    assert look(leaks, b"\x00@@@@@" * 50, kind="image/png")["people"] == 0


@pytest.mark.parametrize("page, name", [
    (b"$2b$12$" + b"a" * 53, "password hashes"), (b"$argon2id$v=19$m=65536", "password hashes"), (b"pbkdf2_sha256$600000$x", "password hashes"),
    (b"-----BEGIN OPENSSH PRIVATE KEY-----", "a private key"), (b"root:x:0:0:root:/root:/bin/sh", "the accounts of the server"),
])
def test_what_no_page_shows(leaks, page, name):
    assert look(leaks, b"<p>" + page, kind="text/html")["secrets"] == [name]


def test_digests_count_only_next_to_people(leaks):
    rows = [{**person, "x": f"{number:064x}"} for number, person in enumerate(people(5))]
    assert look(leaks, rows)["secrets"] == ["password hashes"]
    assert look(leaks, [{"commit": f"{number:040x}"} for number in range(50)])["secrets"] == []
    assert look(leaks, b"It costs $2 or $5$ and root: see the manual", kind="text/html")["secrets"] == []


def test_whose_record_it_is(leaks):
    leaks.look(asked("/api/login", "POST", False), "", "", 200, JSON, json.dumps({"token": "t" * 20, "user_id": 4, "username": "mallory"}).encode(), signing_in=True)
    assert look(leaks, {"viewer": "mallory", "order": {"id": 9, "user_id": 17, "total": 3}})["foreign"]
    assert not look(leaks, {"viewer": "mallory", "order": {"id": 9, "user_id": 4, "total": 3}})["foreign"]
    assert not look(leaks, {"orders": [{"id": 9, "user_id": 17}]})["foreign"]  # a list is an offer, such as a feed
    assert not look(leaks, {"id": 9, "account_id": 900})["foreign"]  # another kind of number, nothing to compare it with
    assert not look(leaks, {"order": {"user_id": 17}}, token="somebody else's token")["foreign"]  # nobody told us who that is


def test_a_profile_and_a_signed_token_say_who_somebody_is(leaks):
    look(leaks, {"id": 8, "email": "ann@example.com"}, path="/api/me")
    assert look(leaks, {"invoice": {"userId": "9"}})["foreign"] and not look(leaks, {"invoice": {"userId": "8"}})["foreign"]
    part = lambda data: base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")
    token = f"{part({'alg': 'HS256'})}.{part({'sub': '31'})}.signature"
    assert look(leaks, {"invoice": {"ownerId": 30}}, token=token)["foreign"] and not look(leaks, {"invoice": {"ownerId": 31}}, token=token)["foreign"]


@pytest.mark.parametrize("token", ["a.b.c", "..", "x." + "A" * 9000 + ".y", "e30.W10.z", "é.é.é"])
def test_a_strange_token_does_no_harm(leaks, token):
    assert look(leaks, {"order": {"user_id": 1}}, token=token)["foreign"] is False


def test_who_was_signed_in(leaks):
    names = leaks.look(asked("/login", "POST", False), "", "", 200, JSON, json.dumps({"token": "z" * 30, "user": {"id": 1, "username": "Admin", "email": "boss@example.com"}}).encode(), signing_in=True)["names"]
    assert names == ["admin", "boss@example.com"]


def test_memory_stays_small(leaks):
    leaks.SESSIONS = 50
    for number in range(200):
        look(leaks, {"id": number, "email": "x@example.com"}, token=f"token-{number}", path="/me")
    assert len(leaks.own) == 50


# --- what is made of it ---------------------------------------------------------------------------
def signals(behaviour, loot, request=None, visitor="v", times=1):
    for _ in range(times):
        found = behaviour.observe(visitor, request or asked("/api/orders/7"), 200, 500, {"content-type": JSON}, loot)
    return [(signal.attack_type, signal.score) for signal in found]


def test_the_first_record_of_somebody_else_is_noticed():
    assert signals(Behaviour(), {"foreign": True}) == [("idor", 70)]
    assert signals(Behaviour(odd={"foreign": 3}), {"foreign": True}) == []  # on a site whose habits nobody knows yet, three


def test_what_a_page_shows_to_everybody_is_no_theft():
    usual = Behaviour(usual=lambda kind, route: {"people": 30, "secrets": 1, "foreign": 5}.get(kind, 0))
    for loot in ({"people": 40}, {"secrets": ["password hashes"]}, {"foreign": True}):
        assert signals(usual, loot) == []
    team = {**asked("/team", signed_in=False)}
    assert signals(Behaviour(), {"people": 40}, team) == []  # a page without any question


def test_secrets_in_the_answer_to_an_odd_question_are_certain():
    assert signals(Behaviour(), {"secrets": ["password hashes"], "odd": True}) == [("exfiltration", 97)]
    assert signals(Behaviour(), {"secrets": ["password hashes"], "odd": False}) == [("exfiltration", 70)]
    assert signals(Behaviour(), {"people": 12}) == [("exfiltration", 70)] and signals(Behaviour(), {"people": 9}) == []


@pytest.mark.parametrize("page", [b"@", b"a@a.", b"$2", b"$2b$12$", b"root:", b"ab", b"a", b"-----BEGIN ", b"%40", b'{"a":'], ids=str)
def test_no_page_can_hold_everybody_up(leaks, page):
    """A megabyte of the same few letters. The limit is generous, because the computer may be busy."""
    started = time.perf_counter()
    look(leaks, page * (1_000_000 // len(page)) + b"@@@@", kind="text/html")
    assert time.perf_counter() - started < 0.25

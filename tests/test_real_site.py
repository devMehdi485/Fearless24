"""Fearless24 in front of a site it knows nothing about, without its code, without Docker and without a model.

The story follows the first days of a customer: watch, look at what would have been stopped, approve a rule,
switch to protection, and let somebody back in who was stopped by mistake.
"""
import json

import httpx
import pytest

from other_site import DOWNLOAD, PEOPLE, OtherSite
from test_end_to_end import Running

THEFT = "zzz' UNION SELECT name, secret FROM members--"


class Visitor(httpx.Client):
    """One person with an address, a browser and their own cookies."""

    def __init__(self, port, address, browser="Mozilla/5.0 Visitor"):
        super().__init__(base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=30, headers={"x-forwarded-for": address, "user-agent": browser, "accept": "text/html"})

    def sign_in(self, name="awa", password=None):
        return self.post("/login", data={"email": name, "password": password or PEOPLE[name]})


@pytest.fixture(scope="module")
def place(tmp_path_factory):
    site = OtherSite()
    system = Running(tmp_path_factory.mktemp("real"), gateway=18090, console=19010, PROTECT_URL=site.url, SITE_NAME="Les Lettres", UPKEEP_SECONDS="1")
    system.site, system.visitor = site, lambda address, browser="Mozilla/5.0 Visitor": Visitor(18090, address, browser)
    try:
        system.until(lambda s: True, 60, "start-up")
        yield system
    finally:
        system.stop()
        site.stop()


def incident(system, kind, *statuses, seconds=30):
    def there(state):
        return any(item["attack_type"] == kind and item["status"] in statuses for item in state["incidents"])
    return next(item for item in system.until(there, seconds, f"{kind} to be {statuses}")["incidents"] if item["attack_type"] == kind and item["status"] in statuses)


def act(system, path, expected=200, **options):
    reply = system.console.post(path, **options)
    assert reply.status_code == expected, reply.text
    return reply.json()


def test_a_new_site_is_only_observed(place):
    status = place.state()["status"]
    assert status["mode"] == "observe" and status["site"] == {"name": "Les Lettres", "remote": True, "url": place.site.url, "up": True}


def test_every_visitor_keeps_their_own_session(place):
    awa, paul, stranger = (place.visitor(f"192.0.2.{n}") for n in (1, 2, 3))
    assert awa.sign_in("awa").headers["location"] == "/me" and paul.sign_in("paul").status_code == 302
    assert [person.get("/me").text for person in (awa, paul, stranger)] == ["Signed in as awa", "Signed in as paul", "Signed in as None"]


def test_the_site_learns_who_is_asking(place):
    visitor = place.visitor("192.0.2.4, 127.0.0.1")
    visitor.get("/", headers={"x-real-ip": "1.2.3.4", "forwarded": "for=1.2.3.4", "host": "lettres.example"})
    seen = {name.lower(): value for name, value in place.site.seen[-1]["headers"].items()}
    assert seen["x-forwarded-for"] == "192.0.2.4" and seen["host"] == "lettres.example" == seen["x-forwarded-host"] and seen["x-forwarded-proto"] == "http"
    assert not {"x-real-ip", "forwarded"} & set(seen) and "python-httpx" not in json.dumps(seen)


def test_uploads_downloads_and_live_streams_pass(place):
    visitor = place.visitor("192.0.2.5")
    picture = bytes(range(256)) * 12_000  # 3 MB, more than is ever checked
    assert visitor.post("/upload", files={"photo": ("me.png", picture, "image/png")}).json()["bytes"] > len(picture)
    assert picture in place.site.uploads[-1]
    assert visitor.get("/download").content == DOWNLOAD
    with visitor.stream("GET", "/news") as news:
        assert "".join(news.iter_text()) == "data: 0\n\ndata: 1\n\ndata: 2\n\n"
    assert visitor.post("/upload", content=b'{"a": "' + b"x" * 1_200_000 + b'"}').status_code == 413  # text must be checked to the end
    assert visitor.head("/").status_code == 200 and visitor.get("/away").headers["location"] == "/me?x=1"


def test_passwords_of_forms_are_never_kept(place):
    visitor = place.visitor("192.0.2.6")
    for body in ({"data": {"email": "awa", "password": "Se cret-o'Neil-77"}}, {"json": {"user": {"email": "awa", "password": "Se cret-o'Neil-77"}}},
                 {"files": {"password": (None, "Se cret-o'Neil-77")}}, {"content": "email=awa&password=Se cret-o'Neil-77"}):
        visitor.post("/login", **body)
    visitor.get("/", params={"token": "Se cret-o'Neil-77"})
    state = place.until(lambda s: sum(row["ip"] == "192.0.2.6" for row in s["traffic"]) == 5, 10, "the requests")
    kept = json.dumps(state) + "".join(json.dumps(place.console.get(f"/api/requests/{row['id']}").json()) for row in state["traffic"] if row["ip"] == "192.0.2.6")
    assert "Neil-77" not in kept and "[redacted]" in kept


def test_observing_stops_nobody_and_says_what_it_would_have_done(place):
    readers = [place.visitor(f"192.0.2.{20 + number}") for number in range(5)]
    for number in range(310):  # what readers of this site look for
        assert readers[number % 5].get("/find", params={"words": f"Article {number}"}).status_code == 200
    thief = place.visitor("203.0.113.5")
    assert "REAL-SECRET-OF-awa" in thief.get("/find", params={"words": THEFT}).text  # the hole is real, and nothing is in the way yet
    found = incident(place, "sqli", "patch_ready")
    assert any("would have been stopped" in entry["note"] for entry in found["timeline"])
    state = place.state()
    assert state["status"]["quarantined"] == [] and state["status"]["totals"]["trapped"] == 0 and state["status"]["totals"]["would_stop"] >= 1


def test_the_rule_was_proven_before_anybody_sees_it(place):
    patch = incident(place, "sqli", "patch_ready")["patch"]
    assert patch["kind"] == "rule" and all(step["ok"] for step in patch["steps"]) and len(patch["steps"]) == 3
    assert "words on GET /find may only hold words without quotes" in patch["explanation"]


def test_an_approved_rule_stops_what_no_signature_knows(place):
    found = incident(place, "sqli", "patch_ready")
    act(place, f"/api/incidents/{found['id']}/approve")
    act(place, "/api/mode/protect")
    before = len(place.site.seen)
    odd = place.visitor("203.0.113.6").get("/find", params={"words": "zzz'||version()||'"})
    assert odd.status_code == 403 and len(place.site.seen) == before  # it never reached the site
    assert place.visitor("192.0.2.60").get("/find", params={"words": "Article 7"}).status_code == 200
    rule = next(rule for rule in place.console.get("/api/rules").json()["rules"] if rule["kind"] == "field")
    assert rule["hits"] >= 1 and incident(place, "sqli", "shielded")


def attack_all_over(visitor):
    """Attacks on three different spots, which no customer sends. Each one is refused by itself, the third locks the sender out."""
    return [visitor.get("/find", params={"words": THEFT}).status_code, visitor.get("/find", params={"sort": THEFT}).status_code,
            visitor.post("/comments", data={"text": "<script>alert(1)</script>"}).status_code]


def test_attacks_are_refused_one_by_one_and_only_an_attack_on_the_whole_site_locks_out(place):
    visitor = place.visitor("203.0.113.7")
    for _ in range(4):  # somebody who writes a course about SQL might do this
        first = visitor.get("/find", params={"words": THEFT})
        assert first.status_code == 403 and "REAL-SECRET" not in first.text and "reference" in first.text
        assert visitor.get("/").status_code == 200
    assert attack_all_over(visitor) == [403] * 3 and visitor.get("/").status_code == 403
    assert "203.0.113.7" in place.state()["status"]["quarantined"]
    neighbour = place.visitor("203.0.113.7", browser="Mozilla/5.0 Somebody else in the same office")
    assert neighbour.get("/").status_code == 200


def test_a_customer_who_calls_is_let_back_in(place):
    visitor = place.visitor("203.0.113.7")
    reference = visitor.get("/").text.split("<b>")[1].split("</b>")[0]
    place.until(lambda s: any(row["id"] == reference for row in s["traffic"]), 10, "the request")
    assert place.console.get(f"/api/requests/{reference}").json()["ip"] == "203.0.113.7"
    act(place, "/api/release", json={"visitor": "203.0.113.7"})
    assert visitor.get("/").status_code == 200


def test_guessing_at_a_form_without_401_is_noticed_and_stopped(place):
    guesser = place.visitor("203.0.113.8")
    answers = [guesser.sign_in("paul", f"guess-{n}").status_code for n in range(12)]
    assert answers[:4] == [200] * 4 and answers[-1] == 403
    found = incident(place, "brute_force", "patch_ready")
    act(place, f"/api/incidents/{found['id']}/approve")
    other = place.visitor("203.0.113.9")
    answers = [other.sign_in("awa", f"guess-{n}").status_code for n in range(7)]
    assert answers == [200] * 5 + [429] * 2, answers  # the approved limit now holds from the sixth guess on
    assert place.visitor("192.0.2.61").sign_in("awa").status_code == 302  # the owner of the account is not locked out


def test_reading_other_peoples_letters_is_stopped(place):
    honest, thief = place.visitor("192.0.2.62"), place.visitor("203.0.113.10")
    honest.sign_in("awa")
    thief.sign_in("paul")
    assert all(honest.get(f"/letters/{n}").status_code == 200 for n in (3, 9, 3, 14))
    answers = [thief.get(f"/letters/{n}").status_code for n in range(1, 60)]
    assert answers[0] == 200 and answers[-1] == 403 and answers.count(200) < 40


def test_an_existing_admin_page_is_no_trap(place):
    assert place.visitor("192.0.2.63").get("/admin").status_code == 200
    bait = place.visitor("203.0.113.11").get("/.env")
    assert bait.status_code == 200 and "PASSWORD" in bait.text and not place.site.reached_by("/.env")  # invented, the site was not asked
    assert not any(row["ip"] == "192.0.2.63" and row["score"] for row in place.state()["traffic"])


def test_a_false_alarm_is_forgiven_for_good(place):
    """An editor writes about HTML. The first text is stopped, a person excuses the field, the next one passes."""
    editor = place.visitor("192.0.2.64")
    editor.sign_in("awa")
    text = {"text": "Put <script src=chart.js></script> into the page"}
    assert editor.post("/comments", data=text).status_code == 403
    found = incident(place, "xss", "patch_ready", "needs_attention")
    act(place, f"/api/incidents/{found['id']}/dismiss")
    assert editor.post("/comments", data=text).status_code == 302
    other = {"text": "Or this: <script>draw('sales', 2026)</script> and it works"}
    assert editor.post("/comments", data=other).status_code == 403
    found = incident(place, "xss", "patch_ready", "needs_attention")
    act(place, f"/api/incidents/{found['id']}/excuse-field")
    assert editor.post("/comments", data=other).status_code == 302
    assert place.visitor("203.0.113.12").post("/comments", data=other).status_code == 403  # a stranger is not excused


def test_the_simulation_and_the_upload_are_locked_on_a_real_site(place):
    before = len(place.site.seen)
    for path in ("/api/simulate/everything", "/api/reset", "/api/dataset/upload"):
        act(place, path, expected=409)
    assert len(place.site.seen) == before


def test_people_are_named_in_the_audit(place):
    entries = [entry["action"] for entry in place.console.get("/api/audit").json()["audit"]]
    assert "switched to protect mode" in entries and "let 203.0.113.7 back in" in entries and any(entry.startswith("switched on RULE-") for entry in entries)


def test_the_summary_counts_what_happened(place):
    text = place.console.get("/api/summary", params={"days": 7}).text
    assert "# Les Lettres: the last 7 days" in text and "SQL injection" in text and "RULE-" in text and "awa" not in text


def test_a_site_that_is_down_is_reported_and_comes_back(place):
    place.site.hang_ups = 1
    assert place.visitor("192.0.2.65").get("/").status_code == 200  # sites close idle connections now and then: asked again
    place.site.hang_ups = 1000
    assert place.visitor("192.0.2.65").get("/").status_code == 502
    state = place.until(lambda s: not s["status"]["site"]["up"], 10, "the outage")
    assert any("does not answer" in reason["why"] for reason in state["status"]["health"]["reasons"])
    place.site.hang_ups = 0
    assert place.visitor("192.0.2.65").get("/").status_code == 200 and place.state()["status"]["site"]["up"]


def test_decisions_survive_a_restart(place):
    locked = place.visitor("203.0.113.13")
    assert attack_all_over(locked) == [403] * 3
    rules = {rule["id"] for rule in place.console.get("/api/rules").json()["rules"]}
    place.console.get("/api/summary")
    place.stop()
    again = Running(place.folder, gateway=18090, console=19010, PROTECT_URL=place.site.url, SITE_NAME="Les Lettres")
    place.process, place.console, place.shop, place.output = again.process, again.console, again.shop, again.output
    state = place.until(lambda s: True, 60, "the second start")
    assert state["status"]["mode"] == "protect" and {rule["id"] for rule in state["rules"]} == rules and len(rules) >= 4
    assert locked.get("/").status_code == 403 and place.visitor("192.0.2.66").get("/find", params={"words": "Article 1"}).status_code == 200

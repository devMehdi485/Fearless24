"""Several sites behind one console. Each has its own process, its own gate and its own records."""
import json
import subprocess
import time

import httpx
import pytest

from fake_github import TOKEN, FakeGitHub
from other_site import OtherSite
from projects import PYTHON
from test_end_to_end import Running
from test_real_site import Visitor, act

THEFT = "zzz' UNION SELECT name, secret FROM members--"


@pytest.fixture(scope="module")
def place(tmp_path_factory):
    one, two, github = OtherSite(), OtherSite(), FakeGitHub(books=PYTHON)
    folder = tmp_path_factory.mktemp("fleet")
    (folder / "data").mkdir()
    subprocess.run([Running.python(), "run.py", "add-user", "chief"], cwd=Running.root(), env=Running.environment(folder), input=b"a-long-test-password\n", check=True, stdout=subprocess.DEVNULL)
    system = Running(folder, gateway=18097, console=19017, DEMO="0", SITES_FROM_PORT="18200", GITHUB_API=github.url, GITHUB_WEB=github.url, UPKEEP_SECONDS="1", RUN_CODE="0")
    system.one, system.two, system.github = one, two, github
    try:
        for _ in range(150):
            try:
                if system.console.get("/healthz").status_code == 200:
                    break
            except httpx.TransportError:
                time.sleep(0.2)
        assert system.console.get("/api/state").status_code == 401
        assert system.console.post("/api/session", json={"name": "chief", "password": "a-long-test-password"}).status_code == 200
        yield system
    finally:
        system.stop()
        for item in (one, two, github):
            item.stop()


def add(place, site, expected=200, **details):
    return act(place, "/api/sites", expected, json={"url": site if isinstance(site, str) else site.url, **details})


def sites(place):
    return {item["name"]: item for item in place.console.get("/api/sites").json()["sites"]}


def test_it_starts_empty_and_says_so(place):
    assert place.state()["status"]["empty"] and place.state()["sites"] == []
    with pytest.raises(httpx.TransportError):
        httpx.get("http://127.0.0.1:18097/", trust_env=False)  # nothing to protect, so nothing listens


@pytest.mark.parametrize("url,domain,why", [
    ("ftp://example.com", "", "must look like"), ("http://user:word@127.0.0.1:1", "", "must look like"), ("http://127.0.0.1:9", "", "does not answer"), ("http://127.0.0.1:19017", "", "of Fearless24 itself|does not answer")])
def test_a_wrong_address_is_explained(place, url, domain, why):
    import re

    assert re.search(why, add(place, url, 409, domain=domain)["detail"])


def test_a_site_is_added_in_one_step_with_its_repository(place):
    act(place, "/api/code/token", json={"token": TOKEN})
    seen = act(place, "/api/sites/check", json={"url": place.one.url})
    assert seen["status"] == 200 and seen["keep_host"] is True
    first = add(place, place.one, name="Les Lettres", domain="lettres.example.com", mode="protect", repository="owner/books")
    assert first["up"] and first["problem"] == "" and first["port"] == 18200 and first["brief"]["mode"] == "protect"
    second = add(place, place.two, name="Second Shop")
    assert second["port"] == 18201 and second["brief"]["mode"] == "observe"
    add(place, place.one, 409)
    assert "already leads" in add(place, place.one.url.replace("127.0.0.1", "localhost"), 409, domain="lettres.example.com")["detail"]
    for _ in range(60):
        if sites(place)["Les Lettres"]["brief"].get("findings"):
            break
        time.sleep(0.5)
    brief = sites(place)["Les Lettres"]["brief"]
    assert brief["repository"] == "owner/books" and brief["findings"] >= 5


def test_each_site_stops_its_own_attacks_and_the_others_never_hear_of_it(place):
    first, second = sites(place)["Les Lettres"], sites(place)["Second Shop"]
    honest, thief = Visitor(first["port"], "192.0.2.61"), Visitor(first["port"], "203.0.113.61")
    assert "Article 1:" in honest.get("/find", params={"words": "Article 1"}).text
    assert "REAL-SECRET" not in thief.get("/find", params={"words": THEFT}).text
    assert not place.one.reached_by("UNION")
    observed = Visitor(second["port"], "203.0.113.61").get("/find", params={"words": THEFT})
    assert "REAL-SECRET" in observed.text  # this site is only observed, so nothing is changed there
    for _ in range(40):
        states = [place.console.get(f"/api/sites/{item['id']}/state").json() for item in (first, second)]
        if all(state["incidents"] for state in states):
            break
        time.sleep(0.3)
    assert [state["status"]["mode"] for state in states] == ["protect", "observe"] and all(len(state["incidents"]) == 1 for state in states)
    assert place.state()["incidents"] == []


def test_a_site_answers_only_to_the_main_console(place):
    item = sites(place)["Les Lettres"]
    text = json.dumps(place.console.get("/api/sites").json())
    assert "key" not in item and TOKEN not in text
    output = subprocess.run(["powershell", "-NoProfile", "-Command", "Get-NetTCPConnection -State Listen -LocalAddress 127.0.0.1 | ForEach-Object { $_.LocalPort }"], capture_output=True, text=True).stdout if Running.windows() else ""
    refused = 0
    for port in map(int, output.split()):
        if port in (19017, 18200, 18201):
            continue
        try:
            reply = httpx.get(f"http://127.0.0.1:{port}/api/state", trust_env=False, timeout=2)
            refused += reply.status_code == 403 and "main one only" in reply.text
        except (httpx.HTTPError, ValueError):
            pass
    assert refused == 2 or not output


def test_who_decides_is_written_down_and_viewers_only_look(place):
    item = sites(place)["Second Shop"]
    act(place, f"/api/sites/{item['id']}/mode/protect")
    entries = place.console.get(f"/api/sites/{item['id']}/audit").json()["audit"]
    assert any(entry["who"] == "chief" for entry in entries)
    subprocess.run([Running.python(), "run.py", "add-user", "guest", "--viewer"], cwd=Running.root(), env=Running.environment(place.folder), input=b"another-long-password\n", check=True, stdout=subprocess.DEVNULL)
    guest = httpx.Client(base_url=place.console.base_url, headers={"x-fearless24": "console"}, trust_env=False, timeout=30)
    assert guest.post("/api/session", json={"name": "guest", "password": "another-long-password"}).status_code == 200
    assert guest.get(f"/api/sites/{item['id']}/state").status_code == 200
    assert guest.post(f"/api/sites/{item['id']}/mode/observe").status_code == 403
    assert guest.delete(f"/api/sites/{item['id']}").status_code == 403


def test_the_live_feed_of_a_site_passes_through(place):
    item = sites(place)["Les Lettres"]
    with place.console.stream("GET", f"/api/sites/{item['id']}/stream") as feed:
        for line in feed.iter_lines():
            if line.startswith("data:"):
                assert json.loads(line[5:])["site"]["name"] == "Les Lettres"
                break


def test_a_gate_that_dies_is_back_within_seconds(place):
    item = sites(place)["Les Lettres"]
    place.kill_child(item["port"])
    started = time.monotonic()
    while time.monotonic() - started < 30:
        try:
            if httpx.get(f"http://127.0.0.1:{item['port']}/", trust_env=False, timeout=3).status_code == 200:
                break
        except httpx.TransportError:
            time.sleep(0.2)
    print(f"back after {time.monotonic() - started:.1f} s")
    assert time.monotonic() - started < 15
    for _ in range(50):
        now = sites(place)["Les Lettres"]
        if now["up"]:
            break
        time.sleep(0.2)
    assert now["restarts"] == 1 and now["brief"]["stopped"] >= 1  # and it remembers


def test_the_web_server_in_front_gets_its_settings(place):
    written = (place.folder / "data" / "Caddyfile").read_text(encoding="utf-8")
    assert "lettres.example.com {" in written and "reverse_proxy 127.0.0.1:18200" in written
    guide = place.console.get(f"/api/sites/{sites(place)['Les Lettres']['id']}/guide").json()
    assert "server_name lettres.example.com;" in guide["nginx"] and "proxy_pass http://127.0.0.1:18200;" in guide["nginx"]


def test_a_site_can_be_taken_out_again(place):
    item = sites(place)["Second Shop"]
    assert place.console.delete(f"/api/sites/{item['id']}").status_code == 200
    assert set(sites(place)) == {"Les Lettres"} and place.console.get(f"/api/sites/{item['id']}/state").status_code == 404
    with pytest.raises(httpx.TransportError):
        httpx.get(f"http://127.0.0.1:{item['port']}/", trust_env=False)

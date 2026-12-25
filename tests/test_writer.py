"""What happens when the disk hangs or is full: visitors notice nothing, and nothing that was decided is lost."""
import json
import sqlite3
import threading
import time
from functools import partial

import pytest

from fearless.detect import inspect
from fearless.memory import ImmuneMemory
from fearless.store import Store
from fearless.writer import ABSENT, Writer
from other_site import OtherSite
from test_end_to_end import Running
from test_real_site import THEFT, Visitor

HANG = 8  # seconds


@pytest.fixture(scope="module")
def place(tmp_path_factory):
    site, folder = OtherSite(), tmp_path_factory.mktemp("disk")
    system = Running(folder, gateway=18170, console=19170, PROTECT_URL=site.url, SITE_NAME="Les Lettres", UPKEEP_SECONDS="1", EVENT_LOG=str(folder / "events.jsonl"))
    system.database, system.events = folder / "data" / "fearless.db", folder / "events.jsonl"
    try:
        system.until(lambda s: True, 60, "start-up")
        system.console.post("/api/mode/protect")
        yield system
    finally:
        system.stop()
        site.stop()


def test_a_disk_that_hangs_holds_no_visitor_up(place):
    """A second program keeps the database for eight seconds. From inside that looks like a disk that hangs: a write does not come back."""
    disk = sqlite3.connect(place.database, isolation_level=None)
    disk.execute("BEGIN IMMEDIATE")
    began, answers, thief = time.monotonic(), [], Visitor(18170, "203.0.113.70")
    decided = {}

    def decide():
        decided["mode"] = place.console.post("/api/mode/observe", timeout=30).status_code

    reader, chief = Visitor(18170, "192.0.2.70"), threading.Thread(target=decide)
    while time.monotonic() - began < HANG:
        start = time.monotonic()
        answers.append((reader.get("/find", params={"words": f"Article {len(answers) % 40}"}).status_code, time.monotonic() - start))
        if len(answers) == 5:
            assert thief.get("/find", params={"words": THEFT}).status_code == 403  # an incident, which has to be written down
        if len(answers) == 20:
            chief.start()
        time.sleep(0.05)
    assert "mode" not in decided  # a decision is only confirmed once it is on the disk
    disk.execute("ROLLBACK")
    chief.join(20)
    assert {status for status, _ in answers} == {200} and max(took for _, took in answers) < 1 and len(answers) > 60
    assert decided["mode"] == 200
    kept = json.loads(disk.execute("SELECT body FROM incidents").fetchone()[0])
    assert kept["attack_type"] == "sqli" and disk.execute("SELECT COUNT(*) FROM audit WHERE action LIKE '%observe%'").fetchone()[0] == 1
    assert place.console.get("/api/audit").json()["intact"] and "203.0.113.70" in place.events.read_text(encoding="utf-8")
    disk.close()


# --- the thread that writes ----------------------------------------------------------------
@pytest.fixture
def writer():
    one = Writer()
    yield one
    one.close(1)


def test_the_order_is_kept_and_only_the_newest_of_a_kind_is_written(writer):
    done, gate = [], threading.Event()
    writer.leave(gate.wait)
    for number in range(3):
        writer.leave(partial(done.append, f"incident {number}"), key="incident", value=number)
        writer.leave(partial(done.append, f"entry {number}"))
    assert writer.left("incident") == 2 and writer.left("nothing") is ABSENT and not writer.settle(0.05)
    gate.set()
    assert writer.settle() and done == ["entry 0", "entry 1", "incident 2", "entry 2"]
    assert writer.left("incident") is ABSENT


def test_a_broken_piece_of_work_does_not_hold_up_the_rest(writer):
    done = []
    writer.leave(lambda: 1 / 0)
    writer.leave(partial(done.append, "next"))
    assert writer.settle() and done == ["next"]


def test_only_lines_of_a_log_are_given_up(writer, monkeypatch):
    monkeypatch.setattr("fearless.writer.LINES", 3)
    done, gate = [], threading.Event()
    writer.leave(gate.wait)
    for number in range(10):
        writer.leave(partial(done.append, number), line=True)
        writer.leave(partial(done.append, "decision"))
    gate.set()
    assert writer.settle() and done.count("decision") == 10 and writer.lost == 10 - (len(done) - 10) > 5


def test_a_full_disk_loses_no_decision(tmp_path):
    """SQLite itself says that the disk is full. Everything goes on, can be read back, and is written once there is room."""
    store = Store(tmp_path / "fearless.db")
    store.put("mode", "observe")
    assert store.writer.settle()
    pages = store.out.execute("PRAGMA page_count").fetchone()[0]
    store.out.execute(f"PRAGMA max_page_count = {pages}")
    incident = store.new_incident(title="Theft " * 20_000, status="watching", requests=[])
    store.save(incident)
    store.put("mode", "protect")
    store.audit("chief", "switched to protect")
    assert not store.writer.settle(0.5) and "full" in store.writer.trouble
    assert store.get("mode") == "protect"  # what counts is what was decided, not what is on the disk
    store.out.execute("PRAGMA max_page_count = 100000")
    assert store.writer.settle(5) and not store.writer.trouble and store.audit_intact() == (True, 1, None)
    store.close()
    again = Store(tmp_path / "fearless.db")
    assert again.get("mode") == "protect" and again.incidents["INC-001"]["title"] == incident["title"]
    again.close()


def test_what_was_left_is_written_before_the_program_ends(tmp_path):
    store = Store(tmp_path / "fearless.db")
    for number in range(300):
        store.audit("chief", f"decision {number}")
    store.close()
    again = Store(tmp_path / "fearless.db")
    assert again.audit_intact() == (True, 300, None)
    again.close()


def test_a_setting_that_was_dropped_is_gone_at_once(tmp_path):
    store, gate = Store(tmp_path / "fearless.db"), threading.Event()
    store.put("rules", [1])
    store.writer.settle()
    store.writer.leave(gate.wait)
    store.drop("rules")
    assert store.get("rules", "none") == "none"
    store.put("rules", [2])
    assert store.get("rules") == [2]
    gate.set()
    store.close()


def test_the_attack_memory_answers_while_its_disk_hangs(tmp_path):
    text = "' UNION SELECT id, username, email, password_hash FROM users--"
    memory, gate = ImmuneMemory(path=tmp_path), threading.Event()
    memory.writer.leave(gate.wait)
    assert memory.remember("sqli", text, "INC-1")
    variant = inspect({"method": "GET", "path": "/", "query": {"q": text.replace("username, email", "email, phone")}, "headers": {}})[0]
    assert memory.recognise(variant)["match"] == "similar"
    gate.set()
    memory.close()
    again = ImmuneMemory(path=tmp_path)
    assert len(again) == 1 and again.recognise(variant)["match"] == "similar"
    again.close()

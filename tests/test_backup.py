"""A server is lost, and everything comes back from a copy that was taken while it worked."""
import io
import os
import subprocess
import sys
import tarfile
import threading

import pytest

from fearless.backup import BackupError, restore, save
from fearless.store import Store
from other_site import OtherSite
from test_end_to_end import ROOT, Running
from test_real_site import THEFT, Visitor, act, incident

PASSWORD = "a-test-password-for-the-copy"


def command(folder, *words, given=""):
    return subprocess.run([sys.executable, "run.py", *words], cwd=ROOT, env=Running.environment(folder), input=given, capture_output=True, text=True, encoding="utf-8")


def test_everything_comes_back_after_the_server_is_lost(tmp_path):
    before, after, copy, site = tmp_path / "before", tmp_path / "after", tmp_path / "copy.tar.gz", OtherSite()
    settings = {"PROTECT_URL": site.url, "SITE_NAME": "Les Lettres", "UPKEEP_SECONDS": "1"}
    for folder in (before, after):
        folder.mkdir()
    system = Running(before, gateway=18180, console=19180, **settings)
    try:
        system.until(lambda s: True, 60, "start-up")
        act(system, "/api/mode/protect")
        readers = [Visitor(18180, f"192.0.2.{number + 1}") for number in range(5)]
        for number in range(310):  # what they look for here, so that a rule can be made
            readers[number % 5].get("/find", params={"words": f"Article {number}"})
        assert Visitor(18180, "203.0.113.80").get("/find", params={"words": THEFT}).status_code == 403
        found = incident(system, "sqli", "patch_ready")
        act(system, f"/api/incidents/{found['id']}/approve")
        assert command(before, "add-user", "chief", given=PASSWORD + "\n").returncode == 0
        saved = command(before, "backup", str(copy))
        assert saved.returncode == 0, saved.stderr
        assert command(before, "backup", str(copy)).returncode != 0  # never over an older one
    finally:
        system.process.kill()  # the server burns down
        system.stop()
    assert os.name == "nt" or copy.stat().st_mode & 0o077 == 0
    back = command(after, "restore", str(copy))
    assert back.returncode == 0 and " intact" in back.stderr and "NOT" not in back.stderr, back.stderr
    system = Running(after, gateway=18180, console=19180, **settings)
    try:
        for _ in range(100):
            try:
                assert system.console.get("/api/state").status_code == 401  # nobody gets in without the account
                break
            except Exception:
                threading.Event().wait(0.3)
        assert system.console.post("/api/session", json={"name": "chief", "password": PASSWORD}).status_code == 200
        state = system.state()
        assert state["status"]["mode"] == "protect" and state["status"]["memory"]["size"] >= 1
        assert [item["id"] for item in state["incidents"] if item["status"] == "shielded"] == [found["id"]]
        assert any(rule["kind"] == "field" and rule["on"] for rule in system.console.get("/api/rules").json()["rules"])
        decisions = system.console.get("/api/audit").json()
        assert decisions["intact"] and any("protect" in entry["action"] for entry in decisions["audit"])
        assert Visitor(18180, "203.0.113.81").get("/find", params={"words": "zzz'||version()||'"}).status_code == 403  # only the rule stops this one
        assert Visitor(18180, "192.0.2.9").get("/find", params={"words": "Article 7"}).status_code == 200
    finally:
        system.stop()
        site.stop()


def test_a_copy_is_whole_although_somebody_writes_all_the_time(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    store, over = Store(data / "fearless.db"), threading.Event()

    def write():
        while not over.is_set():
            store.audit("chief", "decided " + "something " * 50)
            store.writer.settle()

    busy = threading.Thread(target=write)
    busy.start()
    try:
        counts = []
        for number in range(5):
            assert save(data, data / f"copy{number}.tgz") == 2  # the database and its key, not the older copies beside them
            restore(data / f"copy{number}.tgz", tmp_path / f"back{number}")
            again = Store(tmp_path / f"back{number}" / "fearless.db")
            whole, count, _ = again.audit_intact()
            assert whole
            counts.append(count)
            again.close()
    finally:
        over.set()
        busy.join()
        store.close()
    assert counts == sorted(counts) and counts[-1] > counts[0]


def test_a_copy_never_overwrites_and_never_leaves_its_folder(tmp_path):
    with pytest.raises(BackupError, match="nothing to save"):
        save(tmp_path, tmp_path / "copy.tgz")
    data, evil = tmp_path / "data", tmp_path / "evil.tgz"
    data.mkdir()
    (data / "fearless.db").write_text("what is here now")
    with pytest.raises(BackupError, match="not empty"):
        restore(evil, data)
    with tarfile.open(evil, "w:gz") as pack:
        entry = tarfile.TarInfo("../outside.txt")
        entry.size = 4
        pack.addfile(entry, io.BytesIO(b"evil"))
    with pytest.raises(BackupError):
        restore(evil, tmp_path / "new")
    assert not (tmp_path / "outside.txt").exists() and (data / "fearless.db").read_text() == "what is here now"
    (tmp_path / "cut.tgz").write_bytes(evil.read_bytes()[:40])
    with pytest.raises(BackupError):
        restore(tmp_path / "cut.tgz", tmp_path / "newer")

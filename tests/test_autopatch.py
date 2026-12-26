"""Auto-patch: a fix that passed its tests goes live without a person, and nothing else does.

The first part needs no containers. Its judge is a stand-in, so that every kind of trouble can be played. The two stories
at the end run the real program, once with the demo shop and once with a site that has a repository.
"""
import asyncio
import json
import time

import pytest

from fake_github import TOKEN, FakeGitHub
from fearless import config, guardian, sandbox, workshop
from fearless.brain import AUTO, Brain
from fearless.config import ROOT
from fearless.detect import inspect
from fearless.guardian import Guardian
from fearless.policy import ENOUGH, Policy
from fearless.store import Store
from projects import PYTHON
from test_busy import PROVEN, NoModel
from test_end_to_end import HOLES, Running, by_target
from test_guardian import THEFT, Site, code
from test_platform import INCIDENT, ask
from test_real_site import Visitor, act, incident

REFUSED = {**PROVEN, "level": "refused", "reason": "The same attack fails with the fix: it still works"}
HARMLESS = {**PROVEN, "level": "harmless"}


class Place:
    """A repository, the part of Fearless24 that looks after it, and a judge that says what the test wants."""

    def __init__(self, store, github, monkeypatch):
        self.github, self.alone, self.judged, self.verdicts, self.meanwhile = github, True, [], [], {}
        self.keeper = Guardian(store, NoModel(), alone=lambda: self.alone)

        async def judge(files, changed, attack, honest=(), progress=None):
            self.judged.append((dict(files), dict(changed)))
            if happens := self.meanwhile.pop(len(self.judged), None):
                happens()
            return self.verdicts.pop(0) if self.verdicts else PROVEN

        monkeypatch.setattr(workshop, "judge", judge)

    def play(self, *kinds, then=None):
        """Has the weak places of these kinds mended, and waits until nothing goes on any more."""
        async def story():
            if not self.keeper.connection:
                await self.keeper.connect("owner/books")
                await self.quiet()
            for item in [next(item for item in self.keeper.result["findings"] if item["kind"] == kind) for kind in kinds]:
                self.keeper.spawn(self.keeper.mend(item["id"]))
            await self.quiet()
            if then:
                then()
                await self.keeper.follow()
                await self.quiet()
        asyncio.run(asyncio.wait_for(story(), 60))
        assert not self.keeper.last_error, self.keeper.last_error
        return sorted(self.keeper.fixes.values(), key=lambda fix: fix["id"])

    async def quiet(self):
        while self.keeper.tasks:
            await asyncio.sleep(0.01)

    @property
    def main(self):
        return self.github.files(self.github.refs["owner/books"]["main"])

    @property
    def pulls(self):
        return self.github.pulls["owner/books"]


@pytest.fixture
def place(tmp_path, monkeypatch):
    github, store = FakeGitHub(books=PYTHON), Store(tmp_path / "fearless.db")
    for name, value in {"GITHUB_API": github.url, "GITHUB_TOKEN": TOKEN, "MERGE_AFTER": 0, "RUN_CODE": 1}.items():
        monkeypatch.setattr(config, name, value)
    monkeypatch.setattr(guardian, "CHECK_EVERY", 0.02)
    monkeypatch.setattr(guardian, "PATIENCE", (0, 0))
    yield Place(store, github, monkeypatch)
    store.close()
    github.stop()


def notes(fix):
    return [entry["note"] for entry in fix["timeline"]]


# --- a repository ---------------------------------------------------------------------------
def test_a_proven_fix_is_merged_and_only_that(place):
    fix, = place.play("sqli")
    assert fix["status"] == "merged" and len(place.pulls) == 1 and place.pulls[0]["merged"]
    assert [path for path in PYTHON if place.main[path] != PYTHON[path]] == ["shop/store.py"] and "LIKE ?" in place.main["shop/store.py"]
    assert "merged by itself" in place.pulls[0]["body"] and "review before" not in place.pulls[0]["body"]
    assert {entry["who"] for entry in place.keeper.store.audited() if "merged" in entry["action"] or "pull request" in entry["action"] and "FIX" in entry["action"]} == {AUTO}
    assert not any(item["kind"] == "sqli" for item in place.keeper.result["findings"])  # and the newest code was read again


def test_with_human_approval_nothing_is_opened_or_merged_until_the_switch_is_turned(place):
    place.alone = False
    fix, = place.play("sqli")
    assert fix["status"] == "ready" and not place.pulls and place.main == PYTHON
    fix, = place.play(then=lambda: setattr(place, "alone", True))  # what waited goes live too
    assert fix["status"] == "merged" and "LIKE ?" in place.main["shop/store.py"]


@pytest.mark.parametrize("trouble", [workshop.CannotRun("The project does not start here"), workshop.Busy("No verdict within 150 seconds")])
def test_what_was_not_proven_is_never_merged(place, monkeypatch, trouble):
    async def judge(*_):
        raise trouble

    monkeypatch.setattr(workshop, "judge", judge)
    fix, = place.play("sqli")
    assert fix["status"] == "unproven" and not place.pulls and place.main == PYTHON


def test_the_checks_of_the_repository_have_the_last_word(place):
    place.github.checks = ["success", "failure"]
    fix, = place.play("sqli")
    assert fix["status"] == "proposed" and "checks failed" in fix["reason"] and place.main == PYTHON
    said = len(fix["timeline"])
    fix, = place.play(then=lambda: None)  # at the next look nothing has changed, and nothing is said twice
    assert len(fix["timeline"]) == said
    fix, = place.play(then=lambda: setattr(place.github, "checks", ["success", "success"]))
    assert fix["status"] == "merged"


def test_it_waits_for_checks_that_are_running(place, monkeypatch):
    place.github.checks = [None]
    follow, asked = guardian.GitHub.follow, []

    async def watched(self, *args):
        asked.append(1)
        if len(asked) == 4:
            place.github.checks = ["success"]
        return await follow(self, *args)

    monkeypatch.setattr(guardian.GitHub, "follow", watched)
    fix, = place.play("sqli")
    assert fix["status"] == "merged" and len(asked) >= 4


def test_checks_that_never_end_are_told_to_a_person(place, monkeypatch):
    monkeypatch.setattr(guardian, "CHECKS_TAKE", 0.3)
    place.github.checks = [None]
    fix, = place.play("sqli")
    assert fix["status"] == "proposed" and "have not passed within" in fix["reason"] and place.main == PYTHON


def test_a_review_that_the_owner_asks_for_is_not_gone_around(place):
    place.github.review_needed = True
    fix, = place.play("sqli")
    assert fix["status"] == "proposed" and "approving review" in fix["reason"] and place.main == PYTHON
    fix, = place.play(then=lambda: setattr(place.github, "review_needed", False))  # somebody has approved it
    assert fix["status"] == "merged"


def test_a_token_that_may_not_read_checks_and_a_repository_without_merge_commits(place):
    place.github.checks, place.github.ways = None, ("squash",)
    fix, = place.play("sqli")
    assert fix["status"] == "merged"


def test_when_the_branch_moved_the_whole_is_proven_again_before_it_is_merged(place):
    place.meanwhile[1] = lambda: place.github.push("owner/books", {"shop/other.py": "PRICE = 3\n"})
    fix, = place.play("sqli")
    assert fix["status"] == "merged" and place.main["shop/other.py"] == "PRICE = 3\n" and "LIKE ?" in place.main["shop/store.py"]
    tested, changed = place.judged[-1]
    assert len(place.judged) == 2 and {**tested, **changed} == place.main  # what is live is exactly what was tested


def test_a_fix_that_fails_on_the_newest_code_is_not_merged(place):
    place.meanwhile[1] = lambda: place.github.push("owner/books", {"shop/other.py": "PRICE = 3\n"})
    place.verdicts = [PROVEN] + [REFUSED] * 20
    fixes = place.play("sqli")
    assert [fix["status"] for fix in fixes] == ["failed", "failed"] and place.pulls[0]["state"] == "closed" and not place.pulls[0]["merged"]
    assert "LIKE ?" not in place.main["shop/store.py"]


def test_a_hole_that_somebody_closed_meanwhile_needs_no_merge(place):
    place.meanwhile[1] = lambda: place.github.push("owner/books", {"shop/other.py": "PRICE = 3\n"})
    place.verdicts = [PROVEN, HARMLESS]
    fix, = place.play("sqli")
    assert fix["status"] == "harmless" and place.pulls[0]["state"] == "closed" and "LIKE ?" not in place.main["shop/store.py"]


def test_work_of_the_team_on_the_same_file_is_never_overwritten(place):
    line = "\nLIMIT = 20\n"
    place.meanwhile[1] = lambda: place.github.push("owner/books", {"shop/store.py": PYTHON["shop/store.py"] + line})
    fixes = place.play("sqli")
    assert fixes[-1]["status"] == "merged" and line in place.main["shop/store.py"] and "LIKE ?" in place.main["shop/store.py"]


def test_two_fixes_in_one_file_end_up_live_together(place):
    fixes = place.play("path_traversal", "command_injection")
    kinds = {fix["finding"]["kind"] for fix in fixes if fix["status"] == "merged"}
    assert kinds == {"path_traversal", "command_injection"} and not kinds & {item["kind"] for item in place.keeper.result["findings"]}
    tested, changed = place.judged[-1]
    assert {**tested, **changed} == place.main


def test_what_somebody_added_to_the_pull_request_is_not_merged_unseen(place, monkeypatch):
    propose = guardian.GitHub.propose

    async def and_then_somebody_pushes(self, repo, base, branch, *args, **more):
        pull = await propose(self, repo, base, branch, *args, **more)
        head = place.github.refs[repo][branch]
        place.github.refs[repo][branch] = place.github.commit({**place.github.files(head), "shop/other.py": "import os\n"}, "more", [head])
        return pull

    monkeypatch.setattr(guardian.GitHub, "propose", and_then_somebody_pushes)
    fix, = place.play("sqli")
    assert fix["status"] == "proposed" and "never tested" in fix["reason"] and place.main == PYTHON


def test_what_a_person_turned_down_is_not_done_again(place):
    place.github.review_needed = True
    place.play("sqli")
    fix, = place.play(then=lambda: place.pulls[0].update(state="closed"))  # somebody closes the pull request
    place.github.review_needed = False
    assert fix["status"] == "closed"
    fixes = place.play("sqli", then=lambda: None)
    assert [fix["status"] for fix in fixes] == ["closed", "ready"] and len(place.pulls) == 1 and place.main == PYTHON


def test_a_merge_that_a_person_took_back_stays_back(place):
    place.play("sqli")
    place.github.push("owner/books", {"shop/store.py": PYTHON["shop/store.py"]})  # the revert
    place.play(then=lambda: place.keeper.spawn(place.keeper.look()))
    fixes = place.play("sqli", then=lambda: None)
    assert [fix["status"] for fix in fixes] == ["merged", "ready"] and len(place.pulls) == 1 and place.main["shop/store.py"] == PYTHON["shop/store.py"]


def test_a_fix_for_one_repository_never_reaches_another(place):
    place.alone = False
    place.play("sqli")
    place.github.repositories["owner/other"], place.github.pulls["owner/other"] = {"private": True}, []
    place.github.refs["owner/other"] = {"main": place.github.commit(PYTHON)}

    async def move():
        await place.keeper.connect("owner/other")
        await place.quiet()
        place.alone = True
        await place.keeper.follow()
        await place.quiet()

    asyncio.run(move())
    assert not place.github.pulls["owner/other"] and not place.pulls and place.github.files(place.github.refs["owner/other"]["main"]) == PYTHON


def test_after_a_restart_an_interrupted_fix_is_finished(place):
    place.alone = False
    fix, = place.play("sqli")
    fix["status"] = "testing"
    place.keeper.save(fix)
    place.keeper = Guardian(place.keeper.store, NoModel(), alone=lambda: place.alone)  # the program starts again
    place.alone = True
    fixes = place.play(then=lambda: None)
    assert [fix["status"] for fix in fixes] == ["failed", "merged"] and "LIKE ?" in place.main["shop/store.py"]


# --- the demo shop and rules ----------------------------------------------------------------
class Shop:
    """Stands where the running site stands."""

    def __init__(self, remote=False, refuses=0):
        self.remote, self.refuses, self.version, self.source, self.url = remote, refuses, 1, "def search():\n    return 1\n", ""

    async def deploy(self, text):
        if self.refuses:
            self.refuses -= 1
            raise RuntimeError("live did not start")
        self.source, self.version = text, self.version + 1


@pytest.fixture
def brain(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DATA", tmp_path)
    monkeypatch.setattr(config, "EXPORTS", tmp_path / "exports")
    store = Store(tmp_path / "fearless.db")

    def build(**shop):
        made = Brain(Shop(**shop), None, None, store, NoModel(), Policy(store))
        made.told, made._export = [], lambda incident: None
        made.news = lambda incident, what: made.told.append((incident["id"], what))
        return made
    yield build
    store.close()


def waiting(brain, patch):
    fields = {key: value for key, value in INCIDENT.items() if key != "id"}
    found = brain.store.new_incident(**{**json.loads(json.dumps(fields)), "status": "patch_ready"})
    found["patch"] = patch
    return found


def patch_of(brain):
    from fearless import source

    base = source.handler_named(brain.live.source, "search")
    return {"handler": "search", "base_function": base.source if base else "", "imports": [], "helpers": [], "function": "def search():\n    return 2\n", "patched_source": "", "case": {}, "steps": []}


def test_auto_patch_is_how_it_starts_and_the_switch_is_remembered(tmp_path):
    store = Store(tmp_path / "fearless.db")
    policy = Policy(store)
    policy.steer(False, "ada")
    assert Policy(store).autopilot is False
    policy.steer(True, "ada")
    assert Policy(store).autopilot is True and [entry["action"] for entry in store.audited()][:2] == [
        "switched to auto-patch: proven fixes go live by themselves", "switched to human approval: every fix waits for a person"]
    store.close()


def test_a_version_that_does_not_start_is_tried_three_times_and_then_told_to_a_person(brain, monkeypatch):
    brain = brain(refuses=99)
    brain.policy.autopilot = True

    async def approve(incident_id, who):
        await brain.live.deploy("")

    monkeypatch.setattr(brain, "approve", approve)
    found = waiting(brain, {"kind": "", "thin": False})
    for tries, status in ((1, "patch_ready"), (2, "patch_ready"), (3, "needs_attention"), (3, "needs_attention")):
        asyncio.run(brain.catch_up())
        assert (found["patch"]["tries"], found["status"]) == (tries, status)
    assert brain.told == [(found["id"], "decision")] and brain.live.version == 1


def test_without_docker_it_waits_and_says_so_once(brain, monkeypatch):
    brain, down = brain(), [True]
    brain.policy.autopilot = True

    async def approve(incident_id, who):
        if down:
            raise sandbox.SandboxUnavailable("Docker is not running")
        brain.store.incidents[incident_id]["status"] = "patched"

    monkeypatch.setattr(brain, "approve", approve)
    found = waiting(brain, {"kind": "", "thin": False})
    for _ in range(5):
        asyncio.run(brain.catch_up())
    assert found["status"] == "patch_ready" and sum("Docker is not running" in entry["note"] for entry in found["timeline"]) == 1
    down.clear()
    asyncio.run(brain.catch_up())
    assert found["status"] == "patched" and brain.told == [(found["id"], "fixed")]


def test_a_rule_waits_for_enough_honest_visitors_and_then_goes_live_by_itself(brain):
    brain = brain(remote=True)
    brain.policy.autopilot = True
    found = waiting(brain, None)
    asyncio.run(brain._write_rule(found, lambda text: brain.store.save(found, text, "Surgeon")))
    asyncio.run(brain.catch_up())
    assert found["status"] == "patch_ready" and found["patch"]["thin"] and not brain.policy.rules
    for number in range(ENOUGH + 5):
        brain.policy.habits.see(ask(str(number)))
    asyncio.run(brain.catch_up())
    assert found["status"] == "shielded" and "a number" in brain.policy.rules[0]["title"] and brain.policy.rules[0]["on"]
    assert brain.policy.breaks(brain.policy.rules[0], ask("12"), inspect(ask("12"))) is None


def test_with_human_approval_a_fix_stays_where_it_is(brain):
    brain = brain(remote=True)
    brain.policy.autopilot = False
    for number in range(ENOUGH + 5):
        brain.policy.habits.see(ask(str(number)))
    found = waiting(brain, None)
    asyncio.run(brain._write_rule(found, lambda text: brain.store.save(found, text, "Surgeon")))
    for _ in range(3):
        asyncio.run(brain.catch_up())
    assert found["status"] == "patch_ready" and not brain.policy.rules and brain.told == [(found["id"], "decision")]


# --- the real program -------------------------------------------------------------------------
def test_the_demo_shop_is_patched_while_it_is_attacked_and_nobody_approves_anything(tmp_path):
    system = Running(tmp_path, gateway=18190, console=19190, AUTOPILOT=" ")  # a space counts as not set
    try:
        state = system.until(lambda s: s["status"]["sandbox"]["ready"] or "Docker" in s["status"]["sandbox"]["detail"], 60, "start-up")
        if not state["status"]["sandbox"]["ready"]:
            pytest.skip(state["status"]["sandbox"]["detail"])
        assert state["status"]["autopilot"] is True
        assert system.console.post("/api/simulate/everything").status_code == 200
        done = system.until(lambda s: "everything" not in s["status"]["running"] and all(hole in by_target(s) and by_target(s)[hole]["status"] == "patched" for hole in HOLES), 330, "every hole to be closed")  # about 150 seconds. Once Docker started nothing for a minute
        for hole in HOLES:
            assert any(entry["agent"] == AUTO and "live as version" in entry["note"] for entry in by_target(done)[hole]["timeline"]), by_target(done)[hole]["timeline"]
        assert not [ip for ip in done["status"]["quarantined"] if ip.startswith("192.0.2.")] and done["status"]["problems"]["own_errors"] == 0
        assert {entry["who"] for entry in system.console.get("/api/audit").json()["audit"] if "deployed" in entry["action"]} == {AUTO}
        from test_sandbox import CASES

        original, live = (ROOT / "target_app" / "app.py").read_text(encoding="utf-8"), (tmp_path / "data" / "deployed_app.py").read_text(encoding="utf-8")

        async def judge():
            return await asyncio.gather(*[sandbox.verify(original, live, case) for _, case in CASES.values()])

        for name, verdict in zip(CASES, asyncio.run(judge())):
            assert verdict["passed"], (name, verdict["reason"])
    finally:
        system.stop()


def test_an_attack_on_a_real_site_ends_with_the_fix_in_its_main_branch(tmp_path):
    try:
        site = Site(PYTHON)
    except sandbox.SandboxUnavailable as error:
        pytest.skip(str(error))
    github = FakeGitHub(books=PYTHON)
    system = Running(tmp_path, gateway=18195, console=19195, PROTECT_URL=site.url, SITE_NAME="Bookshop", START_MODE="protect", GITHUB_API=github.url, GITHUB_WEB=github.url,
                     GITHUB_TOKEN=TOKEN, AUTOPILOT=" ", MERGE_AFTER="1", UPKEEP_SECONDS="1")
    try:
        system.until(lambda s: True, 60, "start-up")
        act(system, "/api/code/connect", json={"repository": "owner/books", "auto": False})
        system.until(lambda s: s["code"]["findings"], 40, "the audit")
        honest = Visitor(18195, "192.0.2.31")
        for number in range(ENOUGH + 4):
            assert honest.get("/books", params={"title": ("Sand", "Sea", "S", "a")[number % 4]}).status_code == 200
        started = time.monotonic()
        answer = Visitor(18195, "203.0.113.40").get("/books", params={"title": THEFT})
        assert answer.status_code == 403 and "ada reads" not in answer.text
        rule = incident(system, "sqli", "shielded")
        print(f"rule in force after {time.monotonic() - started:.1f} s")
        system.until(lambda s: any(item["status"] == "merged" for item in s["code"]["fixes"]), 120, "the merge")
        print(f"merged after {time.monotonic() - started:.1f} s")
        live = github.files(github.refs["owner/books"]["main"])
        assert [path for path in PYTHON if live[path] != PYTHON[path]] == ["shop/store.py"] and github.pulls["owner/books"][0]["merged"]
        timeline = incident(system, "sqli", "shielded")["timeline"]
        assert any("Merged. The hole is closed" in entry["note"] and entry["agent"] == AUTO for entry in timeline), timeline
        assert rule["patch"]["kind"] == "rule" and next(item for item in code(system)["fixes"])["level"] == "proven"
        attack = {"kind": "sqli", "method": "GET", "path": "/books", "where": "query", "name": "title", "authenticated": False, "query": {"title": "S"}, "form": {}, "json": {}}
        assert asyncio.run(workshop.judge(live, {}, attack))["level"] == "harmless"  # the code in main no longer lets it through
    finally:
        system.stop()
        site.stop()
        github.stop()

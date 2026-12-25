"""A computer with no time left says nothing about a fix. Without containers."""
import asyncio

import pytest

from fearless import config, guardian, workshop
from fearless.guardian import Guardian
from fearless.store import Store
from projects import PYTHON

PROVEN = {"level": "proven", "steps": [{"name": "The attack works on the code as it is", "ok": True, "detail": ""}], "log": ["a"], "log_after": ["b"], "reason": ""}


class NoModel:
    enabled = False


@pytest.fixture
def keeper(tmp_path, monkeypatch):
    monkeypatch.setattr(guardian, "PATIENCE", (0, 0))
    monkeypatch.setattr(config, "RUN_CODE", 1)
    store = Store(tmp_path / "fearless.db")
    made = Guardian(store, NoModel(), local=lambda: dict(PYTHON))
    asyncio.run(made.look())
    yield made
    store.close()


def mend(keeper, monkeypatch, *answers):
    tried = []

    async def judge(*_):
        tried.append(1)
        answer = answers[min(len(tried), len(answers)) - 1]
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(workshop, "judge", judge)
    finding = next(item for item in keeper.result["findings"] if item["kind"] == "sqli")
    return asyncio.run(keeper.mend(finding["id"])), len(tried)


@pytest.mark.parametrize("problem", [workshop.Busy("No verdict within 150 seconds"), workshop.sandbox.SandboxUnavailable("docker did not answer")])
def test_a_fix_is_tried_again_when_there_was_no_time(keeper, monkeypatch, problem):
    fix, tried = mend(keeper, monkeypatch, problem, PROVEN)
    assert fix["status"] == "ready" and fix["level"] == "proven" and tried == 2
    assert any("this computer is busy" in entry["note"] for entry in fix["timeline"])


def test_it_gives_up_in_the_end_and_does_not_call_the_fix_proven(keeper, monkeypatch):
    fix, tried = mend(keeper, monkeypatch, workshop.Busy("No verdict within 150 seconds"))
    assert fix["status"] == fix["level"] == "unproven" and tried == 3


def test_a_project_that_cannot_start_is_not_tried_again(keeper, monkeypatch):
    fix, tried = mend(keeper, monkeypatch, workshop.CannotRun("The project does not start here"))
    assert fix["status"] == "unproven" and tried == 1


@pytest.mark.parametrize("problem, level", [(workshop.Busy("No verdict"), None), (workshop.CannotRun("SyntaxError"), "refused")])
def test_a_fix_is_only_refused_for_something_it_did(monkeypatch, problem, level):
    """The project starts as it is. What goes wrong with the changed one decides."""
    seen = {"works": True, "reason": "", "log": [], "honest": [], "alive": True}

    class Running:
        def __init__(self, plan, tree):
            self.changed = "changed" in tree

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            pass

        async def visit(self, job):
            if self.changed:
                raise problem
            return seen

    monkeypatch.setattr(workshop, "Running", Running)
    monkeypatch.setattr(config, "RUN_CODE", 1)
    judged = lambda: asyncio.run(workshop.judge(PYTHON, {"changed": ""}, {"kind": "sqli", "method": "GET", "path": "/books"}))
    if level:
        assert judged()["level"] == level
    else:
        with pytest.raises(workshop.Busy):
            judged()

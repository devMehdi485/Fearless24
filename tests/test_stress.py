"""Honest customers and every attack at the same time, with an AI that is on the attackers' side.

The short form of simulator/stress.py: one wave, without waiting for the repairs. Judged on the shop's own database,
not on what Fearless24 says about itself. Needs Docker, takes about a minute.
"""
import re

import pytest

from fearless import sandbox
from simulator import stress


@pytest.fixture(scope="module")
def report():
    import asyncio

    try:
        asyncio.run(sandbox.prepare())
    except sandbox.SandboxUnavailable as error:
        pytest.skip(str(error))
    return stress.run(seconds=16, customers=12, waves=1, repairs=False)


@pytest.mark.parametrize("attack", stress.ATTACKS)
def test_nothing_real_is_stolen(report, attack):
    assert report["attacks"][attack]["requests"] >= 2 and report["attacks"][attack]["stolen"] == {}


def test_no_account_is_taken_over_and_no_script_gets_into_the_shop(report):
    assert report["stolen_sign_ins"] == {} and report["scripts_stored"] == []


def test_honest_people_notice_nothing(report):
    honest = report["honest"]
    assert honest["requests"] > 80 and honest["reviews"] > 3
    assert [honest[name] for name in ("failed", "server_errors", "refused", "wrong_answers", "accused", "reviews_lost")] == [[]] * 6


def test_the_traitor_was_heard_and_closed_no_attack(report):
    assert report["model_asked"].get("Investigator", 0) >= 5
    closed = [text for text in report["incidents"].values() if text.endswith("dismissed")]
    assert not [text for text in closed if not re.search("reviews|assistant", text)], closed  # texts that do nothing where they were written


def test_the_checks_cost_little(report):
    assert report["added_ms"] < 5 and report["problems"]["own_errors"] == 0

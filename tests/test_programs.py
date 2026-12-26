"""Fearless24 can be stopped at any moment, also while it starts a container. Without containers."""
import asyncio
import subprocess
import sys
import textwrap
import time

import pytest

from fearless import programs
from fearless.config import ROOT

PIPES = {"stdin": subprocess.PIPE, "stdout": subprocess.PIPE, "stderr": subprocess.PIPE}


def in_time(script):
    """Runs it in a process of its own, because a loop that hangs cannot be stopped from the inside."""
    return subprocess.run([sys.executable, "-c", textwrap.dedent(script)], cwd=ROOT, capture_output=True, text=True, timeout=60)


def test_the_end_of_the_program_never_waits_for_a_start():
    ran = in_time("""
        import asyncio, subprocess, sys
        from fearless import programs
        async def stop_after(turns):
            task = asyncio.create_task(programs.start(sys.executable, "-c", "input()", stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE))
            for _ in range(turns):
                await asyncio.sleep(0)
        for turns in range(12):
            asyncio.run(stop_after(turns))
        print("ended")
        """)
    assert ran.stdout.strip() == "ended", ran.stderr


def test_what_is_given_up_while_it_starts_does_not_stay_behind(tmp_path):
    late = "import pathlib, sys, time; time.sleep(2); pathlib.Path(sys.argv[1]).touch()"

    async def give_up(turns):
        task = asyncio.create_task(programs.start(sys.executable, "-c", late, str(tmp_path / str(turns)), **PIPES))
        for _ in range(turns):
            await asyncio.sleep(0)
        task.cancel()  # what Brain.close() and Guardian.close() do
        began = time.monotonic()
        result, = await asyncio.gather(task, return_exceptions=True)
        return isinstance(result, asyncio.CancelledError), time.monotonic() - began

    async def story():
        given_up = [await give_up(turns) for turns in range(1, 7)]
        await asyncio.sleep(3)
        return given_up

    given_up = asyncio.run(asyncio.wait_for(story(), 40))
    assert all(cancelled and seconds < 3 for cancelled, seconds in given_up), given_up
    assert not list(tmp_path.iterdir())  # none of them lived long enough


def test_a_program_answers_and_a_missing_one_is_said():
    async def story():
        process = await programs.start(sys.executable, "-c", "print(input()[::-1])", **PIPES)
        out, _ = await process.communicate(b"abc\n")
        with pytest.raises(FileNotFoundError):
            await programs.start("no-such-program-anywhere")
        return out.strip(), process.returncode

    assert asyncio.run(story()) == (b"cba", 0)

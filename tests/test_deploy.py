"""A new version takes over while people are in the middle of something. Real processes, no containers."""
import asyncio

import httpx
import pytest

from fearless import targets
from fearless.store import Store
from fearless.targets import LiveApp
from test_platform import gateway

SHOP = '''
import asyncio
from fastapi import FastAPI, Request
from fastapi.responses import StreamingResponse
app = FastAPI()

@app.get("/health")
def health():
    return "ok"

@app.get("/")
def home():
    return "VERSION"

@app.get("/download")
async def download(pieces: int = 20):
    async def write():
        for number in range(pieces):
            yield f"VERSION-{number} "
            await asyncio.sleep(0.1)
    return StreamingResponse(write())

@app.post("/pay")
async def pay(request: Request):
    paid = await request.json()
    await asyncio.sleep(1.5)
    return {"version": "VERSION", "paid": paid["amount"]}
'''


@pytest.fixture
def swap(tmp_path, monkeypatch):
    """Runs a scene with the first version live, and gives it what it needs to bring in the second."""
    monkeypatch.setattr(targets, "DATA", tmp_path)
    store = Store(tmp_path / "fearless.db")

    def play(scene):
        async def run():
            live = LiveApp(SHOP.replace("VERSION", "one"), tmp_path / "live.db")
            await live.start()
            gate = gateway(store, monkeypatch)
            await gate.http.aclose()
            gate.live, gate.http = live, httpx.AsyncClient(trust_env=False, timeout=20)
            try:
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=gate.app), base_url="http://shop.example", timeout=20) as visitor:
                    return await scene(live, visitor, lambda: live.deploy(SHOP.replace("VERSION", "two")))
            finally:
                await gate.http.aclose()
                await live.stop()
        return asyncio.run(run())

    yield play
    store.close()


def test_nobody_loses_a_connection_when_a_patch_goes_live(swap):
    async def scene(live, visitor, deploy):
        old = live.current
        download, payment = asyncio.create_task(visitor.get("/download?pieces=40")), asyncio.create_task(visitor.post("/pay", json={"amount": 12}))
        answers, over = [], asyncio.Event()

        async def shopper():
            while not over.is_set():
                reply = await visitor.get("/")
                answers.append((reply.status_code, reply.json()))

        crowd = [asyncio.create_task(shopper()) for _ in range(5)]
        await asyncio.sleep(0.5)
        await deploy()
        assert not download.done() and old.process.poll() is None  # the download still runs, and the old version waits for it
        assert (await visitor.get("/")).json() == "two"
        await asyncio.sleep(0.5)
        over.set()
        await asyncio.gather(*crowd)
        assert (await download).text.split() == [f"one-{number}" for number in range(40)]
        assert (await payment).json() == {"version": "one", "paid": 12}
        for _ in range(60):
            if not live.leaving:
                break
            await asyncio.sleep(0.1)
        return answers, old.process, live.drained

    answers, old, drained = swap(scene)
    assert {status for status, _ in answers} == {200} and {version for _, version in answers} == {"one", "two"}
    assert old is None and drained["requests"] >= 1 and drained["cut"] == 0


def test_an_endless_answer_does_not_keep_the_hole_open(swap, monkeypatch):
    """Whoever holds on to the old version must not be able to keep it alive."""
    monkeypatch.setattr(targets, "DRAIN_SECONDS", 1)

    async def scene(live, visitor, deploy):
        old, endless = live.current, asyncio.create_task(visitor.get("/download?pieces=600"))
        await asyncio.sleep(0.5)
        await deploy()
        await asyncio.wait({endless}, timeout=15)
        await asyncio.gather(*live.leaving)
        return old.process, live.drained["cut"], (await endless).status_code

    old, cut, status = swap(scene)
    assert old is None and cut == 1 and status == 502  # and not half a file that looks whole


def test_a_version_that_does_not_start_changes_nothing(swap):
    async def scene(live, visitor, deploy):
        before = live.url
        with pytest.raises(RuntimeError, match="did not start"):
            await live.deploy("import nothing_like_this\n")
        return live.url == before and live.version == 1 and (await visitor.get("/")).json()

    assert swap(scene) == "one"

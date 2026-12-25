"""Visitors who hold on to connections without ever saying anything useful."""
import asyncio
import socket
import threading
import time

import pytest
import uvicorn

from fearless import config, door, gateway


class Gate(gateway.Gateway):
    def __init__(self):
        self.open, self.inside, self.problems = gateway.defaultdict(int), {}, {"flooding": 0}


@pytest.fixture
def server(monkeypatch):
    monkeypatch.setattr(config, "HEADER_SECONDS", 1)
    monkeypatch.setattr(config, "CONNECTIONS_PER_ADDRESS", 20)
    monkeypatch.setattr(config, "TRUSTED_PROXIES", [])
    gate = Gate()

    async def app(scope, receive, send):
        if scope["type"] == "http":
            if scope["path"] == "/slow":
                await asyncio.sleep(1.5)
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"2")]})
            await send({"type": "http.response.body", "body": b"ok"})

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, port=port, http=door.protocol(gate), ws="none", lifespan="off", log_level="critical", timeout_keep_alive=30))
    thread = threading.Thread(target=server.run)
    thread.start()
    while not server.started:
        time.sleep(0.02)
    yield gate, lambda: socket.create_connection(("127.0.0.1", port), 10)
    server.should_exit = True
    thread.join(10)


def closed_after(connection, letters=b"X-Slow: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"):
    """Sends one letter every tenth of a second and returns when the server had enough."""
    started = time.monotonic()
    connection.settimeout(0.1)
    for letter in letters:
        try:
            connection.sendall(bytes((letter,)))
            if connection.recv(100) == b"":
                break
        except socket.timeout:
            continue
        except OSError:
            break
    return time.monotonic() - started


def test_somebody_who_never_finishes_a_request_is_shown_out(server):
    gate, connect = server
    silent, slow, second = connect(), connect(), connect()
    slow.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n")
    second.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    assert b"200 OK" in second.recv(1000)
    second.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n")  # polite once, slow afterwards
    assert closed_after(slow) < 2.5 and closed_after(second) < 2.5
    silent.settimeout(3)
    assert silent.recv(10) == b""


def whole(connection):
    """One complete answer. It may arrive in several pieces."""
    said = b""
    while b"\r\n\r\n" not in said:
        said += connection.recv(1000) or pytest.fail(f"closed after {said!r}")
    head, _, body = said.partition(b"\r\n\r\n")
    size = next((int(line.split(b":")[1]) for line in head.lower().split(b"\r\n") if line.startswith(b"content-length:")), 0)
    while len(body) < size:
        body += connection.recv(1000) or pytest.fail("closed in the middle of an answer")
    return head


def test_a_slow_site_and_a_quiet_browser_are_no_reason(server):
    gate, connect = server
    waiting, idle = connect(), connect()
    waiting.sendall(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
    idle.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    whole(idle)
    assert b"200 OK" in whole(waiting)  # the site took longer than the visitor may take to ask
    time.sleep(0.5)
    idle.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    assert b"200 OK" in whole(idle)


def test_one_address_cannot_take_all_connections(server):
    gate, connect = server
    crowd = [connect() for _ in range(20)]
    for one in crowd:
        one.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        whole(one)
    extra = connect()
    extra.settimeout(3)
    try:
        assert extra.recv(10) == b""
    except ConnectionError:
        pass
    assert gate.problems["flooding"] == 1
    for one in crowd:
        one.close()
    until = time.monotonic() + 5
    while gate.open and time.monotonic() < until:
        time.sleep(0.05)
    assert not gate.open and not gate.inside
    again = connect()
    again.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    assert b"200 OK" in whole(again)

"""Fearless24 speaks HTTPS itself, with a certificate that is made here. Needs the program openssl."""
import os
import shutil
import socket
import ssl
import subprocess

import httpx
import pytest

from test_end_to_end import Running
from test_websocket import Browser, Chat

OPENSSL = shutil.which("openssl") or next((path for path in (r"C:\Program Files\Git\mingw64\bin\openssl.exe", r"C:\Program Files\Git\usr\bin\openssl.exe") if os.path.exists(path)), None)


@pytest.fixture(scope="module")
def place(tmp_path_factory):
    if not OPENSSL:
        pytest.skip("openssl is not installed")
    folder = tmp_path_factory.mktemp("https")
    subprocess.run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=chat.example.com", "-addext", "subjectAltName=DNS:chat.example.com,IP:127.0.0.1",
                    "-keyout", str(folder / "key.pem"), "-out", str(folder / "cert.pem")], check=True, capture_output=True)
    chat = Chat()
    system = Running(folder, gateway=18099, console=19019, PROTECT_URL=chat.url, SITE_NAME="Chat", START_MODE="protect", TLS_CERT=str(folder / "cert.pem"), TLS_KEY=str(folder / "key.pem"))
    system.chat, system.trust = chat, ssl.create_default_context(cafile=str(folder / "cert.pem"))
    try:
        system.until(lambda s: True, 60, "start-up")
        yield system
    finally:
        system.stop()


def test_pages_arrive_encrypted_and_attacks_are_refused(place):
    with httpx.Client(base_url="https://127.0.0.1:18099", verify=place.trust, trust_env=False, headers={"x-forwarded-for": "192.0.2.90"}) as visitor:
        assert visitor.get("/").text == "Hello"
        assert visitor.get("/", params={"q": "zzz' UNION SELECT name, password FROM users--"}).status_code == 403


def test_nothing_is_said_without_encryption(place):
    with pytest.raises(httpx.HTTPError):
        httpx.get("http://127.0.0.1:18099/", trust_env=False, timeout=5)


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
def test_old_encryption_is_refused(place):
    def visit(version):
        visitor = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        visitor.check_hostname, visitor.verify_mode = False, ssl.CERT_NONE
        visitor.set_ciphers("ALL:@SECLEVEL=0")  # this visitor would take anything
        visitor.minimum_version = visitor.maximum_version = version
        with socket.create_connection(("127.0.0.1", 18099), 5) as plain, visitor.wrap_socket(plain) as talk:
            return talk.version()

    assert visit(ssl.TLSVersion.TLSv1_2) == "TLSv1.2" and visit(ssl.TLSVersion.TLSv1_3) == "TLSv1.3"
    for version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
        with pytest.raises(ssl.SSLError, match="EOF|ALERT_PROTOCOL_VERSION"):
            visit(version)


def test_live_connections_are_encrypted_and_the_site_is_told(place, monkeypatch):
    connect = socket.create_connection
    monkeypatch.setattr(socket, "create_connection", lambda *args, **options: place.trust.wrap_socket(connect(*args, **options), server_hostname="127.0.0.1"))
    ada = Browser(18099, "192.0.2.91")
    assert ada.status == 101 and ada.ask("Hello") == "Hello"
    assert b"\r\nx-forwarded-proto: https\r\n" in place.chat.heads[-1].lower()
    ada.send("zzz' UNION SELECT name, password FROM users--")
    assert ada.ended_with() == 1008

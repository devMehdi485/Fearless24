"""The way to a real server: the image, the compose file, and the web servers Caddy and nginx in front, all of them real.

Only the ports differ from the compose file, and a small site is added. Needs Docker and three images:

    docker build -t fearless24-server:test .
    docker pull caddy:2-alpine
    docker pull nginx:1.29-alpine
"""
import json
import os
import ssl
import subprocess
import threading
import time

import httpx
import pytest

from fearless.config import ROOT
from test_https import OPENSSL

IMAGES = {"server": "fearless24-server:test", "caddy": "caddy:2-alpine", "nginx": "nginx:1.29-alpine"}
SHOP, CHAT, CONSOLE, WEB = "shop.localhost", "chat.localhost", 29000, 28443
PASSWORD = "only for this trial 24"
OVERRIDE = f"""
services:
  fearless24:
    image: {IMAGES['server']}
    pull_policy: never
    env_file: !override []
    ports: !override ["127.0.0.1:{CONSOLE}:9000"]
    restart: "no"
  caddy:
    ports: !override ["127.0.0.1:{WEB}:443"]
  site: &site
    image: {IMAGES['server']}
    pull_policy: never
    user: "10001"
    command: ["python", "/tests/behind.py"]
    environment: {{PYTHONPATH: "/srv:/tests"}}
    healthcheck: {{disable: true}}
    volumes: ["{(ROOT / 'tests').as_posix()}:/tests:ro"]
    networks: ["front"]
  chat:
    <<: *site
    command: ["python", "/tests/behind.py", "chat"]
"""


TALK = f"""
import socket, ssl
from test_websocket import Browser
real, context = socket.create_connection, ssl._create_unverified_context()
socket.create_connection = lambda *_: context.wrap_socket(real(("caddy", 443), 20), server_hostname="{CHAT}")
ada = Browser(443, "192.0.2.1", Host="{CHAT}", Origin="https://{CHAT}")
print(ada.status, ada.ask("Hello"))
ada.send("zzz' UNION SELECT name, password FROM users--")
print(ada.ended_with())
"""


def docker(*args, check=True, **options):
    done = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180, **options)
    if check and done.returncode:
        raise AssertionError(f"docker {' '.join(args[:4])}: {done.stderr[-600:]}")
    return done.stdout.strip()


class Server:
    def __init__(self, folder):
        self.folder = folder
        (folder / "trial.yml").write_text(OVERRIDE, encoding="utf-8")
        self.compose = ["compose", "-p", "fearless24-trial", "--project-directory", str(ROOT), "-f", str(ROOT / "docker-compose.yml"), "-f", str(folder / "trial.yml")]
        self.down()
        docker(*self.compose, "run", "--rm", "-T", "--no-deps", "fearless24", "python", "run.py", "add-user", "ada", input=PASSWORD + "\n")
        docker(*self.compose, "up", "-d", "fearless24", "caddy", "site", "chat")
        self.console = httpx.Client(base_url=f"http://127.0.0.1:{CONSOLE}", headers={"x-fearless24": "console"}, timeout=60, trust_env=False)
        self.wait(lambda: self.console.get("/healthz").status_code == 200, "the console")
        assert self.console.get("/api/state").status_code == 401
        self.sign_in()
        self.sites = {}
        for domain, port in ((SHOP, 3000), (CHAT, 3001)):
            reply = self.console.post("/api/sites", json={"name": domain, "url": f"http://{'site' if port == 3000 else 'chat'}:{port}", "domain": domain, "mode": "protect"})
            assert reply.status_code == 200, reply.text
            self.sites[domain] = reply.json()
        folder.joinpath("root.crt").write_text(self.wait(lambda: self.inside("caddy", "cat", "/data/caddy/pki/authorities/local/root.crt", check=False), "Caddy's certificate"), encoding="utf-8")
        self.trust = ssl.create_default_context(cafile=str(folder / "root.crt"))
        self.wait(lambda: self.visit("/").status_code == 200, "the site through Caddy")

    def sign_in(self):
        assert self.console.post("/api/session", json={"name": "ada", "password": PASSWORD}).status_code == 200

    def wait(self, check, what, seconds=90):
        end, last = time.monotonic() + seconds, None
        while time.monotonic() < end:
            try:
                if got := check():
                    return got
            except (httpx.HTTPError, OSError) as error:
                last = error
            time.sleep(0.4)
        raise AssertionError(f"{what} did not come within {seconds} s: {last}\n" + docker(*self.compose, "logs", "--tail", "15", check=False))

    def inside(self, service, *command, **options):
        return docker(*self.compose, "exec", "-T", service, *command, **options)

    def visit(self, path, method="GET", domain=SHOP, **options):
        """From this computer, by the site's own name, with a certificate that is really checked."""
        with httpx.Client(verify=self.trust, trust_env=False, timeout=60) as visitor:
            return visitor.request(method, f"https://127.0.0.1:{WEB}{path}", headers={"host": domain, "user-agent": "Mozilla/5.0"}, extensions={"sni_hostname": domain}, **options)

    def state(self, domain=SHOP):
        return self.console.get(f"/api/sites/{self.sites[domain]['id']}/state").json()

    def down(self):
        docker(*self.compose, "--profile", "protect", "down", "-v", "--timeout", "3", check=False)


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    for name in ("server", "caddy"):
        if subprocess.run(["docker", "image", "inspect", IMAGES[name]], capture_output=True).returncode:
            pytest.skip(f"{IMAGES[name]} is not on this computer")
    made = Server.__new__(Server)
    try:
        made.__init__(tmp_path_factory.mktemp("server"))
        yield made
    finally:
        made.down()


def test_visitors_arrive_encrypted_under_the_sites_own_name(server):
    told = server.visit("/basket?item=O'Neill").json()
    assert told["path"] == "/basket?item=O'Neill" and told["host"] == SHOP and told["x-forwarded-proto"] == "https"
    assert server.visit("/upload", "POST", content=os.urandom(3_000_000)).json()["received"] == 3_000_000


def test_the_container_may_do_nothing_it_does_not_need(server):
    who = server.inside("fearless24", "sh", "-c", "id -u; grep CapEff /proc/self/status; touch /srv/x 2>&1; ls -l /data/fearless.db /caddy/Caddyfile | cut -c1-10; ls /var/run/docker.sock 2>&1; true").split("\n")
    assert who[0] == "10001" and who[1].endswith("0000000000000000") and "Read-only" in who[2] and who[3:5] == ["-rw-r--r--", "-rw-------"] and "No such file" in who[5]


def other_visitor(server, path):
    """Somebody with an address of their own, in a container next to Caddy."""
    ask = f"import httpx; print(httpx.Client(verify=False, timeout=60).get('https://caddy{path}', headers={{'host': '{SHOP}', 'user-agent': 'Mozilla/5.0'}}, extensions={{'sni_hostname': '{SHOP}'}}).status_code)"
    return int(server.inside("site", "python", "-c", ask))


def test_an_attacker_is_locked_out_alone(server):
    """Behind a web server everybody seems to come from the same place, unless Fearless24 knows whom to believe."""
    for number, field in enumerate(("q", "sort", "color", "size", "page", "brand")):  # one field alone could be a bad link that somebody clicked
        assert server.visit(f"/find{number}", params={field: "zzz' UNION SELECT name, secret FROM users--"}).status_code == 403
    assert server.visit("/").status_code == 403  # locked out by now
    assert other_visitor(server, "/") == 200
    state = server.state()
    caddy = docker("inspect", "-f", '{{(index .NetworkSettings.Networks "fearless24-trial_front").IPAddress}}', docker(*server.compose, "ps", "-q", "caddy"))
    assert state["status"]["quarantined"] and caddy not in state["status"]["quarantined"] and caddy not in {row["ip"] for row in state["traffic"]}
    assert not state["status"]["problems"]["unknown_proxy"]
    for address in state["status"]["quarantined"]:
        assert server.console.post(f"/api/sites/{server.sites[SHOP]['id']}/release", json={"visitor": address}).status_code == 200
    assert server.visit("/").status_code == 200


def test_a_gate_that_starts_again_costs_nobody_an_error(server):
    """The process of the site is killed while people browse. Caddy holds them back until the new one is there."""
    answers, over = [], threading.Event()

    def browse(number):
        while not over.is_set():
            started = time.monotonic()
            try:
                status = server.visit(f"/page/{number}").status_code
            except httpx.HTTPError as error:
                status = type(error).__name__
            answers.append((status, time.monotonic() - started))
            time.sleep(0.05)

    crowd = [threading.Thread(target=browse, args=(number,)) for number in range(4)]
    for one in crowd:
        one.start()
    time.sleep(1.5)
    kill = "import os, signal\nfor p in filter(str.isdigit, os.listdir('/proc')):\n    try:\n        if f'GATEWAY_PORT={PORT}'.encode() in open(f'/proc/{p}/environ', 'rb').read().split(b'\\0'): os.kill(int(p), signal.SIGKILL); print('killed', p)\n    except OSError: pass"
    assert "killed" in server.inside("fearless24", "python", "-c", kill.replace("{PORT}", str(server.sites[SHOP]["port"])))
    server.wait(lambda: any(took > 1 for _, took in answers) and len(answers) and answers[-1][1] < 1, "the gate")
    time.sleep(1)
    over.set()
    for one in crowd:
        one.join()
    wrong = [status for status, _ in answers if status != 200]
    print(f"{len(answers)} visits, longest wait {max(took for _, took in answers):.1f} s, wrong: {wrong}")
    assert len(wrong) <= len(crowd), wrong  # at most what each of them was in the middle of at that very moment


def test_everything_is_still_there_after_the_whole_server_restarts(server):
    before = server.state()["incidents"]
    docker(*server.compose, "restart", "--timeout", "10", "fearless24")
    server.wait(lambda: server.console.get("/healthz").status_code == 200, "the console")
    assert server.console.get("/api/state").status_code == 401  # everybody signs in again
    server.sign_in()
    server.wait(lambda: server.visit("/").status_code == 200, "the site")
    server.wait(lambda: server.console.get(f"/api/sites/{server.sites[SHOP]['id']}/state").status_code == 200, "the site's own console")
    assert {item["id"] for item in before} and {item["id"] for item in before} <= {item["id"] for item in server.state()["incidents"]}


def test_live_connections_pass_caddy_and_attacks_in_them_do_not(server):
    assert server.inside("site", "python", "-c", TALK).split() == ["101", "Hello", "1008"]


def test_nginx_with_the_settings_from_the_console(server):
    """The very text that the console shows, for two sites one below the other, in the place of Caddy."""
    if subprocess.run(["docker", "image", "inspect", IMAGES["nginx"]], capture_output=True).returncode or not OPENSSL:
        pytest.skip("nginx or openssl is not on this computer")
    settings = "\n".join(server.console.get(f"/api/sites/{site['id']}/guide").json()["nginx"] for site in server.sites.values())
    (server.folder / "sites.conf").write_text(settings, encoding="utf-8", newline="\n")
    mounts = ["-v", f"{(server.folder / 'sites.conf').as_posix()}:/etc/nginx/conf.d/default.conf:ro"]
    for domain in server.sites:
        folder = server.folder / domain
        folder.mkdir()
        subprocess.run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", f"/CN={domain}", "-addext", f"subjectAltName=DNS:{domain}", "-keyout", str(folder / "privkey.pem"), "-out", str(folder / "fullchain.pem")],
                       check=True, capture_output=True)
        mounts += ["-v", f"{folder.as_posix()}:/etc/letsencrypt/live/{domain}:ro"]
    docker(*server.compose, "rm", "-s", "-f", "caddy")
    docker("run", "-d", "--name", "fearless24-trial-nginx", "--network", "fearless24-trial_front", "--ip", "172.31.24.2", "-p", f"127.0.0.1:{WEB}:443", *mounts, IMAGES["nginx"])
    try:
        trust, server.trust = server.trust, ssl.create_default_context(cafile=str(server.folder / SHOP / "fullchain.pem"))
        server.wait(lambda: server.visit("/").status_code == 200, "the site through nginx: " + docker("logs", "fearless24-trial-nginx", check=False), 40)
        told = server.visit("/basket").json()
        assert told["host"] == SHOP and told["x-forwarded-proto"] == "https" and told["x-forwarded-for"] != "172.31.24.2"
        assert server.visit("/upload", "POST", content=os.urandom(3_000_000)).json()["received"] == 3_000_000
        assert server.visit("/find", params={"q": "zzz' UNION SELECT name, secret FROM users--"}).status_code == 403
        talk = TALK.replace('"caddy"', '"172.31.24.2"')
        assert server.inside("site", "python", "-c", talk).split() == ["101", "Hello", "1008"]
    finally:
        server.trust = trust
        docker("rm", "-f", "fearless24-trial-nginx", check=False)

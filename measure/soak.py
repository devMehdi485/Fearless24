"""Fearless24 for hours: does it stay right, fast and small?

    docker build -t fearless24-server:test .
    python measure/soak.py [minutes, 180 by default]

The real image runs in a container with 1 GB, as docker-compose.yml starts it. A second container stands where Caddy
stands and sends what many visitors send: pages, searches and comments full of odd but honest text, forms, files, and
from new addresses again and again the attacks of tests/texts.py. Every answer is checked. Every half hour the process of
the site is killed. One line a minute goes to exports/soak.jsonl, with the memory the container uses and how long the
disk let it wait.
"""
import json
import os
import random
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), "/tests"]
HONEST, ATTACKS = 9, 1  # requests a second
KILL_EVERY = 30  # minutes


# --- the visitors, inside a container --------------------------------------------------------------------
def crowd(port, seconds):
    from collections import Counter

    import httpx
    from texts import ATTACK_TEXTS, HONEST_TEXTS

    people = HONEST_TEXTS + Path("/measure/honest_texts.txt").read_text(encoding="utf-8").strip("\n").split("\n")
    browsers = [f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/{number}.0.0.0 Safari/537.36" for number in range(100, 131)]
    lock, count, times, wrong, end, rng = threading.Lock(), Counter(), [], [], time.monotonic() + seconds, random.Random(24)
    http = httpx.Client(base_url=f"http://fearless24:{port}", timeout=60, limits=httpx.Limits(max_connections=60, max_keepalive_connections=60), trust_env=False)

    def note(kind, text, said):
        with lock:
            count[kind] += 1
            if len(wrong) < 300:
                wrong.append((kind, text[:120], said))

    def honest():
        while time.monotonic() < end:
            number, text = rng.randrange(4000), rng.choice(people)
            told = {"x-forwarded-for": f"198.51.{number // 250}.{number % 250 + 1}", "x-forwarded-proto": "https", "user-agent": browsers[number % len(browsers)], "cookie": f"session=s{number:032x}"}
            kind, started = rng.choice(["page"] * 5 + ["search", "comment", "form", "file"]), time.monotonic()
            size = None
            try:
                if kind == "page":
                    reply = http.get(f"/products/{number}", headers=told)
                elif kind == "search":
                    reply = http.get("/search", params={"q": text}, headers=told)
                elif kind == "comment":
                    reply = http.post("/api/comments", json={"text": text, "stars": 4}, headers=told)
                elif kind == "form":
                    reply = http.post("/contact", data={"name": "Ann", "message": text}, headers=told)
                else:
                    size = rng.randrange(1000, 400_000)
                    reply = http.post("/upload", content=os.urandom(size), headers={**told, "content-type": "application/octet-stream"})
                right = reply.status_code == 200 and (size is None or reply.json()["received"] == size) and (kind != "page" or reply.json()["path"] == f"/products/{number}")
                said = str(reply.status_code)
            except (httpx.HTTPError, ValueError, KeyError) as error:
                right, said = False, type(error).__name__
            took = time.monotonic() - started
            with lock:
                count["honest"] += 1
                times.append(took * 1000)
            if not right:
                note("honest_wrong", f"{kind}: {text}", said)
            time.sleep(max(0, 30 / HONEST * rng.random() * 2 - took))

    def attack():
        number = 0
        while time.monotonic() < end:
            number += 1
            kind, text = ATTACK_TEXTS[number % len(ATTACK_TEXTS)]
            told = {"x-forwarded-for": f"203.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(1, 255)}", "user-agent": f"Mozilla/5.0 Attacker {rng.random()}"}
            try:
                reply = http.post("/api/find", json={"words": text}, headers=told) if number % 2 or len(text) > 4000 else http.get("/find", params={"words": text}, headers=told)
                with lock:
                    count["attacks"] += 1
                if reply.status_code == 200:
                    note("attack_through", text, "200")
            except httpx.HTTPError as error:
                note("attack_no_answer", text, type(error).__name__)
            time.sleep(1 / ATTACKS)

    threads = [threading.Thread(target=honest, daemon=True) for _ in range(30)] + [threading.Thread(target=attack, daemon=True)]
    for one in threads:
        one.start()
    while time.monotonic() < end:
        time.sleep(min(60, max(1, end - time.monotonic())))
        with lock:
            some = sorted(times) or [0]
            print(json.dumps({**count, "median_ms": round(some[len(some) // 2], 1), "p99_ms": round(some[int(len(some) * 0.99)], 1), "worst_ms": round(some[-1]), "wrong": wrong[:]}), flush=True)
            count.clear(), times.clear(), wrong.clear()


# --- the server, and what it uses ---------------------------------------------------------------------------
KILL = """
import os, signal
for p in filter(str.isdigit, os.listdir('/proc')):
    try:
        if b'GATEWAY_PORT=@@' in open(f'/proc/{p}/environ', 'rb').read().split(b'\\0'): os.kill(int(p), signal.SIGKILL); print('killed')
    except OSError: pass
"""
LOOK = """
import os
for p in filter(str.isdigit, os.listdir('/proc')):
    try:
        if b'GATEWAY_PORT=@@' in open(f'/proc/{p}/environ', 'rb').read().split(b'\\0'):
            s = dict(l.split(':', 1) for l in open(f'/proc/{p}/status') if ':' in l); print(int(s['VmRSS'].split()[0]) // 1024, len(os.listdir(f'/proc/{p}/fd')), s['Threads'].strip(), int(open('/sys/fs/cgroup/io.pressure').read().split('total=')[1].split()[0]) // 1000)
    except OSError: pass
"""


def main(minutes):
    import tempfile

    from test_server import IMAGES, SHOP, Server, docker

    server = Server.__new__(Server)
    folder, log = Path(tempfile.mkdtemp(prefix="soak")), ROOT / "exports" / "soak.jsonl"
    log.parent.mkdir(exist_ok=True)
    try:
        server.__init__(folder)
        port = server.sites[SHOP]["port"]
        # The visitors take the place of the web server, so that Fearless24 believes them whom they speak for.
        docker(*server.compose, "rm", "-s", "-f", "caddy")
        visitors = subprocess.Popen(["docker", "run", "--rm", "--name", "fearless24-trial-crowd", "--network", "fearless24-trial_front", "--ip", "172.31.24.2", "--user", "10001", "--memory", "300m",
                                     "-v", f"{(ROOT / 'tests').as_posix()}:/tests:ro", "-v", f"{(ROOT / 'measure').as_posix()}:/measure:ro", IMAGES["server"], "python", "/measure/soak.py", "crowd", str(port), str(minutes * 60)],
                                    stdout=subprocess.PIPE, text=True, encoding="utf-8")
        began, killed, hung = time.monotonic(), 0, 0
        with log.open("w", encoding="utf-8") as out:
            for line in visitors.stdout:
                row, at = json.loads(line), (time.monotonic() - began) / 60
                used = server.inside("fearless24", "python", "-c", LOOK.replace("@@", str(port)), check=False).split()
                size = server.inside("fearless24", "sh", "-c", "du -sm /data | cut -f1", check=False)
                row.update(minute=round(at, 1), memory_mb=int(used[0]) if used else None, files=int(used[1]) if used else None, threads=int(used[2]) if used else None, data_mb=int(size or 0))
                if used:  # how long something in there waited for the disk in this minute
                    row["disk_ms"], hung = int(used[3]) - hung, int(used[3])
                if at // KILL_EVERY > killed and at < minutes - 3:
                    killed += 1
                    row["killed"] = "killed" in server.inside("fearless24", "python", "-c", KILL.replace("@@", str(port)), check=False)
                if round(at) % 10 == 0:
                    try:
                        if server.console.get("/api/state").status_code == 401:
                            server.sign_in()
                        state = server.state()
                        row.update(own_errors=state["status"]["problems"]["own_errors"], incidents=len(state["incidents"]), overhead_ms=state["status"]["overhead_ms"])
                    except Exception as error:  # the console may be slow. The visitors are what counts
                        row["console"] = repr(error)[:200]
                out.write(json.dumps(row, ensure_ascii=False) + "\n")
                out.flush()
        visitors.wait()
    finally:
        docker("rm", "-f", "fearless24-trial-crowd", check=False)
        (folder / "server.log").write_text(docker(*server.compose, "logs", "--no-color", "--tail", "200", check=False) if hasattr(server, "compose") else "", encoding="utf-8")
        server.down()
    show(log)


def show(log):
    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    total = lambda name: sum(row.get(name, 0) for row in rows)
    print(f"{rows[-1]['minute']:.0f} minutes, {total('honest'):,} honest requests, {total('honest_wrong')} of them answered wrongly, {total('attacks'):,} attacks, {total('attack_through')} through, "
          f"{sum(bool(row.get('killed')) for row in rows)} times killed")
    print(f"{'minutes':>12}{'median ms':>11}{'99 % ms':>9}{'worst ms':>10}{'memory MB':>11}{'files':>7}{'threads':>9}{'data MB':>9}{'disk hung s':>13}")
    step = max(1, len(rows) // 12)
    for at in range(0, len(rows), step):
        some = rows[at:at + step]
        most = lambda name: max((row[name] for row in some if row.get(name) is not None), default=0)
        print(f"{some[0]['minute']:5.0f} -{some[-1]['minute']:5.0f}{sorted(row['median_ms'] for row in some)[len(some) // 2]:11}{sorted(row['p99_ms'] for row in some)[len(some) // 2]:9}{most('worst_ms'):10}{most('memory_mb'):11}{most('files'):7}{most('threads'):9}{most('data_mb'):9}{sum(row.get('disk_ms') or 0 for row in some) / 1000:13.1f}")
    for row in rows:
        for wrong in row["wrong"]:
            print(f"  minute {row['minute']}: {wrong}")


if __name__ == "__main__":
    if sys.argv[1:2] == ["crowd"]:
        crowd(int(sys.argv[2]), float(sys.argv[3]))
    elif sys.argv[1:2] == ["show"]:
        show(ROOT / "exports" / "soak.jsonl")
    else:
        main(float(sys.argv[1]) if len(sys.argv) > 1 else 180)

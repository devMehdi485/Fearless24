"""What do visitors notice when the disk hangs?

    docker build -t fearless24-server:test .
    python measure/slow_disk.py [image, fearless24-server:test by default] [writes a second, 2 by default]

Fearless24 runs in a container whose disk the kernel holds down to a few writes a second. For one minute readers come,
and with them attacks of ever new shapes, which have to be written down. Any image can be measured, an older one too.
"""
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECONDS = 60


def inside():
    """The site, Fearless24 and the visitors in one container. Only Fearless24 writes."""
    sys.path[:0] = ["/tests"]
    import httpx
    from other_site import OtherSite
    from texts import ATTACK_TEXTS

    site = OtherSite()
    env = {**os.environ, "PROTECT_URL": site.url, "SITE_NAME": "Slow disk", "GATEWAY_HOST": "127.0.0.1", "CONSOLE_HOST": "127.0.0.1", "GATEWAY_PORT": "8080", "CONSOLE_PORT": "9000",
           "CONSOLE_NAMES": "127.0.0.1", "FEARLESS_DATA": "/data", "UPKEEP_SECONDS": "5"}
    program = subprocess.Popen([sys.executable, "run.py"], cwd="/srv", env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    console = httpx.Client(base_url="http://127.0.0.1:9000", headers={"x-fearless24": "console"}, timeout=60, trust_env=False)
    for _ in range(600):
        try:
            if console.post("/api/mode/protect").status_code == 200:
                break
        except httpx.TransportError:
            pass
        time.sleep(0.2)
    end, times, wrong, attacks = time.monotonic() + SECONDS, [], [], []

    def read(number):
        http = httpx.Client(base_url="http://127.0.0.1:8080", timeout=60, trust_env=False, headers={"x-forwarded-for": f"192.0.2.{number + 1}", "user-agent": f"Mozilla/5.0 Reader {number}"})
        while time.monotonic() < end:
            start = time.monotonic()
            reply = http.get("/find", params={"words": f"Article {len(times) % 40}"})
            times.append((time.monotonic() - start) * 1000)
            if reply.status_code != 200:
                wrong.append(reply.status_code)
            time.sleep(0.2)

    def attack():
        http = httpx.Client(base_url="http://127.0.0.1:8080", timeout=60, trust_env=False)
        for number in range(10**6):
            if time.monotonic() > end:
                return
            text = ATTACK_TEXTS[number % len(ATTACK_TEXTS)][1]
            reply = http.post("/api/find", json={"words": text}, headers={"x-forwarded-for": f"203.0.{number // 250 % 250}.{number % 250 + 1}", "user-agent": f"Mozilla/5.0 Attacker {number}"})
            attacks.append(reply.status_code)
            time.sleep(0.3)

    pressure = lambda: int(Path("/sys/fs/cgroup/io.pressure").read_text().split("total=")[1].split()[0]) / 1e6
    before, threads = pressure(), [threading.Thread(target=read, args=(number,), daemon=True) for number in range(5)] + [threading.Thread(target=attack, daemon=True)]
    for one in threads:
        one.start()
    for one in threads:
        one.join()
    waited, times = pressure() - before, sorted(times)
    at = lambda share: round(times[min(len(times) - 1, int(len(times) * share))], 1)
    state = console.get("/api/state").json()
    print(json.dumps({"answers": len(times), "wrong": len(wrong), "median_ms": at(0.5), "p99_ms": at(0.99), "worst_ms": at(1), "attacks": len(attacks), "through": attacks.count(200),
                      "disk_hung_s": round(waited, 1), "incidents": len(state["incidents"]), "own_errors": state["status"]["problems"]["own_errors"], "learned": state["status"]["memory"]["size"]}), flush=True)
    program.terminate()
    try:
        program.wait(60)
    except subprocess.TimeoutExpired:
        program.kill()


def main(image="fearless24-server:test", writes="2"):
    docker = lambda *command, **options: subprocess.run(["docker", *command], capture_output=True, text=True, encoding="utf-8", **options)
    name = "fearless24-slow-" + image.rpartition(":")[2]
    docker("volume", "create", name)
    try:
        disk = docker("run", "--rm", "-v", f"{name}:/data", image, "sh", "-c", "grep ' /data ' /proc/self/mountinfo | sed 's/.* - [^ ]* \\([^ ]*\\) .*/\\1/'").stdout.strip()
        found = docker("run", "--rm", "--name", name, "--device-write-iops", f"{disk}:{writes}", "-v", f"{name}:/data", "-v", f"{(ROOT / 'tests').as_posix()}:/tests:ro",
                       "-v", f"{(ROOT / 'measure').as_posix()}:/measure:ro", "--entrypoint", "python", image, "/measure/slow_disk.py", "inside", timeout=SECONDS * 4)
        print(f"{image}, {disk} held to {writes} writes a second:", found.stdout.strip() or found.stderr[-2000:])
    finally:
        docker("rm", "-f", name)
        docker("volume", "rm", name)


if __name__ == "__main__":
    inside() if sys.argv[1:2] == ["inside"] else main(*sys.argv[1:3])

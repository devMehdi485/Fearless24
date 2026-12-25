"""Fearless24 as a service on a Debian server, with the very unit that docs/deployment.md tells people to use.

Debian and its systemd are real and run in a container. Needs Docker and this image once:

    docker build -t fearless24-systemd:test -f tests/linux/Dockerfile .
"""
import io
import json
import re
import subprocess
import tarfile
import time

import pytest

from fearless.config import ROOT

IMAGE, NAME, APP = "fearless24-systemd:test", "fearless24-trial-systemd", "/opt/fearless24/app"


def docker(*args, check=True, **options):
    options = {"capture_output": True, "timeout": 120, **({} if isinstance(options.get("input"), bytes) else {"text": True, "encoding": "utf-8", "errors": "replace"}), **options}
    done = subprocess.run(["docker", *args], **options)
    assert not check or not done.returncode, f"docker {' '.join(args[:5])}: {done.stdout[-500:]}{done.stderr[-500:]}"
    return done.stdout if isinstance(done.stdout, bytes) else done.stdout.strip()


def inside(command, **options):
    return docker("exec", *(["-i"] if "input" in options else []), "-w", APP, NAME, "sh", "-c", command, **options)


def wait(check, what, seconds=60):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if got := check():
            return got
        time.sleep(0.5)
    raise AssertionError(f"{what} did not come within {seconds} s\n" + inside("systemctl status fearless24 --no-pager; journalctl -u fearless24 --no-pager | tail -30", check=False))


def healthy():
    return inside("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:9000/healthz", check=False) == "200"


def main_process():
    return int(inside("systemctl show -p MainPID --value fearless24"))


@pytest.fixture(scope="module")
def machine():
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        pytest.skip(f"{IMAGE} is not on this computer")
    files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.splitlines()
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w") as archive:
        for file in files:
            if (ROOT / file).is_file():
                archive.add(ROOT / file, file, filter=lambda info: info.replace(uid=0, gid=0, uname="", gname="", mode=0o644, deep=False))
    unit = re.search(r"```ini\n(\[Unit\].*?)```", (ROOT / "docs" / "deployment.md").read_text(encoding="utf-8"), re.S)[1]
    docker("rm", "-f", NAME, check=False)
    try:
        docker("run", "-d", "--name", NAME, "--cap-add", "SYS_ADMIN", "--cgroupns", "private", "--memory", "1g", "--tmpfs", "/run", "--tmpfs", "/tmp", IMAGE)
        docker("exec", "-i", "-u", "fearless24", NAME, "tar", "-x", "--no-same-owner", "-C", APP, input=packed.getvalue())
        docker("exec", "-i", NAME, "tee", "/etc/systemd/system/fearless24.service", input=unit)
        inside("cp .env.example .env && sed -i 's/^#* *DEMO=.*/DEMO=0/' .env && grep -q '^DEMO=0' .env && chown fearless24 .env")
        docker("exec", "-i", "-u", "fearless24", "-w", APP, NAME, ".venv/bin/python", "run.py", "add-user", "ada", input="only for this trial 24\n")
        wait(lambda: inside("systemctl is-system-running", check=False) in ("running", "degraded"), "systemd")
        inside("systemctl daemon-reload && systemctl enable --now fearless24")
        wait(healthy, "Fearless24")
        yield
    finally:
        docker("rm", "-f", NAME, check=False)


def test_the_unit_has_no_mistakes(machine):
    assert inside("systemd-analyze verify /etc/systemd/system/fearless24.service 2>&1 | grep fearless24.service", check=False) == ""
    assert inside("systemctl is-enabled fearless24") == "enabled"


def test_the_service_may_write_in_its_own_folder_only(machine):
    pid = main_process()
    assert inside(f"ps -o user= -p {pid} 2>/dev/null || stat -c %U /proc/{pid}") == "fearless24"
    assert re.search(r"NoNewPrivs:\s+1", inside(f"cat /proc/{pid}/status"))
    mounts = {line.split()[4]: line.split()[5].split(",")[0] for line in inside(f"cat /proc/{pid}/mountinfo").splitlines()}
    assert mounts["/"] == "ro" and mounts["/opt/fearless24"] == "rw"


def test_it_comes_back_after_a_crash_and_after_an_attack_on_its_process(machine):
    for signal in ("KILL", "SEGV"):
        before, started = main_process(), time.monotonic()
        inside(f"kill -{signal} {before}")
        wait(lambda: main_process() not in (0, before) and healthy(), "the service after " + signal)
        print(f"back {time.monotonic() - started:.1f} s after {signal}")


COOKIES = "curl -s -b /root/jar -c /root/jar -H 'x-fearless24: console' -H 'content-type: application/json' http://127.0.0.1:9000"
BROWSE = """
import http.client, sys, threading, time
answers, end = [], time.monotonic() + float(sys.argv[2])
def browse():
    while time.monotonic() < end:
        started = time.monotonic()
        try:
            line = http.client.HTTPConnection('127.0.0.1', int(sys.argv[1]), timeout=60)
            line.request('GET', '/', headers={'user-agent': 'Mozilla/5.0'})
            status = str(line.getresponse().status)
        except Exception as error:
            status = type(error).__name__
        answers.append((status, time.monotonic() - started))
        time.sleep(0.05)
crowd = [threading.Thread(target=browse) for _ in range(4)]
[one.start() for one in crowd]; [one.join() for one in crowd]
print(len(answers), round(max(took for _, took in answers), 1), sum(status != '200' for status, _ in answers), sorted({status for status, _ in answers}))
"""


def serve_the_site():
    docker("exec", "-d", "-w", "/tmp", NAME, "python3", "-m", "http.server", "3000", "--bind", "127.0.0.1")
    wait(lambda: inside("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/", check=False) == "200", "the site itself")


def ask(site, path="/"):
    return inside(f"curl -s -m 20 -o /dev/null -w '%{{http_code}}' -A Mozilla/5.0 'http://127.0.0.1:{site['port']}{path}'", check=False)


ATTACK = "/?q=zzz%27%20UNION%20SELECT%20name,%20password%20FROM%20users--"


@pytest.fixture(scope="module")
def site(machine):
    serve_the_site()
    inside(COOKIES + "/api/session -d '{\"name\": \"ada\", \"password\": \"only for this trial 24\"}'")
    added = json.loads(inside(COOKIES + "/api/sites -d '{\"name\": \"shop\", \"url\": \"http://127.0.0.1:3000\", \"domain\": \"shop.example.com\", \"mode\": \"protect\"}'"))
    assert "port" in added, added
    return added


def kill_the_gate(site):
    """The process of this site, not the one that looks after it."""
    look = f"for p in $(ls /proc | grep -E '^[0-9]+$'); do tr '\\0' '\\n' 2>/dev/null < /proc/$p/environ | grep -qx GATEWAY_PORT={site['port']} && kill -9 $p && echo killed; done"
    found = docker("exec", "-u", "fearless24", NAME, "sh", "-c", look, check=False)
    assert "killed" in found


def test_a_site_is_protected_by_the_service(site):
    assert ask(site) == "200" and ask(site, ATTACK) == "403"


def test_visitors_wait_while_a_gate_starts_again(site):
    """No web server is in front here that could hold them back."""
    crowd = subprocess.Popen(["docker", "exec", NAME, "python3", "-c", BROWSE, str(site["port"]), "12"], stdout=subprocess.PIPE, text=True)
    time.sleep(3)
    kill_the_gate(site)
    visits, longest, wrong, kinds = crowd.communicate(timeout=60)[0].split(maxsplit=3)
    print(f"{visits} visits, longest wait {longest} s, wrong: {wrong} {kinds}")
    assert float(longest) > 1, "The gate was not away, so this shows nothing"
    assert int(wrong) <= 4, kinds  # what was being answered at that very moment


def test_a_gate_that_does_not_come_back_says_so(site):
    inside("mv run.py away.py")
    try:
        kill_the_gate(site)
        started = time.monotonic()
        wait(lambda: inside(f"curl -s -m 1 -o /dev/null http://127.0.0.1:{site['port']}/; echo $?", check=False) == "7", "a refusal", 60)  # 7: nobody listens
        print(f"refused after {time.monotonic() - started:.0f} s")
    finally:
        inside("mv away.py run.py")
    wait(lambda: ask(site) == "200", "the gate after its repair", 90)


def test_the_site_is_still_protected_after_a_reboot(site):
    docker("restart", "-t", "30", NAME)  # the whole computer
    serve_the_site()
    wait(lambda: healthy() and ask(site, ATTACK) == "403", "the site after the reboot", 90)


def test_it_stops_in_order(machine):
    started = time.monotonic()
    inside("systemctl stop fearless24")
    assert time.monotonic() - started < 25
    assert inside("systemctl show -p Result --value fearless24") == "success"
    assert inside("pgrep -u fearless24 2>/dev/null | wc -l; ls /proc | grep -E '^[0-9]+$' | while read p; do stat -c %U /proc/$p 2>/dev/null; done | grep -c fearless24", check=False).split()[-1] == "0"  # no process of a site is left behind

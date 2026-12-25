"""Tries a fix on somebody's project before anybody is asked to merge it.

The project is started twice in locked containers, as it is and with the fix. They have no network, no rights and an
end. A visitor in a container of its own attacks both and compares what honest visitors see. Nothing of the project
ever runs on this computer itself.

How a project is started is read from its files. What cannot be read there can be said in fearless24.json:
  {"start": "python app.py", "port": 8000, "env": {"DEBUG": "0"}, "dockerfile": "docker/Dockerfile", "test": "pytest -q",
   "services": {"db": {"image": "postgres:16", "env": {"POSTGRES_PASSWORD": "x"}, "port": 5432}},
   "accounts": [{"method": "POST", "path": "/login", "json": {"username": "a", "password": "test-only"}}],
   "requests": [{"method": "GET", "path": "/orders/1", "account": 0}], "watch": ["/"]}
"""
import asyncio
import hashlib
import io
import json
import re
import secrets
import tarfile
import weakref

from . import audit, config, sandbox

RUN_SECONDS, BUILD_SECONDS = 150, 900
FENCE = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "1g", "--memory-swap", "1g", "--cpus", "2", "--pids-limit", "400", "--label", f"fearless24={sandbox.OWNER}"]
_turns = weakref.WeakKeyDictionary()


class CannotRun(Exception):
    """The project does not start here. Its fixes can be written, but not be proven."""


class Busy(CannotRun):
    """There was no time for a verdict. That says something about this computer, not about the fix."""


# --- how a project is started -------------------------------------------------------------------
def recipe(files):
    """What is needed to start the project: image or Dockerfile, command, and what its owner said about it."""
    try:
        said = json.loads(files.get("fearless24.json", "{}"))
        said = said if isinstance(said, dict) else {}
    except ValueError as error:
        raise CannotRun(f"fearless24.json cannot be read: {error}") from error
    plan = {"kind": "", "image": "", "dockerfile": "", "start": "", "port": 0, "env": {}, "services": {}, "accounts": [], "requests": [], "watch": [], "test": ""}
    if not said.get("start"):
        dockerfile = files.get(said.get("dockerfile") or "Dockerfile")
        guess = _python(files) or _node(files) or _php(files)
        if dockerfile and config.BUILD_CODE:
            plan.update(kind="Dockerfile", dockerfile=dockerfile)
        elif guess:
            plan.update(guess)
        else:
            raise CannotRun("How this project is started cannot be read from its files. A file fearless24.json can say it")
    else:
        plan.update(kind="fearless24.json", **{name: value for name, value in (_python(files) or _node(files) or _php(files) or {}).items() if name in ("image", "dockerfile")})
    plan.update({name: said[name] for name in ("image", "start", "port", "env", "services", "accounts", "requests", "watch", "test") if name in said})
    return plan


def _python(files):
    needs = files.get("requirements.txt", "")
    names = {re.split(r"[\s\[<>=!~;@]", line.strip())[0].lower() for line in needs.splitlines() if line.strip() and not line.startswith(("#", "-"))}
    found = None
    for path in sorted(files, key=lambda item: (item.count("/"), item)):
        if not path.endswith(".py") or audit.TESTS.search(path):
            continue
        text, folder = files[path], path.rpartition("/")[0]
        while folder and f"{folder}/__init__.py" in files:  # a package is started from above
            folder = folder.rpartition("/")[0]
        module, inside = path[len(folder) + 1 if folder else 0:-3].replace("/", "."), f"cd {folder} && " if folder else ""
        if path.endswith("manage.py") and "DJANGO_SETTINGS_MODULE" in text:
            found = inside + "python manage.py migrate --noinput; exec python manage.py runserver 0.0.0.0:8000 --noreload"
        elif made := re.search(r"^(\w+)(?:\s*:\s*\w+)?\s*=\s*(FastAPI|Starlette|Litestar|Quart)\(", text, re.M):
            found = f"{inside}exec python -m uvicorn {module}:{made[1]} --host 127.0.0.1 --port 8000"
        elif re.search(r"^(\w+)\s*=\s*Flask\(|def (?:create_app|make_app)\(", text, re.M):
            found = f"{inside}exec python -m flask --app {module} run --host 127.0.0.1 --port 8000"
        elif re.search(r"serve_forever\(|web\.run_app\(|HTTPServer\(", text) and "__main__" in text or path in ("app.py", "main.py", "server.py") and "serve_forever" in text:
            found = f"{inside}exec python {path[len(folder) + 1 if folder else 0:]}"
        if found:
            break
    if not found:
        return None
    plan = {"kind": "Python", "start": found, "image": "python"}
    if config.BUILD_CODE and (needs or "pyproject.toml" in files) and not names <= {"fastapi", "uvicorn", "httpx", "starlette", "pydantic"}:
        install = "pip install --no-cache-dir -r requirements.txt" if needs else "pip install --no-cache-dir ."
        plan.update(image="", dockerfile=f"FROM python:3.12-slim\nWORKDIR /app\nCOPY {'requirements.txt' if needs else '.'} ./\nRUN {install}\nCOPY . .\n")
    if "pytest" in names or "pytest" in files.get("requirements-dev.txt", ""):
        plan["test"] = "python -m pytest -q -x"
    return plan


def _node(files):
    if "package.json" not in files:
        return None
    try:
        package = json.loads(files["package.json"])
    except ValueError:
        return None
    scripts, main = package.get("scripts") or {}, package.get("main") or next((name for name in ("server.js", "index.js", "app.js", "src/index.js", "src/server.js") if name in files), "")
    start = "exec npm start" if "start" in scripts else f"exec node {main}" if main else ""
    if not start:
        return None
    plan = {"kind": "Node.js", "start": start, "image": "node", "env": {"PORT": "8000", "HOST": "127.0.0.1"}}
    if package.get("dependencies") or package.get("devDependencies"):
        install = "npm ci" if "package-lock.json" in files else "npm install"
        plan.update(image="", dockerfile=f"FROM node:22-slim\nWORKDIR /app\nCOPY package*.json ./\nRUN {install}\nCOPY . .\nRUN npm run build --if-present\n")
    if "test" in scripts and "no test specified" not in scripts["test"]:
        plan["test"] = "npm test"
    return plan


def _php(files):
    pages = [path for path in files if path.endswith(".php") and not audit.TESTS.search(path)]
    if not pages:
        return None
    front = min((path for path in pages if path.endswith("index.php")), key=lambda path: (path.count("/"), path), default=min(pages, key=lambda path: (path.count("/"), path)))
    plan = {"kind": "PHP", "start": f"exec php -S 127.0.0.1:8000 -t {front.rpartition('/')[0] or '.'}", "image": "php"}
    if re.search(r'"require"\s*:\s*\{[^}]*"[\w-]+/', files.get("composer.json", "")):
        plan.update(image="", dockerfile="FROM composer:2 AS packages\nWORKDIR /app\nCOPY . .\nRUN composer install --no-interaction --no-scripts\nFROM php:8-cli\nWORKDIR /app\nCOPY --from=packages /app /app\n")
    return plan


async def _image(plan, tree):
    """The image a tree runs in, and whether its files are already inside."""
    if plan["dockerfile"]:
        if not config.BUILD_CODE:
            raise CannotRun("The project needs packages from the internet. Its owner has to allow that they are downloaded")
        tag = "fearless24-project:" + hashlib.sha256(json.dumps([plan["dockerfile"], sorted(tree.items())]).encode()).hexdigest()[:16]
        code, _, _ = await sandbox._docker("image", "inspect", tag)
        if code:
            packed = pack({**{path: text for path, text in tree.items() if path != ".dockerignore"}, "Dockerfile.fearless24": plan["dockerfile"]})
            code, _, why = await sandbox._docker("build", "-q", "-t", tag, "--label", f"fearless24={sandbox.OWNER}", "-f", "Dockerfile.fearless24", "-", stdin=packed, timeout=BUILD_SECONDS)
            if code:
                raise CannotRun(f"The project could not be built: {_last(why)}")
        return tag, True
    if plan["image"] == "python":
        return await sandbox.prepare(), False  # has FastAPI on board
    if plan["image"] in ("php", "node"):
        _, listed, _ = await sandbox._docker("images", plan["image"], "--format", "{{.Repository}}:{{.Tag}}")
        names = [name for name in listed.split() if plan["image"] != "php" or "cli" in name]
        if names:
            return names[0], False
        plan = {**plan, "image": {"php": "php:8-cli", "node": "node:22-slim"}[plan["image"]]}
    code, _, _ = await sandbox._docker("image", "inspect", plan["image"])
    if code:
        if not config.BUILD_CODE:
            raise CannotRun(f"The image {plan['image']} is not on this computer. The owner has to allow that it is downloaded")
        code, _, why = await sandbox._docker("pull", "-q", plan["image"], timeout=BUILD_SECONDS)
        if code:
            raise CannotRun(f"{plan['image']} could not be downloaded: {_last(why)}")
    return plan["image"], False


def pack(tree):
    content = io.BytesIO()
    with tarfile.open(fileobj=content, mode="w") as archive:
        folders = set()
        for path, text in sorted(tree.items()):
            for end in [match.start() for match in re.finditer("/", path)]:
                if path[:end] not in folders:
                    folders.add(path[:end])
                    item = tarfile.TarInfo(path[:end])
                    item.type, item.mode = tarfile.DIRTYPE, 0o777
                    archive.addfile(item)
            raw = text.encode()
            item = tarfile.TarInfo(path)
            item.size, item.mode = len(raw), 0o755 if text.startswith("#!") else 0o666
            archive.addfile(item, io.BytesIO(raw))
    return content.getvalue()


def _last(text):
    text = text.decode(errors="replace") if isinstance(text, bytes) else text
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return " / ".join(lines[-3:])[-400:] or "no reason given"


# --- running it --------------------------------------------------------------------------------
class Running:
    """One version of the project, with its services, behind closed doors."""

    def __init__(self, plan, tree):
        self.plan, self.tree, self.name = plan, tree, "fearless24-work-" + secrets.token_hex(5)
        self.app, self.names = None, []

    def _run(self, what, *args):
        name = f"{self.name}-{what}"
        self.names.append(name)
        return ["run", "--rm", "--name", name, *FENCE, *args]

    async def _must(self, *args, why):
        code, _, error = await sandbox._docker(*args, timeout=60)
        if code:
            raise CannotRun(f"{why}: {_last(error)}")

    async def __aenter__(self):
        try:
            judge = await sandbox.prepare()
            image, packed = await _image(self.plan, self.tree)
            await self._must(*self._run("room", "-d", "--network", "none"), judge, "sleep", str(RUN_SECONDS + 60), why="No container could be started")
            self.room = f"container:{self.name}-room"
            for name, service in self.plan["services"].items():
                settings = [part for key, value in (service.get("env") or {}).items() for part in ("-e", f"{key}={value}")]
                code, _, _ = await sandbox._docker("image", "inspect", service["image"])
                if code and not config.BUILD_CODE:
                    raise CannotRun(f"The image {service['image']} is not on this computer. The owner has to allow that it is downloaded")
                # A database needs to give its files to its own user, which the project's container may not.
                kept = [*self._run(re.sub(r"\W", "", name), "-d", "--network", self.room), *settings, "--cap-add", "CHOWN", "--cap-add", "SETUID", "--cap-add", "SETGID", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER"]
                await self._must(*kept, service["image"], *(service.get("command") or []), why=f"The service {name} did not start")
            settings = [part for key, value in {"HOME": "/tmp", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1", **self.plan["env"]}.items() for part in ("-e", f"{key}={value}")]
            fixed = [*self._run("app", "-i", "--network", self.room, "--tmpfs", "/tmp:size=128m,mode=1777"), *settings]
            if packed:
                start = ["sh", "-c", self.plan["start"]] if self.plan["start"] else []
                command = ["docker", *fixed, image, *start]
            else:
                command = ["docker", *fixed, "--tmpfs", "/app:size=256m,mode=1777,exec", "-w", "/app", image, "sh", "-c", f"tar xof - && {self.plan['start']}"]
            self.app = await asyncio.create_subprocess_exec(*command, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
            self.said = bytearray()
            self.reading = asyncio.create_task(self._listen())
            if not packed:
                self.app.stdin.write(pack(self.tree))
                await self.app.stdin.drain()
            self.app.stdin.close()
            return self
        except BaseException:
            await self.__aexit__()
            raise

    async def _listen(self):
        while piece := await self.app.stdout.read(4096):
            self.said = (self.said + piece)[-20_000:]

    async def visit(self, job):
        ports = [service.get("port") for service in self.plan["services"].values() if service.get("port")]
        job = {"accounts": self.plan["accounts"], "watch": self.plan["watch"], "port": self.plan["port"], "other_ports": ports, "patience": 60 if ports else 30, **job}
        process = await asyncio.create_subprocess_exec(
            "docker", *self._run("visitor", "-i", "--read-only", "--network", self.room), await sandbox.prepare(), "python", "/opt/visitor.py",
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        visit, ended = asyncio.create_task(process.communicate(json.dumps(job).encode())), asyncio.create_task(self.app.wait())
        try:
            await asyncio.wait({visit, ended}, timeout=RUN_SECONDS, return_when=asyncio.FIRST_COMPLETED)
            if not visit.done():
                if ended.done():
                    await asyncio.sleep(0.2)  # its last words
                    raise CannotRun(f"The project does not start here: {_last(bytes(self.said))}")
                raise Busy(f"No verdict within {RUN_SECONDS} seconds")
            out, error = visit.result()
        finally:
            for task in (visit, ended):
                task.cancel()
            if process.returncode is None:
                process.kill()
        try:
            answer = json.loads(out)
        except ValueError:
            raise CannotRun(f"The visitor stopped: {_last(error)}") from None
        if not answer["up"]:
            await asyncio.sleep(0.2)
            raise CannotRun(f"The project does not start here: {_last(bytes(self.said))}")
        return answer

    async def __aexit__(self, *_):
        await asyncio.shield(asyncio.create_task(self._end()))  # nobody who loses patience may leave containers behind

    async def _end(self):
        if self.names:
            try:
                await sandbox._docker("rm", "-f", *self.names[::-1])
            except sandbox.SandboxUnavailable:
                pass
        if self.app:
            try:
                await asyncio.wait_for(self.app.wait(), 10)  # it ends with its container
            except asyncio.TimeoutError:
                self.app.kill()
            self.reading.cancel()


async def _own_tests(plan, tree):
    """The exit code of the project's own tests and the last lines they wrote."""
    image, packed = await _image(plan, tree)
    name = "fearless24-work-" + secrets.token_hex(5) + "-tests"
    command = ["run", "--rm", "-i", "--name", name, *FENCE, "--network", "none", "--tmpfs", "/tmp:size=128m,mode=1777", "-e", "HOME=/tmp"]
    command += [image, "sh", "-c", plan["test"]] if packed else ["--tmpfs", "/app:size=256m,mode=1777,exec", "-w", "/app", image, "sh", "-c", f"tar xof - && {plan['test']}"]
    try:
        code, out, error = await sandbox._docker(*command, stdin=b"" if packed else pack(tree), timeout=RUN_SECONDS)
    except sandbox.SandboxUnavailable as problem:
        await sandbox._docker("rm", "-f", name)
        return 1, str(problem)
    return code, _last(out if out.strip() else error)


async def try_attack(files, attack, honest=()):
    """Whether an attack works on the project as it is. Raises CannotRun when that cannot be found out."""
    if not config.RUN_CODE:
        raise CannotRun("The project may not be run here, its owner did not allow it")
    plan = recipe(files)
    async with Running(plan, files) as project:
        return await project.visit({"attack": attack, "honest": [*plan["requests"], *honest]})


async def judge(files, changed, attack, honest=(), progress=lambda text: None):
    """{"level": "proven" | "refused" | "harmless", "steps", "reason", ...}. Raises CannotRun when nothing can be said."""
    if not config.RUN_CODE:
        raise CannotRun("The project may not be run here, its owner did not allow it")
    plan = recipe(files)
    job = {"attack": attack, "honest": [*plan["requests"], *honest][:30] or [{"method": "GET", "path": "/"}]}
    turn = _turns.setdefault(asyncio.get_running_loop(), asyncio.Semaphore(1))  # two copies of a stranger's project at a time are enough
    async with turn:
        progress(f"Starting the project twice in locked containers ({plan['kind']}), as it is and with the fix")

        async def visit(tree):
            async with Running(plan, tree) as project:
                return await project.visit(job)

        before, after = await asyncio.gather(visit(files), visit({**files, **changed}), return_exceptions=True)
        if isinstance(before, BaseException):
            raise before
        if isinstance(after, CannotRun) and not isinstance(after, Busy):
            return {"level": "refused", "reason": f"With the fix, the project no longer starts: {after}", "steps": [], "log": before["log"], "log_after": []}
        if isinstance(after, BaseException):
            raise after
        steps, pairs = [], list(zip(before["honest"], after["honest"]))
        step = lambda name, ok, detail="": steps.append({"name": name, "ok": bool(ok), "detail": detail})
        step("The attack works on the code as it is", before["works"], before["reason"])
        step("The same attack fails with the fix", after["works"] is False, after["reason"])
        # A page that crashed and now answers is no loss, such as a search for O'Brien.
        same = [(a, b) for a, b in pairs if a["status"] >= 500 > b["status"] > 0 or a["status"] == b["status"] and (not a["steady"] or not b["steady"] or a["print"] == b["print"])]
        other = next((a["request"] for a, b in pairs if (a, b) not in same), "")
        step("Honest visitors see the same pages", len(same) == len(pairs) and after["alive"], f"{len(same)} of {len(pairs)} requests answered alike" + (f", but not {other}" if other else ""))
        if plan["test"] and before["works"] and all(item["ok"] for item in steps):
            progress("Running the project's own tests")
            (old, _), (new, said) = await asyncio.gather(_own_tests(plan, files), _own_tests(plan, {**files, **changed}))
            step("The project's own tests still pass", new == 0 or old != 0, said if not new else f"they fail with and without the fix: {said}" if old else said)
        failed = next((item for item in steps if not item["ok"]), None)
        return {"level": "harmless" if before["works"] is not True else "refused" if failed else "proven", "steps": steps, "log": before["log"], "log_after": after["log"],
                "reason": "" if not failed else f"{failed['name']}: no" + (f" ({failed['detail']})" if failed["detail"] else ""), "kind": plan["kind"]}

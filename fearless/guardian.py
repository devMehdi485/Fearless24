"""Looks after the source code of a site.

It reads the repository whenever somebody pushes, keeps the list of weak places, finds the line behind a live attack,
has a fix written and proven, and opens a pull request. It never merges and never pushes to an existing branch.
"""
import asyncio
import difflib
import json
import logging
import os
import re
import subprocess
import sys
import time

import httpx

from . import audit, config, workshop
from .codemods import NoFix
from .files import write_private
from .github import GitHub, GitHubError, repository
from .llm import LLMError
from .targets import PASSED_ON

log = logging.getLogger("fearless.guardian")
SAME = {"credential_stuffing": "brute_force"}  # attacks that come in through the same weak place
OPEN = ("writing", "testing", "ready", "unproven", "proposed")
ATTEMPTS = 3
PATIENCE = (20, 60)  # seconds until a fix is tried again that got no verdict because the computer was busy
PERMISSIONS = {
    "run": ("RUN_CODE", "run the project in locked containers to test fixes"), "build": ("BUILD_CODE", "download the project's packages and images for that"),
    "models": ("MODELS_SEE_CODE", "show the models' provider the function that needs a fix"), "packages": ("CHECK_PACKAGES", "look up names and versions of packages at osv.dev"),
}


async def aside(module, job, seconds=300):
    """Runs one of our modules in a process of its own. Reading a large project would hold up the visitors otherwise."""
    flags = {"creationflags": subprocess.BELOW_NORMAL_PRIORITY_CLASS} if sys.platform == "win32" else {}
    env = {key: value for key, value in os.environ.items() if key.upper() in PASSED_ON}
    process = await asyncio.create_subprocess_exec(sys.executable, "-m", module, cwd=config.ROOT, env=env, stdin=asyncio.subprocess.PIPE,
                                                   stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, **flags)
    try:
        out, error = await asyncio.wait_for(process.communicate(json.dumps(job).encode()), seconds)
    except BaseException as problem:
        if process.returncode is None:
            process.kill()
        if isinstance(problem, asyncio.TimeoutError):
            raise NoFix(f"No result within {seconds} seconds") from None
        raise
    if process.returncode:
        raise NoFix(f"Reading the code failed: {error.decode(errors='replace').strip()[-200:]}")
    return json.loads(out)


async def repair(do, **job):
    result = await aside("fearless.repair", {"do": do, **job})
    if "refused" in result:
        raise NoFix(result["refused"])
    return result["answer"]


class Guardian:
    def __init__(self, store, llm, alerts=None, history=(), local=None, transport=None):
        self.store, self.llm, self.alerts, self.history, self.transport = store, llm, alerts, history, transport
        self.local = local  # the code of the demo shop, which needs no repository
        self.connection = store.get("repository") or ({"name": config.GITHUB_REPO, "branch": config.GITHUB_BASE, "auto": bool(config.OPEN_PULL_REQUESTS), "private": True} if config.GITHUB_REPO else None)
        self.result = store.get("audit") or {"findings": [], "at": 0, "commit": "", "files": 0, "lines": 0, "languages": [], "unread": []}
        self.fixes = {item["id"]: item for item in store.get("fixes") or []}
        self.ignored = store.get("ignored_findings") or {}
        self.files, self.commit, self.busy, self.last_error = {}, "", "", ""
        self.working, self.tasks = asyncio.Lock(), set()
        for name, on in (store.get("code_permissions") or {}).items():
            setattr(config, PERMISSIONS[name][0], int(on))
        for item in self.fixes.values():
            if item["status"] in ("writing", "testing"):
                item["status"], item["reason"] = "failed", "Interrupted by a restart. It can be started again."

    # --- the connection --------------------------------------------------------------------
    @staticmethod
    def token():
        if config.GITHUB_TOKEN:
            return config.GITHUB_TOKEN
        path = config.GITHUB_TOKEN_FILE
        return path.read_text(encoding="utf-8").strip() if path.exists() else ""

    @staticmethod
    def keep_token(token):
        """In a file that only the owner of this process may read. It is never shown again."""
        if token:
            write_private(config.GITHUB_TOKEN_FILE, token)
        else:
            config.GITHUB_TOKEN_FILE.unlink(missing_ok=True)

    def github(self):
        return GitHub(self.token(), transport=self.transport)

    async def connect(self, name, branch="", auto=False, who="Human"):
        name = repository(name)
        async with self.github() as github:
            about = await github.about(name)
            branch = branch or about["branch"]
            await github.head(name, branch)
        self.connection = {"name": about["name"], "branch": branch, "auto": bool(auto), "private": about["private"], "may_write": about["may_write"], "since": time.time()}
        self.result = {**self.result, "findings": [], "commit": "", "at": 0}
        self.files, self.commit, self.last_error = {}, "", ""
        self.store.put("repository", self.connection)
        self.store.audit(who, f"connected the repository {about['name']}", f"branch {branch}, pull requests {'by itself' if auto else 'only when somebody asks'}")
        self.spawn(self.look())
        return self.connection

    def disconnect(self, who="Human"):
        if self.connection:
            self.store.audit(who, f"disconnected the repository {self.connection['name']}")
        self.connection, self.files, self.commit = None, {}, ""
        self.result = {**self.result, "findings": [], "commit": "", "at": 0}
        self.store.put("repository", None)
        self.store.put("audit", self.result)
        self.tell()

    def permit(self, name, on, who="Human"):
        """What may be done with the code. Each of these leaves this computer or runs something, so a person decides."""
        setting, words = PERMISSIONS[name]
        setattr(config, setting, int(bool(on)))
        self.store.put("code_permissions", {**(self.store.get("code_permissions") or {}), name: bool(on)})
        self.store.audit(who, ("allowed: " if on else "no longer allowed: ") + words)
        self.tell()

    def switch(self, auto, who="Human"):
        if not self.connection:
            raise GitHubError("No repository is connected")
        self.connection["auto"] = bool(auto)
        self.store.put("repository", self.connection)
        self.store.audit(who, "pull requests are opened by themselves" if auto else "pull requests are opened only when somebody asks")
        self.tell()

    def spawn(self, work):
        async def guarded():
            try:
                await work
            except asyncio.CancelledError:
                raise
            except Exception as error:
                self.last_error = f"{type(error).__name__}: {error}"[:300]
                log.exception("Looking after the code failed")
                self.tell()

        task = asyncio.create_task(guarded())
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    # --- reading -----------------------------------------------------------------------------
    async def run(self):
        while True:
            try:
                await self.look()
                await self.follow()
                self.last_error = ""
            except (GitHubError, NoFix) as error:
                self.last_error = str(error)
            except Exception as error:
                self.last_error = f"{type(error).__name__}: {error}"
                log.exception("The audit did not finish and runs again later")
            self.tell()
            await asyncio.sleep(max(1, config.AUDIT_MINUTES) * 60 if self.connection else 20)

    async def look(self, again=False):
        """Reads the code if it changed since the last time."""
        async with self.working:
            if self.connection:
                async with self.github() as github:
                    head = await github.head(self.connection["name"], self.connection["branch"])
                    if head != self.commit:
                        self._say("Reading the repository")
                        self.files, self.commit = await github.files(self.connection["name"], head), head
            elif self.local:
                self.files = self.local()
                self.commit = "live " + str(hash(tuple(self.files.values())) % 10**8)
            else:
                return
            if self.commit == self.result["commit"] and not again:
                self._say("")
                return
            self._say(f"Checking {len(self.files)} files")
            known, first = {item["id"] for item in self.result["findings"]}, not self.result["at"]
            result = await aside("fearless.audit", self.files)
            if config.CHECK_PACKAGES:
                result["findings"] += await self._packages()
            self.result = {**result, "commit": self.commit, "at": time.time(), "new": [item["id"] for item in result["findings"] if item["id"] not in known]}
            self.store.put("audit", self.result)
            worst = [item for item in result["findings"] if item["id"] not in known and item["severity"] == "high" and item["id"] not in self.ignored]
            if worst and self.alerts and self.connection and not first:
                self.alerts.tell("finding", f"{len(worst)} new weak place{'s' if len(worst) > 1 else ''} in {self.connection['name']}, the first is {worst[0]['title']}")
            self._say("")

    def _say(self, text):
        self.busy = text
        self.tell()

    def tell(self):
        self.store.emit("code", self.public())

    async def _packages(self):
        """Known holes in the packages of the project, from the public list osv.dev. Only names and versions are sent."""
        used = packages(self.files)
        found = []
        async with httpx.AsyncClient(timeout=30, transport=self.transport, trust_env=False) as http:
            for start in range(0, len(used), 500):
                part = used[start:start + 500]
                try:
                    reply = await http.post("https://api.osv.dev/v1/querybatch", json={"queries": [{"package": {"name": name, "ecosystem": system}, "version": version} for system, name, version, _ in part]})
                    answers = reply.json()["results"]
                except (httpx.HTTPError, ValueError, KeyError) as error:
                    self.last_error = f"The list of known holes in packages could not be asked: {type(error).__name__}"
                    return found
                for (system, name, version, path), answer in zip(part, answers):
                    if holes := [item["id"] for item in (answer or {}).get("vulns") or []]:
                        found.append(audit.Finding("vulnerable_package", path, 1, f"{name} {version}", f"Known holes: {', '.join(holes[:4])}{' and more' if len(holes) > 4 else ''}. A newer version closes them", field=name).as_dict())
        return found

    # --- from an attack to its place in the code ------------------------------------------------
    def behind(self, incident):
        """The findings that can explain an incident, the best match first."""
        kind = SAME.get(incident["attack_type"], incident["attack_type"])
        name = (incident.get("injection") or {}).get("name", "").rsplit(".", 1)[-1].lower()
        fitting = [item for item in self.result["findings"] if item["kind"] == kind and audit.fits(item, incident["method"], incident["path"])]
        # Stored text is written on one page and shown on another.
        shown = [item for item in self.result["findings"] if kind == "xss" and item["kind"] == "xss" and not item["sure"] and item not in fitting]
        return sorted(fitting, key=lambda item: (item["field"].lower() != name, not item["sure"])) + shown

    def attack_of(self, incident):
        """What the visitor of the workshop has to repeat."""
        last = incident["requests"][-1]
        injection = incident.get("injection") or {}
        numbered = re.findall(r"\d+", incident["path"])
        return {"kind": SAME.get(incident["attack_type"], incident["attack_type"]), "method": incident["method"], "path": incident["path"],
                "where": injection.get("where") or ("path" if numbered else "query"), "name": injection.get("name") or (numbered[-1] if numbered else ""), "authenticated": bool(last.get("authenticated")),
                **{part: self._harmless(last.get(part)) for part in ("query", "form", "json")}}

    @staticmethod
    def _harmless(fields):
        """The other fields of a request, without anything that belongs to the visitor."""
        return {name: "1" if isinstance(value, str) and re.search(r"[#\[]|redacted", value) else value if isinstance(value, (int, float, bool)) else str(value)[:60]
                for name, value in (fields if isinstance(fields, dict) else {}).items() if not isinstance(value, (dict, list))}

    def attack_on(self, finding):
        """An attack on a place that nobody has attacked yet."""
        if not finding["route"] or not (finding["field"] or finding["kind"] in ("idor", "exfiltration", "brute_force")):
            return None
        path = re.sub(r"\{(\w+)[^}]*\}|<(?:\w+:)?(\w+)>|:(\w+)", lambda match: f"\0{match[1] or match[2] or match[3]}\0", finding["route"])
        in_path = f"\0{finding['field']}\0" in path
        path = re.sub(r"\0(\w+)\0", lambda match: "fl24spot" if match[1] == finding["field"] and finding["kind"] != "idor" else "1", path)
        method = finding["method"] or "GET"
        name = "fl24spot" if in_path and finding["kind"] != "idor" else "" if finding["kind"] == "idor" else finding["field"]
        where = "header" if finding["kind"] == "auth_bypass" else "path" if in_path else "query" if method == "GET" else "json"
        return {"kind": finding["kind"], "method": method, "path": path, "where": where, "name": name, "authenticated": finding["kind"] in ("idor", "exfiltration")}

    def _honest(self, path=""):
        """What honest visitors of this site ask for, without anything personal: only pages that everybody can see."""
        found = {}
        for event in self.history:
            request = event["request"]
            if event["route"] == "app" and event["status"] == 200 and event["score"] < config.REVIEW_AT and request["method"] == "GET" and not request.get("authenticated"):
                if not re.search(r"[#\[]|redacted|@", json.dumps(request.get("query") or {}) + request["path"]):
                    found[(request["path"], json.dumps(request.get("query") or {}, sort_keys=True))] = {"method": "GET", "path": request["path"], "query": request.get("query") or {}}
        return sorted(found.values(), key=lambda item: item["path"] != path)[:20]

    # --- fixing ------------------------------------------------------------------------------
    def _new(self, finding, incident, who):
        number = self.store.get("last_fix", 0) + 1
        self.store.put("last_fix", number)
        fix = {"id": f"FIX-{number:03d}", "at": time.time(), "finding": finding, "incident": incident["id"] if incident else "", "status": "writing", "level": "", "reason": "", "steps": [],
               "log": [], "log_after": [], "diff": "", "files": {}, "explanation": "", "engine": "", "commit": self.commit, "pull_request": None, "timeline": []}
        self.fixes[fix["id"]] = fix
        self.save(fix, "Started", who)
        return fix

    def save(self, fix, note="", who="Surgeon"):
        if note:
            fix["timeline"].append({"at": time.time(), "agent": who, "note": note})
        kept = sorted(self.fixes.values(), key=lambda item: item["at"])[-60:]
        self.fixes = {item["id"]: item for item in kept}
        self.store.put("fixes", kept)
        self.tell()

    async def respond(self, incident, note):
        """A live attack: find the place, prove the fix, and propose it."""
        if not self.connection:
            return None
        if not self.files:
            await self.look(again=True)
        places = self.behind(incident)
        if not places:
            note(f"No place in {self.connection['name']} explains this attack by itself. A person has to look at the code of this page")
            return None
        best = None
        for finding in places[:3]:
            note(f"This is the likely place in the code: {finding['path']}, line {finding['line']}")
            best = await self.mend(finding["id"], incident)
            if best["status"] in ("ready", "proposed"):
                break
        said = {"ready": "Fix proven: the attack works on the code as it is and fails with the change", "proposed": f"Pull request opened: {(best['pull_request'] or {}).get('url')}",
                "unproven": f"A fix is written, but it could not be proven: {best['reason']}", "failed": f"No fix yet: {best['reason']}", "harmless": "The attack does not work on the code in the repository"}
        text = said.get(best["status"], best["status"])
        if not any(entry["note"] == text for entry in incident["timeline"][-3:]):  # opening the pull request has said so already
            note(text)
        return best

    async def mend(self, finding_id, incident=None, who="Surgeon"):
        finding = next((item for item in self.result["findings"] if item["id"] == finding_id), None)
        if finding is None:
            raise KeyError(finding_id)
        going = next((item for item in self.fixes.values() if item["finding"]["id"] == finding_id and item["status"] in OPEN), None)
        if going:
            if incident and not going["incident"]:
                going["incident"] = incident["id"]
                self.save(going, f"{incident['id']} attacked this place", "Gateway")
            return going
        if not self.files:
            await self.look(again=True)
        fix, files = self._new(finding, incident, who), dict(self.files)
        attack = self.attack_of(incident) if incident else self.attack_on(finding)
        try:
            await self._write(fix, files, attack, incident)
        except (GitHubError, workshop.sandbox.SandboxUnavailable) as error:
            fix.update(status="failed", reason=str(error))
            self.save(fix, str(error))
        except Exception as error:
            fix.update(status="failed", reason=f"{type(error).__name__}: {error}"[:300])
            self.save(fix, fix["reason"])
            log.exception("A fix was not finished")
        if fix["status"] == "ready" and self.connection and self.connection["auto"]:
            try:
                await self.propose(fix["id"], "Fearless24")
            except GitHubError as error:
                self.save(fix, f"The pull request was not opened: {error}", "GitHub")
        return fix

    async def _write(self, fix, files, attack, incident):
        finding, refusals = fix["finding"], []
        engines = ["codemod"] + ["model"] * (ATTEMPTS if self.llm.enabled and config.MODELS_SEE_CODE else 0)
        honest = self._honest(attack["path"] if attack else "")
        for engine in engines:
            fix["status"] = "writing"
            try:
                if engine == "codemod":
                    written = await repair("write", files=files, finding=finding)
                else:
                    self.save(fix, f"Asking {config.SURGEON_MODEL}")
                    from .repair import SYSTEM
                    asked = await repair("question", files=files, finding=finding, evidence=incident["signals"][0]["reason"] if incident else "", refusals=refusals)
                    answer = await self.llm.chat("surgeon", config.SURGEON_MODEL, config.SURGEON_UNITS, SYSTEM, asked, max_tokens=5000, timeout=120,
                                                 temperature=0.1 + 0.2 * len(refusals), think=bool(config.SURGEON_THINKS))
                    written = await repair("accept", files=files, finding=finding, answer=answer)
                    written["engine"] = config.SURGEON_MODEL
            except NoFix as error:
                refusals.append(str(error))
                self.save(fix, f"{'No rule fits' if engine == 'codemod' else 'Refused'}: {error}")
                continue
            except LLMError as error:
                refusals.append(str(error))
                self.save(fix, f"The model was not available: {error}")
                break
            fix.update(files=written["files"], explanation=written["explanation"], engine=written["engine"], diff=diff(files, written["files"]))
            if attack is None:
                fix.update(status="unproven", level="unproven", reason="It is not known how a visitor reaches this place, so no attack could be tried")
                self.save(fix, fix["reason"])
                return
            fix["status"] = "testing"
            self.save(fix, "Trying the attack on the project before and after the change")
            try:
                for patience in (*PATIENCE, None):
                    try:
                        verdict = await workshop.judge(files, written["files"], attack, honest, lambda text: self.save(fix, text, "Workshop"))
                        break
                    except (workshop.Busy, workshop.sandbox.SandboxUnavailable) as error:
                        if patience is None:
                            raise
                        self.save(fix, f"No verdict yet, this computer is busy: {error}. Trying again in {patience} seconds", "Workshop")
                        await asyncio.sleep(patience)
            except (workshop.CannotRun, workshop.sandbox.SandboxUnavailable) as error:
                fix.update(status="unproven", level="unproven", reason=str(error))
                self.save(fix, f"Not proven: {error}", "Workshop")
                return
            fix.update({name: verdict[name] for name in ("level", "steps", "log", "log_after", "reason")})
            if verdict["level"] == "proven":
                fix["status"] = "ready"
                self.save(fix, "Proven: the attack works on the code as it is, fails with the change, and honest visitors see the same pages", "Workshop")
                return
            if verdict["level"] == "harmless":
                fix["status"] = "harmless"
                self.save(fix, "The attack does not work on this code, so there is nothing to fix here" + (f" ({verdict['steps'][0]['detail']})" if verdict["steps"] else ""), "Workshop")
                return
            refusals.append(verdict["reason"])
            self.save(fix, f"Refused: {verdict['reason']}", "Workshop")
        why = refusals[-1] if refusals else "no fix was written"
        if len(engines) == 1 and not config.MODELS_SEE_CODE:
            why += ". The Surgeon's model could write one, if it may see the function in question"
        fix.update(status="failed", reason=why)
        self.save(fix, f"No fix: {why}")

    # --- proposing ------------------------------------------------------------------------------
    async def propose(self, fix_id, who="Human"):
        """Opens the pull request. What was not proven becomes a draft and says so."""
        fix = self.fixes[fix_id]
        if fix["status"] not in ("ready", "unproven"):
            raise GitHubError(f"{fix_id} is {fix['status']}")
        if not self.connection:
            raise GitHubError("No repository is connected")
        if not self.token():
            raise GitHubError("A GitHub token is needed to open a pull request")
        title, body = pull_request(fix)
        repo, base = self.connection["name"], self.connection["branch"]
        async with self.github() as github:
            head = await github.head(repo, base)
            if head != fix["commit"]:  # somebody pushed meanwhile. Only an untouched file may be replaced as a whole
                now = await github.files(repo, head)
                if any(now.get(path) != self.files.get(path) for path in fix["files"]) or self.commit != fix["commit"]:
                    fix.update(status="failed", reason="The code changed since the fix was proven. It has to be written again")
                    self.save(fix, fix["reason"], "GitHub")
                    raise GitHubError(fix["reason"])
            branch = f"fearless24/{fix['id'].lower()}-{fix['finding']['kind'].replace('_', '-')}-{int(time.time())}"
            fix["pull_request"] = await github.propose(repo, base, branch, fix["files"], title, body, head, draft=fix["status"] == "unproven")
        fix["status"] = "proposed"
        self.save(fix, f"Pull request opened: {fix['pull_request']['url']}", who)
        self.store.audit(who, f"opened a pull request for {fix_id}", fix["pull_request"]["url"])
        incident = self.store.incidents.get(fix["incident"])
        if incident:
            self.store.save(incident, f"Pull request opened: {fix['pull_request']['url']}", who)
        if self.alerts:
            self.alerts.tell("pull_request", f"{title}: {fix['pull_request']['url']}")
        return fix

    async def follow(self):
        """What became of the open pull requests."""
        waiting = [item for item in self.fixes.values() if item["status"] == "proposed"]
        if not waiting or not self.connection:
            return
        async with self.github() as github:
            for fix in waiting:
                pull = fix["pull_request"]
                news = await github.follow(self.connection["name"], pull["number"], pull["commit"])
                if (news["state"], news["checks"]) == (pull["state"], pull.get("checks", "")):
                    continue
                pull.update(news)
                if news["state"] != "open":
                    fix["status"] = "merged" if news["state"] == "merged" else "closed"
                self.save(fix, {"merged": "Merged. The hole is closed in the code", "closed": "Closed without merging"}.get(news["state"], f"The repository's checks: {news['checks']}"), "GitHub")

    def ignore(self, finding_id, who="Human"):
        if not any(item["id"] == finding_id for item in self.result["findings"]):
            raise KeyError(finding_id)
        self.ignored[finding_id] = {"who": who, "at": time.time()}
        self.store.put("ignored_findings", self.ignored)
        self.store.audit(who, f"called {finding_id} harmless")
        self.tell()

    # --- for the console --------------------------------------------------------------------------
    def public(self):
        states = {item["finding"]["id"]: item["id"] for item in sorted(self.fixes.values(), key=lambda item: item["at"])}
        findings = [{**item, "fix": states.get(item["id"], ""), "new": item["id"] in self.result.get("new", ())} for item in self.result["findings"] if item["id"] not in self.ignored]
        return {
            "repository": self.connection, "token": bool(self.token()), "local": self.local is not None and not self.connection, "busy": self.busy, "last_error": self.last_error,
            "at": self.result["at"], "commit": self.result["commit"][:12], "files": self.result["files"], "lines": self.result["lines"], "languages": self.result["languages"],
            "unread": self.result["unread"][:20], "findings": findings[:200], "ignored": len(self.ignored), "every": config.AUDIT_MINUTES, "sign_in": bool(config.GITHUB_CLIENT_ID),
            "fixes": [{key: value for key, value in item.items() if key != "files"} for item in sorted(self.fixes.values(), key=lambda item: -item["at"])[:40]],
            "may": {"run": bool(config.RUN_CODE), "build": bool(config.BUILD_CODE), "models": bool(config.MODELS_SEE_CODE), "packages": bool(config.CHECK_PACKAGES)},
        }

    async def close(self):
        for task in list(self.tasks):
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)


def diff(files, changed):
    return "".join("".join(difflib.unified_diff(files.get(path, "").splitlines(keepends=True), text.splitlines(keepends=True), f"a/{path}", f"b/{path}")) for path, text in changed.items())


def pull_request(fix):
    """Title and text. A repository may be public, so nothing about a visitor is in here and nobody is told how to attack."""
    finding = fix["finding"]
    clean = lambda text: re.sub(r"[<>`|\r\n]", " ", str(text))
    title = f"Fix {finding['title'][0].lower() + finding['title'][1:] if not finding['title'].startswith('SQL') else finding['title']} in {finding['path']}"
    proven = fix["status"] == "ready"
    lines = [f"**Problem:** {clean(finding['why'])} (`{clean(finding['path'])}`, line {finding['line']}" + (f", reached through `{clean(finding['method'])} {clean(finding['route'])}`" if finding["route"] else "") + ").", "",
             f"**Change:** {clean(fix['explanation'])}", ""]
    if fix["incident"]:
        lines += [f"This place was attacked on the live site ({fix['incident']}). The attack was stopped in front of the site.", ""]
    if proven:
        lines += ["**Tested** with the project running in locked containers, once as it is and once with this change:", ""]
        lines += [f"- [{'x' if step['ok'] else ' '}] {clean(step['name'])}: {clean(step['detail'])}" for step in fix["steps"]]
    else:
        lines += [f"**Not tested.** {clean(fix['reason'])}. The change was only checked for being readable and for closing the weak place in the eyes of the scanner. Please test it before merging."]
    return title, "\n".join([*lines, "", f"Written by {'exact rules' if fix['engine'] == 'codemod' else clean(fix['engine'])} through Fearless24. Please review before merging."])


def packages(files):
    """(ecosystem, name, version, path) of everything with a fixed version."""
    found = []
    for path, text in files.items():
        name = path.rsplit("/", 1)[-1]
        if audit.TESTS.search(path):
            continue
        if re.fullmatch(r"requirements[\w.-]*\.txt", name):
            found += [("PyPI", match[1], match[2], path) for match in re.finditer(r"^\s*([\w.-]+)(?:\[[^\]]*\])?\s*==\s*([\w.]+)", text, re.M)]
        elif name in ("package-lock.json", "composer.lock"):
            try:
                data = json.loads(text)
            except ValueError:
                continue
            if name == "composer.lock":
                found += [("Packagist", item["name"], str(item["version"]).lstrip("v"), path) for item in data.get("packages", []) if "name" in item and "version" in item]
            else:
                found += [("npm", key.rsplit("node_modules/", 1)[-1], item["version"], path) for key, item in (data.get("packages") or {}).items() if key and item.get("version")]
    return list(dict.fromkeys(found))[:3000]

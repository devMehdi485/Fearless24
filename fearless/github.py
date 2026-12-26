"""Everything Fearless24 does on GitHub: sign in, list repositories, read code, propose fixes, follow them up.

It never pushes to an existing branch. A fix is a new branch and a pull request, and with auto-patch that request is
merged through GitHub, which applies the rules of the repository.
"""
import io
import re
import tarfile
import time

import httpx

from . import config

REPOSITORY = re.compile(r"[\w.-]{1,100}/[\w.-]{1,100}")
MOST_BYTES, MOST_FILES, LONGEST_FILE = 80_000_000, 6000, 600_000
SKIPPED = re.compile(r"(?:^|/)(?:node_modules|vendor|dist|build|\.git|\.venv|venv|__pycache__|\.next|coverage|bower_components)/")


class GitHubError(Exception):
    pass


class Refused(GitHubError):
    """GitHub does not merge this, for example because the branch needs a review. That is the owner's rule, and it stays."""


def repository(text):
    """owner/name from whatever people paste: an address, an SSH address, or the name itself."""
    name = re.sub(r"^(?:https?://(?:www\.)?github\.com/|git@github\.com:|ssh://git@github\.com/)", "", text.strip()).removesuffix("/").removesuffix(".git")
    if not REPOSITORY.fullmatch(name) or ".." in name:
        raise GitHubError("A repository looks like owner/name or https://github.com/owner/name")
    return name


class GitHub:
    def __init__(self, token, api=None, transport=None):
        self.api = (api or config.GITHUB_API).rstrip("/")
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "Fearless24"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.http = httpx.AsyncClient(base_url=self.api + "/", headers=headers, timeout=30, transport=transport, trust_env=False)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        await self.http.aclose()

    async def call(self, method, path, **options):
        try:
            reply = await self.http.request(method, path, **options)
        except httpx.HTTPError as error:
            raise GitHubError(f"GitHub did not answer: {type(error).__name__}") from error
        if reply.status_code >= 300:
            why = {401: "GitHub does not accept the token", 403: "The token may not do this, or GitHub's hourly limit is reached",
                   404: "GitHub does not know this, or the token may not see it"}.get(reply.status_code, f"GitHub answered {reply.status_code}")
            raise (Refused if reply.status_code in (403, 405, 409) else GitHubError)(f"{why} ({method} {path.split('?')[0]}): {reply.text[:200]}")
        return reply

    async def json(self, method, path, **options):
        return (await self.call(method, path, **options)).json()

    # --- reading ----------------------------------------------------------------------
    async def who(self):
        return (await self.json("GET", "user"))["login"]

    async def repositories(self):
        """The repositories the token may write to, the most recent first."""
        found = await self.json("GET", "user/repos", params={"per_page": 100, "sort": "pushed", "affiliation": "owner,collaborator,organization_member"})
        return [{"name": item["full_name"], "branch": item.get("default_branch") or "main", "private": bool(item.get("private")), "language": item.get("language") or "",
                 "homepage": item.get("homepage") or ""} for item in found if (item.get("permissions") or {}).get("push", True)]

    async def about(self, repo):
        item = await self.json("GET", f"repos/{repo}")
        return {"name": item["full_name"], "branch": item.get("default_branch") or "main", "private": bool(item.get("private")),
                "may_write": bool((item.get("permissions") or {}).get("push")), "homepage": item.get("homepage") or ""}

    async def head(self, repo, branch):
        return (await self.json("GET", f"repos/{repo}/git/ref/heads/{branch}"))["object"]["sha"]

    async def files(self, repo, commit):
        """The code at a commit as {path: text}. Nothing is written to disk and nothing is run."""
        size, content = 0, io.BytesIO()
        try:
            async with self.http.stream("GET", f"repos/{repo}/tarball/{commit}", follow_redirects=True) as reply:
                if reply.status_code != 200:
                    raise GitHubError(f"GitHub answered {reply.status_code} when asked for the code")
                async for chunk in reply.aiter_bytes():
                    size += len(chunk)
                    if size > MOST_BYTES:
                        raise GitHubError(f"The repository is larger than {MOST_BYTES // 1_000_000} MB")
                    content.write(chunk)
        except httpx.HTTPError as error:
            raise GitHubError(f"The code could not be read: {type(error).__name__}") from error
        content.seek(0)
        return unpack(content)

    # --- proposing ---------------------------------------------------------------------
    async def propose(self, repo, base, branch, files, title, body, commit=None, draft=False):
        """Opens a pull request that changes these files. Returns its number, address and commit."""
        commit = commit or await self.head(repo, base)
        tree = (await self.json("GET", f"repos/{repo}/git/commits/{commit}"))["tree"]["sha"]
        changed = await self.json("POST", f"repos/{repo}/git/trees", json={
            "base_tree": tree, "tree": [{"path": path, "mode": "100644", "type": "blob", "content": text} for path, text in files.items()]})
        saved = await self.json("POST", f"repos/{repo}/git/commits", json={"message": title, "tree": changed["sha"], "parents": [commit]})
        await self.json("POST", f"repos/{repo}/git/refs", json={"ref": f"refs/heads/{branch}", "sha": saved["sha"]})
        opened = await self.json("POST", f"repos/{repo}/pulls", json={"title": title, "body": body, "head": branch, "base": base, "draft": draft})
        return {"number": opened["number"], "url": opened["html_url"], "commit": saved["sha"], "state": "open", "branch": branch, "opened_at": time.time()}

    async def follow(self, repo, number, commit=None):
        """What became of a pull request, and what the repository's own checks say about it: "" for none, "running", "passed", "failed", or "hidden"."""
        pull = await self.json("GET", f"repos/{repo}/pulls/{number}")
        state = "merged" if pull.get("merged") or pull.get("merged_at") else pull.get("state", "open")
        checks = ""
        if state == "open" and commit:
            try:
                runs = (await self.json("GET", f"repos/{repo}/commits/{commit}/check-runs")).get("check_runs", [])
            except Refused:  # a token for contents and pull requests only. "merge" below says in one word whether they passed
                return {"state": state, "checks": "hidden", "merge": pull.get("mergeable_state") or "", "head": (pull.get("head") or {}).get("sha") or commit}
            ends = [run.get("conclusion") for run in runs]
            checks = "" if not runs else "failed" if any(end in ("failure", "timed_out", "cancelled") for end in ends) else "running" if None in ends else "passed"
        return {"state": state, "checks": checks, "merge": pull.get("mergeable_state") or "", "head": (pull.get("head") or {}).get("sha") or commit}

    async def merge(self, repo, number, commit, title):
        """Merges a pull request if it still holds exactly this commit. Raises Refused when the repository does not allow it."""
        allowed = await self.json("GET", f"repos/{repo}")
        way = next((name for name, setting in (("merge", "allow_merge_commit"), ("squash", "allow_squash_merge"), ("rebase", "allow_rebase_merge")) if allowed.get(setting) is not False), "merge")
        return (await self.json("PUT", f"repos/{repo}/pulls/{number}/merge", json={"sha": commit, "merge_method": way, "commit_title": title}))["sha"]

    async def close(self, repo, number):
        await self.call("PATCH", f"repos/{repo}/pulls/{number}", json={"state": "closed"})


def unpack(content):
    """The text files of a tar archive. Links, long files, binaries and other people's packages are left out."""
    files = {}
    try:
        with tarfile.open(fileobj=content, mode="r:gz") as archive:
            for item in archive:
                path = item.name.partition("/")[2]  # GitHub puts everything into one folder
                if not item.isfile() or not path or item.size > LONGEST_FILE or path.startswith("/") or ".." in path.split("/") or SKIPPED.search(path):
                    continue
                raw = archive.extractfile(item).read()
                if b"\0" in raw[:4000]:
                    continue
                files[path] = raw.decode("utf-8", errors="replace")
                if len(files) > MOST_FILES:
                    raise GitHubError(f"The repository has more than {MOST_FILES} text files")
    except tarfile.TarError as error:
        raise GitHubError("GitHub sent something that is no archive") from error
    return files


# --- signing in from the console ------------------------------------------------------------
class DeviceSignIn:
    """The way GitHub offers for programs without a web address: the person types a short code on github.com.

    Needs the public client id of an OAuth app in GITHUB_CLIENT_ID. Without one the console asks for a token."""

    def __init__(self, transport=None):
        self.transport, self.code, self.due = transport, "", 0.0

    async def _ask(self, path, **data):
        async with httpx.AsyncClient(timeout=20, transport=self.transport, trust_env=False) as http:
            try:
                reply = await http.post(config.GITHUB_WEB.rstrip("/") + path, data={"client_id": config.GITHUB_CLIENT_ID, **data}, headers={"Accept": "application/json"})
                return reply.json()
            except (httpx.HTTPError, ValueError) as error:
                raise GitHubError(f"GitHub did not answer: {type(error).__name__}") from error

    async def begin(self):
        answer = await self._ask("/login/device/code", scope="repo")
        if "device_code" not in answer:
            raise GitHubError(f"GitHub refused the sign-in: {answer.get('error_description') or answer.get('error') or 'no reason given'}")
        self.code, self.pause = answer["device_code"], int(answer.get("interval", 5))
        self.due = time.monotonic() + int(answer.get("expires_in", 900))
        return {"code": answer["user_code"], "address": answer["verification_uri"], "seconds": self.pause}

    async def finish(self):
        """The token once the person agreed, None while they have not."""
        if not self.code or time.monotonic() > self.due:
            raise GitHubError("The code has expired. Please start again")
        answer = await self._ask("/login/oauth/access_token", device_code=self.code, grant_type="urn:ietf:params:oauth:grant-type:device_code")
        if answer.get("access_token"):
            self.code = ""
            return answer["access_token"]
        if answer.get("error") in ("authorization_pending", "slow_down"):
            return None
        self.code = ""
        raise GitHubError(f"GitHub refused the sign-in: {answer.get('error_description') or answer.get('error')}")

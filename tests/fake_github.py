"""A stand-in for GitHub on this computer. It keeps real trees and commits, so that a pull request can be checked by its content."""
import hashlib
import io
import json
import re
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = "test-token-of-the-fake-github"


class FakeGitHub:
    def __init__(self, **repositories):
        self.trees, self.commits, self.refs, self.pulls, self.asked = {}, {}, {}, {}, []
        self.repositories = {}
        for name, files in repositories.items():
            self.repositories["owner/" + name] = {"private": True}
            self.refs["owner/" + name] = {"main": self.commit(files)}
            self.pulls["owner/" + name] = []
        self.agreed, github = False, self

        class Page(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def answer(self, data, status=200, kind="application/json"):
                raw = data if isinstance(data, bytes) else json.dumps(data).encode()
                self.send_response(status)
                self.send_header("content-type", kind)
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def handle_one(self):
                body = self.rfile.read(int(self.headers.get("content-length") or 0))
                path = self.path.split("?")[0]
                github.asked.append((self.command, path))
                if path.startswith("/login/"):
                    return self.answer({"device_code": "dev", "user_code": "WXYZ-1234", "verification_uri": f"{github.url}/login/device", "interval": 1, "expires_in": 900} if path.endswith("/code")
                                       else {"access_token": TOKEN} if github.agreed else {"error": "authorization_pending"})
                if self.headers.get("authorization") != f"Bearer {TOKEN}":
                    return self.answer({"message": "Bad credentials"}, 401)
                data, status = github.reply(self.command, path, json.loads(body) if body else {})
                self.answer(data, status, "application/gzip" if isinstance(data, bytes) else "application/json")

            do_GET = do_POST = handle_one

            def log_message(self, *_):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Page)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def keep(self, store, value):
        name = hashlib.sha1(json.dumps(value, sort_keys=True).encode()).hexdigest()
        store[name] = value
        return name

    def commit(self, files, message="", parents=()):
        return self.keep(self.commits, {"tree": self.keep(self.trees, files), "message": message, "parents": list(parents)})

    def push(self, repo, changes):
        """Somebody of the project pushes to main."""
        old = self.refs[repo]["main"]
        self.refs[repo]["main"] = self.commit({**self.files(old), **changes}, "work", [old])

    def files(self, commit):
        return self.trees[self.commits[commit]["tree"]]

    def merge(self, repo, number):
        pull = self.pulls[repo][number - 1]
        self.refs[repo]["main"], pull["merged"], pull["state"] = self.refs[repo][pull["head"]], True, "closed"

    def reply(self, method, path, body):
        if path == "/user":
            return {"login": "owner"}, 200
        if path == "/user/repos":
            return [{"full_name": name, "default_branch": "main", "private": item["private"], "permissions": {"push": True}} for name, item in self.repositories.items()], 200
        match = re.match(r"/repos/(owner/[\w-]+)(?:/(.*))?$", path)
        if not match or match[1] not in self.repositories:
            return {"message": "Not Found"}, 404
        repo, rest = match[1], match[2] or ""
        if not rest:
            return {"full_name": repo, "default_branch": "main", "private": self.repositories[repo]["private"], "permissions": {"push": True}}, 200
        if method == "GET" and rest.startswith("git/ref/heads/"):
            sha = self.refs[repo].get(rest[14:])
            return ({"object": {"sha": sha}}, 200) if sha else ({"message": "Not Found"}, 404)
        if method == "GET" and rest.startswith("git/commits/"):
            return {"tree": {"sha": self.commits[rest[12:]]["tree"]}}, 200
        if method == "GET" and rest.startswith("tarball/"):
            content = io.BytesIO()
            with tarfile.open(fileobj=content, mode="w:gz") as archive:
                for name, text in self.files(rest[8:]).items():
                    item = tarfile.TarInfo(f"owner-repo-{rest[8:15]}/{name}")
                    item.size = len(text.encode())
                    archive.addfile(item, io.BytesIO(text.encode()))
            return content.getvalue(), 200
        if method == "GET" and rest.endswith("/check-runs"):
            return {"check_runs": [{"conclusion": "success"}]}, 200
        if method == "GET" and rest.startswith("pulls/"):
            pull = self.pulls[repo][int(rest[6:]) - 1]
            return {"state": pull["state"], "merged": pull["merged"]}, 200
        if rest == "git/trees":
            return {"sha": self.keep(self.trees, {**self.trees[body["base_tree"]], **{item["path"]: item["content"] for item in body["tree"]}})}, 201
        if rest == "git/commits":
            return {"sha": self.keep(self.commits, {"tree": body["tree"], "message": body["message"], "parents": body["parents"]})}, 201
        if rest == "git/refs":
            self.refs[repo][body["ref"].removeprefix("refs/heads/")] = body["sha"]
            return {}, 201
        if rest == "pulls":
            self.pulls[repo].append({**body, "state": "open", "merged": False})
            number = len(self.pulls[repo])
            return {"number": number, "html_url": f"https://github.com/{repo}/pull/{number}"}, 201
        return {"message": "Not Found"}, 404

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

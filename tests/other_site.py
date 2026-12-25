"""A website that has nothing in common with the demo shop: no FastAPI, no JSON, sign-in by form and cookie,
pages from templates, file upload, a long download and a live stream. Vulnerable on purpose, for tests only.

It runs on this machine, on a free port, and notes what reached it.
"""
import html
import http.server
import json
import secrets
import sqlite3
import threading
import time
from urllib.parse import parse_qs, urlsplit

PEOPLE = {"awa": "awa-test-only-1", "paul": "paul-test-only-1"}
DOWNLOAD = b"0123456789abcdef" * 200_000  # 3.2 MB


class OtherSite:
    def __init__(self):
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.executescript("CREATE TABLE articles (title TEXT, body TEXT); CREATE TABLE members (name TEXT, secret TEXT);")
        self.db.executemany("INSERT INTO articles VALUES (?, ?)", [(f"Article {n}", f"All about topic {n}") for n in range(40)])
        self.db.executemany("INSERT INTO members VALUES (?, ?)", [(name, "REAL-SECRET-OF-" + name) for name in PEOPLE])
        self.sessions, self.seen, self.uploads, self.comments = {}, [], [], []
        self.hang_ups = 0  # how many of the next requests get no answer at all
        site, lock = self, threading.Lock()

        class Page(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def answer(self, status=200, body="", kind="text/html; charset=utf-8", **headers):
                raw = body if isinstance(body, bytes) else body.encode()
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name.replace("_", "-"), value)
                self.send_header("content-type", kind)
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(raw)

            def member(self):
                cookies = dict(item.strip().split("=", 1) for item in self.headers.get("cookie", "").split(";") if "=" in item)
                return site.sessions.get(cookies.get("sessionid"))

            def do_GET(self):
                if site.hang_ups:
                    site.hang_ups -= 1
                    self.close_connection = True
                    return
                url, member = urlsplit(self.path), self.member()
                query = {name: values[-1] for name, values in parse_qs(url.query, keep_blank_values=True).items()}
                site.seen.append({"method": self.command, "path": self.path, "headers": dict(self.headers.items())})
                if url.path == "/":
                    self.answer(body="<h1>Welcome</h1>")
                elif url.path == "/find":
                    try:
                        with lock:
                            rows = site.db.execute(f"SELECT title, body FROM articles WHERE title LIKE '%{query.get('words', '')}%'").fetchall()
                        self.answer(body="".join(f"<p>{html.escape(title)}: {html.escape(str(body))}</p>" for title, body in rows))
                    except sqlite3.Error as error:
                        self.answer(500, f"Database error: {error}")
                elif url.path in ("/login", "/admin"):
                    self.answer(body="<form method=post><input name=email><input name=password type=password></form>")
                elif url.path.startswith("/letters/") and url.path[9:].isdigit():
                    self.answer(body=f"<p>Private letter {url.path[9:]}</p>") if member else self.answer(302, location="/login")
                elif url.path == "/me":
                    self.answer(body=f"Signed in as {member}")
                elif url.path == "/away":
                    self.answer(302, location=f"http://127.0.0.1:{site.port}/me?x=1")
                elif url.path == "/download":
                    self.answer(body=DOWNLOAD, kind="application/zip")
                elif url.path == "/news":
                    self.send_response(200)
                    self.send_header("content-type", "text/event-stream")
                    self.send_header("connection", "close")
                    self.end_headers()
                    for number in range(3):
                        self.wfile.write(f"data: {number}\n\n".encode())
                        self.wfile.flush()
                        time.sleep(0.4)
                    self.close_connection = True
                else:
                    self.answer(404, "Not here")

            do_HEAD = do_GET

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("content-length") or 0))
                site.seen.append({"method": "POST", "path": self.path, "headers": dict(self.headers.items()), "body": body[:2000]})
                fields = {name: values[-1] for name, values in parse_qs(body.decode("latin-1")).items()} if b"form-data" not in body[:200] else {}
                if self.path == "/login":
                    if PEOPLE.get(fields.get("email")) == fields.get("password"):
                        cookie = secrets.token_hex(8)
                        site.sessions[cookie] = fields["email"]
                        self.answer(302, location="/me", set_cookie=f"sessionid={cookie}; Path=/; HttpOnly")
                    else:  # like most sites with forms: the page again, and no 401
                        self.answer(200, "<p>Wrong password</p><form method=post>")
                elif self.path == "/comments":
                    site.comments.append(fields.get("text", ""))
                    self.answer(302, location="/")
                elif self.path == "/upload":
                    site.uploads.append(body)
                    self.answer(200, json.dumps({"bytes": len(body)}), "application/json")
                else:
                    self.answer(404, "Not here")

            def log_message(self, *_):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page)
        self.server.daemon_threads = True
        self.port = self.server.server_port
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def reached_by(self, text):
        return [item for item in self.seen if text in json.dumps(item, default=str)]

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

"""A small site for the trials on a server: pages, an upload, a slow page and a live connection. Runs in a container.

It answers with what it was told about the visitor, so a test can see what arrived.
"""
import http.server
import json
import sys
import time


class Site(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def go(self):
        size = int(self.headers.get("content-length") or 0)
        left = size
        while left:
            left -= len(self.rfile.read(min(left, 65536)))
        if self.path.startswith("/slow"):
            time.sleep(3)
        told = {name: self.headers.get(name) for name in ("host", "x-forwarded-for", "x-forwarded-proto")}
        body = json.dumps({"path": self.path, "received": size, **told}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = go

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    if sys.argv[1:] == ["chat"]:
        from test_websocket import Chat

        Chat("0.0.0.0", 3001)
        time.sleep(1e6)
    http.server.ThreadingHTTPServer(("0.0.0.0", 3000), Site).serve_forever()

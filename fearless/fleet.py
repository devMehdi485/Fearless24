"""Several sites at once. Each site gets a process of its own with its own gate, memory, rules, incidents and repository,
so that an attack on one site cannot slow down, confuse or read another one. This module starts those processes, starts
them again when one of them ends, and lets one console look after all of them.
"""
import asyncio
import json
import logging
import os
import re
import secrets
import socket
import sys
import time
from urllib.parse import urlsplit

import httpx

from . import config

log = logging.getLogger("fearless.fleet")
LOCAL = ("127.0.0.1", "::1", "localhost")
SETTINGS = {"SESSION_COOKIES", "ODD_RECORDS", "ODD_KILOBYTES", "ODD_ACCOUNTS", "REQUESTS_PER_MINUTE", "MAX_UPLOAD_MB", "SITE_TIMEOUT", "KEEP_HOST", "TRUSTED_PROXIES", "TRIAGE_AT"}
NOT_SHARED = ("PROTECT_URL", "SITE_NAME", "START_MODE", "REDIS_URL", "QDRANT_URL", "GITHUB_REPO", "GITHUB_BASE", "CONSOLE_HTTPS", "CONSOLE_NAMES", "ADAPTION_API_KEY", "AUTOPILOT", *SETTINGS)
FOR_ALL = ("TRUSTED_PROXIES", "REQUESTS_PER_MINUTE", "MAX_UPLOAD_MB", "SITE_TIMEOUT")  # what .env says about these counts for every site that says nothing else
PATIENCE = 30  # seconds that visitors are held back while a gate starts again, before they are told that nobody is there


class FleetError(Exception):
    """What was asked for is not possible. The text is for the person at the console."""


def address(url):
    """A site's address without its path, checked."""
    parts = urlsplit(url.strip() if "://" in url else "https://" + url.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        raise FleetError("The address must look like https://shop.example.com or http://127.0.0.1:3000")
    return f"{parts.scheme}://{parts.netloc}"


async def look_at(url, domain="", transport=None):
    """Visits a site once, to tell its owner what is there and which name it wants to be called by."""
    url, name = address(url), urlsplit(address(url)).netloc
    asked = {}
    async with httpx.AsyncClient(timeout=15, trust_env=False, transport=transport) as http:
        for host in dict.fromkeys((name, domain.strip() or "localhost")):
            try:
                reply = await http.get(url + "/", headers={"host": host, "user-agent": "Fearless24", "accept": "text/html"})
                asked[host] = reply
            except (httpx.HTTPError, httpx.InvalidURL) as error:
                if host == name:
                    raise FleetError(f"{url} does not answer: {type(error).__name__}. Is the site running, and can this computer reach it?") from error
    first, other = asked[name], asked.get(domain.strip() or "localhost")
    if first.headers.get("x-fearless24"):
        raise FleetError("This address already leads through Fearless24. Give the address of the site behind it")
    fine = lambda reply: reply is not None and reply.status_code < 400
    title = re.search(r"<title[^>]*>([^<]{1,80})", first.text, re.I) if "html" in first.headers.get("content-type", "") else None
    return {"url": url, "status": first.status_code, "title": title[1].strip() if title else "", "server": first.headers.get("server", "")[:40],
            # Hosting platforms know a site only by its own name, others want to hear the one the visitor typed.
            "keep_host": bool(name == (domain.strip() or "localhost") or fine(other) or not fine(first)), "encrypted": url.startswith("https")}


class Child:
    """One site and the process that protects it."""

    def __init__(self, fleet, site):
        self.fleet, self.site = fleet, site
        self.process, self.console, self.brief, self.starts, self.error = None, 0, {}, [], ""
        self.key = secrets.token_urlsafe(32)
        self.folder = config.DATA / "sites" / site["id"]
        self.door, self.answered = None, 0

    @property
    def running(self):
        return self.process is not None and self.process.returncode is None

    def environment(self):
        env = {key: value for key, value in os.environ.items() if key not in NOT_SHARED}
        env.update({name: os.environ.get(name) or " " if name in FOR_ALL else " " for name in NOT_SHARED})  # a space counts as set, so .env cannot fill it in
        env.update({name: str(value) for name, value in (self.site.get("settings") or {}).items() if name in SETTINGS})
        env.update(PROTECT_URL=self.site["url"], SITE_NAME=self.site["name"], START_MODE=self.site.get("mode") or "observe", GATEWAY_HOST=config.SITES_HOST, GATEWAY_PORT=str(self.site["port"]),
                   CONSOLE_HOST="127.0.0.1", CONSOLE_PORT=str(self.console), FEARLESS_DATA=str(self.folder), FEARLESS_EXPORTS=str(self.folder / "exports"), CHILD_KEY=self.key, GATEWAY_SOCKET=str(self.door.fileno()) if self.door else "",
                   GITHUB_TOKEN_FILE=str(config.GITHUB_TOKEN_FILE), KEEP_HOST="1" if self.site.get("keep_host", True) else "0", PYTHONIOENCODING="utf-8")
        return env

    def open_door(self):
        """This process opens the port, and the site's process answers on it. While that one starts again, visitors
        queue up here instead of being refused. Windows ties a port to one process, so there they are refused."""
        if os.name == "posix" and not self.door:
            door = socket.socket(socket.AF_INET6 if ":" in config.SITES_HOST else socket.AF_INET)
            try:
                door.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                door.bind((config.SITES_HOST, self.site["port"]))
                door.listen(2048)
                self.door = door
            except OSError:  # the site's process will meet the same problem and say so
                door.close()

    def close_door(self):
        if self.door:
            self.door.close()
            self.door = None

    async def start(self):
        self.folder.mkdir(parents=True, exist_ok=True)
        self.console, self.brief = free_port(), {}
        self.open_door()
        self.starts = [at for at in self.starts if at > time.monotonic() - 300] + [time.monotonic()]
        with (self.folder / "output.txt").open("ab") as output:
            self.process = await asyncio.create_subprocess_exec(sys.executable, "run.py", cwd=config.ROOT, env=self.environment(), stdin=asyncio.subprocess.PIPE, stdout=output, stderr=output,
                                                                pass_fds=[self.door.fileno()] if self.door else ())

    def headers(self, user=("Fearless24", "admin")):
        return {"x-fearless24": "console", "x-fearless24-key": self.key, "x-fearless24-user": user[0].encode("ascii", "replace").decode(), "x-fearless24-role": user[1]}

    async def ask(self):
        """The few numbers the list of sites shows, or nothing while the process does not answer."""
        try:
            reply = await self.fleet.http.get(f"http://127.0.0.1:{self.console}/api/brief", headers=self.headers(), timeout=4)
            self.brief = reply.json() if reply.status_code == 200 else {}
            self.error = "" if self.brief else f"answered {reply.status_code}"
            self.answered = time.monotonic() if self.brief else self.answered
        except (httpx.HTTPError, ValueError) as error:
            self.brief, self.error = {}, type(error).__name__

    def last_words(self):
        path = self.folder / "output.txt"
        lines = path.read_text(encoding="utf-8", errors="replace").strip().splitlines() if path.exists() else []
        return lines[-1][:300] if lines else ""

    async def stop(self):
        if self.running:
            self.process.stdin.close()  # the process ends in order when nobody holds its line any more
            try:
                await asyncio.wait_for(self.process.wait(), 15)
            except asyncio.TimeoutError:
                self.process.kill()
                await self.process.wait()
        self.close_door()

    def public(self):
        return {**self.site, "up": bool(self.brief), "starting": self.running and not self.brief, "restarts": max(0, len(self.starts) - 1), "error": "" if self.running else self.last_words(), **{"brief": self.brief}}


def free_port(host="127.0.0.1", port=0):
    with socket.socket() as probe:
        probe.bind((host, port))
        return probe.getsockname()[1]


class Fleet:
    def __init__(self, store):
        self.store = store
        self.children = {site["id"]: Child(self, site) for site in store.get("sites") or []}
        self.http = httpx.AsyncClient(trust_env=False, timeout=httpx.Timeout(60, connect=5), limits=httpx.Limits(max_connections=200))
        self.closing, self.changing = False, asyncio.Lock()

    async def run(self):
        """Starts every site, and starts one again when its process ends. A process that keeps ending waits longer each time."""
        while not self.closing:
            for child in list(self.children.values()):
                if not child.running:
                    recent = sum(at > time.monotonic() - 300 for at in child.starts)
                    if not child.starts or time.monotonic() - child.starts[-1] > min(60, 2 ** recent - 1):
                        if child.starts:
                            log.warning("%s ended and is started again: %s", child.site["name"], child.last_words())
                        await child.start()
                if child.door and time.monotonic() - max(child.answered, child.starts[0]) > PATIENCE:
                    child.close_door()  # it does not come back. Better a clear error than a page that never loads
            await asyncio.gather(*[child.ask() for child in self.children.values() if child.running])
            if self.children:
                self.store.emit("sites", self.public())
            await asyncio.sleep(1)

    def save(self):
        self.store.put("sites", [child.site for child in self.children.values()])
        self.write_caddyfile()
        self.store.emit("sites", self.public())

    def _port(self, wanted=0):
        taken = {child.site["port"] for child in self.children.values()} | {config.GATEWAY_PORT, config.CONSOLE_PORT}
        for port in [int(wanted)] if wanted else range(config.SITES_FROM_PORT, config.SITES_FROM_PORT + 200):
            if port not in taken:
                try:
                    return free_port(config.SITES_HOST, port)
                except (OSError, OverflowError):
                    pass
        raise FleetError(f"Port {wanted} is in use" if wanted else "No free port was found")

    async def add(self, name, url, domain="", mode="observe", port=0, settings=None, who="Human"):
        """Puts a site behind Fearless24. It answers a second or two later on its own port."""
        domain = domain.strip().lower()
        if domain and not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", domain):
            raise FleetError("The domain must look like shop.example.com")
        if mode not in ("observe", "protect"):
            raise FleetError("The mode is observe or protect")
        if unknown := set(settings or {}) - SETTINGS:
            raise FleetError(f"There is no setting {', '.join(sorted(unknown))} for a site")
        seen = await look_at(url, domain)
        async with self.changing:
            if any(child.site["url"] == seen["url"] for child in self.children.values()):
                raise FleetError("This site is protected already")
            if domain and any(child.site["domain"] == domain for child in self.children.values()):
                raise FleetError(f"{domain} already leads to another site")
            port = self._port(port)
            if seen["url"] in {f"http://{host}:{own}" for host in ("127.0.0.1", "localhost") for own in (port, config.GATEWAY_PORT, config.CONSOLE_PORT)}:
                raise FleetError("This is the address of Fearless24 itself. Give the address of the site behind it")
            name = re.sub(r"[^\w .&'-]", "", name).strip()[:60] or seen["title"] or urlsplit(seen["url"]).hostname
            site = {"id": re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:24] + "-" + secrets.token_hex(3), "name": name, "url": seen["url"], "domain": domain, "port": port, "mode": mode,
                    "keep_host": seen["keep_host"], "settings": settings or {}, "since": time.time()}
            child = self.children[site["id"]] = Child(self, site)
            await child.start()
            self.save()
        self.store.audit(who, f"put {name} behind Fearless24", f"{seen['url']} on port {port}")
        for _ in range(150):
            await child.ask()
            if child.brief:
                return child
            if not child.running:
                break
            await asyncio.sleep(0.2)
        why = child.last_words()
        await self.remove(site["id"], who)
        raise FleetError(f"The gate for {name} did not start: {why}")

    async def remove(self, site_id, who="Human"):
        """Ends the protection. What was recorded stays on the disk until somebody deletes it."""
        async with self.changing:
            child = self.children.pop(site_id)
            await child.stop()
            self.save()
        self.store.audit(who, f"took {child.site['name']} out of Fearless24", f"its records stay in {child.folder.name}")

    def write_caddyfile(self):
        """For the web server Caddy, which gets the certificates by itself and reads this file again whenever it changes."""
        blocks = [caddy(child.site) for child in self.children.values() if child.site["domain"]]
        head = "# Written by Fearless24 whenever a site is added. Changes made here are lost.\n"
        temporary = config.CADDYFILE.with_name(config.CADDYFILE.name + ".new")
        temporary.write_text(head + "\n" + "\n".join(blocks), encoding="utf-8", newline="\n")
        temporary.chmod(0o644)  # unlike everything else in here, it is meant for another program
        os.replace(temporary, config.CADDYFILE)

    def public(self):
        return [child.public() for child in self.children.values()]

    async def pass_on(self, site_id, request, path, user):
        """Hands a request of the console to the site's own console."""
        child = self.children[site_id]
        body = await request.body()
        kept = {name: value for name, value in request.headers.items() if name in ("content-type", "accept")}
        asked = self.http.build_request(request.method, f"http://127.0.0.1:{child.console}/api/{path}", params=request.query_params, content=body, headers={**kept, **child.headers(user)},
                                        timeout=httpx.Timeout(None if path == "stream" else 120, connect=5))
        try:
            return await self.http.send(asked, stream=True)
        except httpx.HTTPError as error:
            raise FleetError(f"The gate of {child.site['name']} does not answer at the moment: {type(error).__name__}") from error

    async def close(self):
        self.closing = True
        await asyncio.gather(*[child.stop() for child in self.children.values()], return_exceptions=True)
        await self.http.aclose()


def wait_for_end():
    """In the process of a site: returns when the process that started it is gone or lets go."""
    while sys.stdin.buffer.read(1024):
        pass


def caddy(site, domain=""):
    """Visitors who come while the gate starts again wait for it. Only requests that never got through are sent again."""
    return (f"{domain or site['domain']} {{\n\treverse_proxy {config.SITES_NAME}:{site['port']} {{\n\t\tlb_try_duration {PATIENCE}s\n\t\tlb_try_interval 200ms\n\t\tflush_interval -1\n\t}}\n}}\n")


def snippets(site, public_name="YOUR-SERVER"):
    """What the owner of a site has to change so that visitors arrive here."""
    domain = site["domain"] or "shop.example.com"
    inner = f"{config.SITES_NAME}:{site['port']}"
    return {
        "dns": f"{domain}.  300  IN  A  <address of {public_name}>",
        "caddy": caddy(site, domain).replace("\t", "    ").strip(),
        "nginx": (f"map $http_upgrade $connection_{site['port']} {{\n    default upgrade;\n    '' close;\n}}\nserver {{\n    listen 443 ssl;\n    server_name {domain};\n    ssl_certificate /etc/letsencrypt/live/{domain}/fullchain.pem;\n    ssl_certificate_key /etc/letsencrypt/live/{domain}/privkey.pem;\n    client_max_body_size {config.MAX_UPLOAD // 1048576}m;\n    location / {{\n        proxy_pass http://{inner};\n        proxy_http_version 1.1;\n        proxy_buffering off;\n"
                  "        proxy_set_header Host $host;\n        proxy_set_header X-Forwarded-For $remote_addr;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection $connection_" + f"{site['port']};\n    }}\n}}"),
    }


if __name__ == "__main__":
    print(json.dumps(asyncio.run(look_at(sys.argv[1])), indent=2))

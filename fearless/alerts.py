"""Tells people that something needs them, through one web address they choose: Slack, Discord or their own.

A message leaves this machine, so it holds no address of a visitor and nothing a visitor wrote.
"""
import asyncio
import hashlib
import hmac
import json
import logging
import time
from collections import deque
from urllib.parse import urlsplit

import httpx

from . import config

log = logging.getLogger("fearless.alerts")
PER_HOUR = 30  # an attacker must not be able to fill somebody's phone
WORDS = {"attack": "Attack", "decision": "Your decision is needed", "fixed": "Fixed and live, without a person", "site_down": "The site does not answer", "site_up": "The site answers again",
         "finding": "The code has a new weak place", "pull_request": "A fix waits for you on GitHub", "merged": "A fix was merged without a person"}


class Alerts:
    def __init__(self, url=None, secret=None, transport=None):
        self.url = config.ALERT_WEBHOOK if url is None else url
        self.secret = config.ALERT_SECRET if secret is None else secret
        parts = urlsplit(self.url)
        if self.url and parts.scheme != "https" and parts.hostname not in ("127.0.0.1", "localhost"):
            raise SystemExit("ALERT_WEBHOOK must start with https://")
        self.waiting, self.sent, self.told, self.last_error = asyncio.Queue(maxsize=100), deque(), set(), ""
        self.http = httpx.AsyncClient(trust_env=False, timeout=10, transport=transport)

    def incident(self, incident, what):
        if (incident["id"], what) in self.told:
            return
        self.told.add((incident["id"], what))
        self.tell(what, f"{incident['title']} on {incident['method']} {incident['route']}",
                  incident=incident["id"], attack_type=incident["attack_type"], risk=incident["score"], status=incident["status"])

    def tell(self, what, detail="", **facts):
        if not self.url:
            return
        now = time.monotonic()
        while self.sent and self.sent[0] < now - 3600:
            self.sent.popleft()
        if len(self.sent) >= PER_HOUR or self.waiting.full():
            return
        self.sent.append(now)
        text = f"[{config.SITE_NAME}] {WORDS[what]}" + (f": {facts['incident']}, {detail}" if "incident" in facts else f": {detail}" if detail else "")
        if len(self.sent) == PER_HOUR:
            text += ". More is happening. The next messages of this hour are held back, see the console."
        # Slack reads "text", Discord reads "content".
        self.waiting.put_nowait({"text": text, "content": text, "site": config.SITE_NAME, "event": what, "at": time.time(), **facts})

    async def run(self):
        while True:
            message = await self.waiting.get()
            body = json.dumps(message).encode()
            headers = {"content-type": "application/json"}
            if self.secret:
                headers["x-fearless24-signature"] = "sha256=" + hmac.new(self.secret.encode(), body, hashlib.sha256).hexdigest()
            for attempt in range(4):
                try:
                    reply = await self.http.post(self.url, content=body, headers=headers)
                    self.last_error = "" if reply.status_code < 300 else f"answered {reply.status_code}"
                    if reply.status_code < 500 and reply.status_code != 429:
                        break
                except httpx.HTTPError as error:
                    self.last_error = type(error).__name__
                await asyncio.sleep(2 * 2**attempt)
            if self.last_error:
                log.warning("An alert was not delivered: %s", self.last_error)

    async def close(self):
        await self.http.aclose()

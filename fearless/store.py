"""Incidents, live traffic counters and the feed that keeps the dashboard current."""
import asyncio
import json
import sqlite3
import time
from collections import deque

SHOWN = ("id", "at", "ip", "client", "status", "route", "diverted", "score", "overhead_ms")


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.execute("CREATE TABLE IF NOT EXISTS incidents (number INTEGER PRIMARY KEY, body TEXT)")
        self.incidents = {}
        for (body,) in self.db.execute("SELECT body FROM incidents ORDER BY number"):
            incident = json.loads(body)
            self.incidents[incident["id"]] = incident
        self.traffic = deque(maxlen=200)
        self.history = deque(maxlen=4000)  # full events, for correlation
        self.seconds = deque(maxlen=180)  # [second, served by app, served by decoy]
        self.totals = {"requests": 0, "trapped": 0, "diverted": 0, "memory_hits": 0}
        self.listeners = set()

    # --- incidents -------------------------------------------------------------------
    def new_incident(self, **fields):
        number = max((incident["number"] for incident in self.incidents.values()), default=0) + 1
        now = time.time()
        incident = {"id": f"INC-{number:03d}", "number": number, "opened_at": now, "updated_at": now, "timeline": [], **fields}
        self.incidents[incident["id"]] = incident
        return incident

    def save(self, incident, note=None, agent="System"):
        incident["updated_at"] = time.time()
        if note:
            incident["timeline"].append({"at": time.time(), "agent": agent, "note": note})
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO incidents VALUES (?, ?)", (incident["number"], json.dumps(incident)))
        self.emit("incident", self.public(incident))

    @staticmethod
    def public(incident):
        """What the dashboard gets: everything except the bulky source copies."""
        patch = incident.get("patch")
        if patch:
            patch = {key: value for key, value in patch.items() if key not in ("patched_source", "base_function", "function", "helpers", "imports")}
        return {**incident, "patch": patch, "requests": incident["requests"][-3:]}

    # --- traffic ---------------------------------------------------------------------
    def add_traffic(self, event):
        self.history.append(event)
        self.totals["requests"] += 1
        self.totals["trapped"] += event["route"] == "decoy"
        self.totals["diverted"] += event["diverted"]
        self.totals["memory_hits"] += event["memory"] is not None
        second = int(event["at"])
        if not self.seconds or self.seconds[-1][0] < second:
            self.seconds.append([second, 0, 0])
        self.seconds[-1][2 if event["route"] == "decoy" else 1] += 1
        row = {key: event[key] for key in SHOWN}
        row.update(method=event["request"]["method"], path=event["request"]["path"],
                   finding=event["signals"][0]["reason"] if event["signals"] else "",
                   attack_type=event["signals"][0]["attack_type"] if event["signals"] else "",
                   memory=event["memory"]["match"] if event["memory"] else "")
        self.traffic.appendleft(row)
        self.emit("traffic", row)

    # --- feed ------------------------------------------------------------------------
    def emit(self, kind, data):
        for queue in list(self.listeners):
            if queue.full():
                queue.get_nowait()
            queue.put_nowait((kind, data))

    def listen(self):
        queue = asyncio.Queue(maxsize=500)
        self.listeners.add(queue)
        return queue

    def reset(self):
        with self.db:
            self.db.execute("DELETE FROM incidents")
        self.incidents.clear()
        self.traffic.clear()
        self.history.clear()
        self.seconds.clear()
        self.totals = dict.fromkeys(self.totals, 0)

    def close(self):
        self.db.close()

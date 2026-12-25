"""Everything that survives a restart, the live traffic counters, and the feed that keeps the dashboard current."""
import asyncio
import json
import sqlite3
import time
from collections import deque

SHOWN = ("id", "at", "ip", "client", "status", "route", "diverted", "score", "overhead_ms")
CLOSED = ("patched", "shielded", "contained", "dismissed")
SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (number INTEGER PRIMARY KEY, body TEXT);
CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS quarantine (visitor TEXT PRIMARY KEY, until REAL);
CREATE TABLE IF NOT EXISTS audit (at REAL, who TEXT, action TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS hours (hour INTEGER, attack_type TEXT, requests INTEGER, stopped INTEGER, PRIMARY KEY (hour, attack_type));
CREATE TABLE IF NOT EXISTS users (name TEXT PRIMARY KEY, role TEXT, password TEXT);
"""


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode = WAL")  # a visitor may wait for a write, so writes must be quick
        self.db.execute("PRAGMA synchronous = NORMAL")
        self.db.executescript(SCHEMA)
        self.incidents = {}
        for (body,) in self.db.execute("SELECT body FROM incidents ORDER BY number"):
            incident = json.loads(body)
            self.incidents[incident["id"]] = incident
        self.traffic = deque(maxlen=200)
        self.history = deque(maxlen=4000)  # full events, for correlation
        self.seconds = deque(maxlen=180)  # [second, served by app, served by decoy]
        self.totals = {"requests": 0, "trapped": 0, "diverted": 0, "memory_hits": 0, "would_stop": 0}
        self.hour = {}  # (hour, attack type) -> [requests, stopped], not written yet
        self.listeners = set()

    # --- settings ----------------------------------------------------------------------
    def get(self, name, default=None):
        row = self.db.execute("SELECT value FROM settings WHERE name = ?", (name,)).fetchone()
        return json.loads(row[0]) if row else default

    def put(self, name, value):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO settings VALUES (?, ?)", (name, json.dumps(value)))

    def audit(self, who, action, detail=""):
        """Who decided what. The console can read this list and has no way to change it."""
        with self.db:
            self.db.execute("INSERT INTO audit VALUES (?, ?, ?, ?)", (time.time(), who, action, detail))

    def audited(self, limit=100):
        return [dict(zip(("at", "who", "action", "detail"), row)) for row in self.db.execute("SELECT * FROM audit ORDER BY at DESC LIMIT ?", (limit,))]

    # --- upkeep --------------------------------------------------------------------------
    def tick(self):
        """Writes the statistics of the last minutes."""
        with self.db:
            self.db.executemany(
                "INSERT INTO hours VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET requests = requests + excluded.requests, stopped = stopped + excluded.stopped",
                [(*key, *counts) for key, counts in self.hour.items()])
            self.db.execute("DELETE FROM quarantine WHERE until < ?", (time.time(),))
        self.hour.clear()

    def forget(self, days):
        """Deletes what is older than the retention period. Open incidents stay, whatever their age."""
        limit = time.time() - days * 86400
        old = [item for item in self.incidents.values() if item["status"] in CLOSED and item["updated_at"] < limit]
        with self.db:
            for incident in old:
                self.db.execute("DELETE FROM incidents WHERE number = ?", (incident["number"],))
                del self.incidents[incident["id"]]
            self.db.execute("DELETE FROM hours WHERE hour < ?", (limit // 3600,))
        return old

    def statistics(self, days):
        """Requests and stopped attacks per day and kind, for the summary."""
        self.tick()
        since = (time.time() - days * 86400) // 3600
        return [dict(zip(("day", "attack_type", "requests", "stopped"), row)) for row in self.db.execute(
            "SELECT date(hour * 3600, 'unixepoch') AS day, attack_type, SUM(requests), SUM(stopped) FROM hours WHERE hour >= ? GROUP BY 1, 2 ORDER BY 1", (since,))]

    # --- incidents -------------------------------------------------------------------
    def new_incident(self, **fields):
        number = max(self.get("last_incident", 0), *(incident["number"] for incident in self.incidents.values()), 0) + 1
        self.put("last_incident", number)  # a number is never used twice, even after old incidents were deleted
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
        self.totals["would_stop"] += bool(event.get("would_stop"))
        kind = event["signals"][0]["attack_type"] if event["signals"] and event["score"] >= 60 else ""
        counts = self.hour.setdefault((int(event["at"]) // 3600, kind), [0, 0])
        counts[0] += 1
        counts[1] += event["route"] != "app"
        second = int(event["at"])
        if not self.seconds or self.seconds[-1][0] < second:
            self.seconds.append([second, 0, 0])
        self.seconds[-1][1 if event["route"] == "app" else 2] += 1
        row = {key: event[key] for key in SHOWN} | {"would_stop": bool(event.get("would_stop"))}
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
            for table in ("incidents", "quarantine", "hours"):
                self.db.execute(f"DELETE FROM {table}")
            self.db.execute("DELETE FROM settings WHERE name IN ('rules', 'habits', 'last_incident')")
        self.hour.clear()
        self.incidents.clear()
        self.traffic.clear()
        self.history.clear()
        self.seconds.clear()
        self.totals = dict.fromkeys(self.totals, 0)

    def close(self):
        self.tick()
        self.db.close()

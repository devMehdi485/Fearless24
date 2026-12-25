"""Everything that survives a restart, the live traffic counters, and the feed that keeps the dashboard current."""
import asyncio
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from collections import deque
from functools import partial
from pathlib import Path

from . import config
from .files import Journal, write_private
from .writer import ABSENT, Writer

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
        self.path = path
        self.db = sqlite3.connect(path, check_same_thread=False)  # for reading, from the first visitor on
        self.db.execute("PRAGMA journal_mode = WAL")  # whoever reads never waits for whoever writes
        self.db.executescript(SCHEMA)
        self.writer = Writer()
        self.out = sqlite3.connect(path, check_same_thread=False)  # for the thread of the writer alone
        self.out.execute("PRAGMA synchronous = NORMAL")
        self.incidents = {}
        for (body,) in self.db.execute("SELECT body FROM incidents ORDER BY number"):
            incident = json.loads(body)
            self.incidents[incident["id"]] = incident
        self.traffic = deque(maxlen=200)
        self.history = deque(maxlen=4000)  # full events, for correlation
        self.seconds = deque(maxlen=180)  # [second, served by app, served by decoy]
        self.totals = {"requests": 0, "trapped": 0, "diverted": 0, "memory_hits": 0, "would_stop": 0, "since": time.time()} | self.get("totals", {})
        self._seal_old_entries()
        self.hour = {}  # (hour, attack type) -> [requests, stopped], not written yet
        self.listeners = set()
        self.journal = Journal(config.EVENT_LOG, self.writer) if config.EVENT_LOG else None

    def keep(self, *statements, key=None, value=None):
        """Has SQL statements carried out soon, all of them or none. Nobody waits for the disk here, see writer.py."""
        self.writer.leave(partial(self._carry_out, statements), key, value)

    def _carry_out(self, statements):
        with self.out:
            for statement, *values in statements:
                self.out.execute(statement, values)

    # --- settings ----------------------------------------------------------------------
    def get(self, name, default=None):
        text = self.writer.left(("setting", name))
        if text is ABSENT:
            text = (self.db.execute("SELECT value FROM settings WHERE name = ?", (name,)).fetchone() or (None,))[0]
        return json.loads(text) if text is not None else default

    def put(self, name, value):
        text = json.dumps(value)
        self.keep(("INSERT OR REPLACE INTO settings VALUES (?, ?)", name, text), key=("setting", name), value=text)

    def drop(self, name):
        self.keep(("DELETE FROM settings WHERE name = ?", name), key=("setting", name))

    # Each entry of the log carries a seal over itself and the entry before it, made with a key that is not in the
    # database. Whoever changes, removes or inserts an entry with a database tool breaks the chain from there on.
    def _seal(self, previous, at, who, action, detail):
        return hmac.new(self.key, json.dumps([previous, at, who, action, detail]).encode(), hashlib.sha256).hexdigest()

    def _seal_old_entries(self):
        path = config.AUDIT_KEY_FILE or Path(self.path).with_name("audit.key")
        if not path.exists():
            write_private(path, secrets.token_hex(32))
        self.key = bytes.fromhex(path.read_text(encoding="utf-8").strip())
        if "seal" not in {row[1] for row in self.db.execute("PRAGMA table_info(audit)")}:
            with self.db:
                self.db.execute("ALTER TABLE audit ADD COLUMN seal TEXT")
                last = ""
                for number, *entry in self.db.execute("SELECT rowid, at, who, action, detail FROM audit ORDER BY rowid").fetchall():
                    last = self._seal(last, *entry)
                    self.db.execute("UPDATE audit SET seal = ? WHERE rowid = ?", (last, number))
                self.db.execute("INSERT OR REPLACE INTO settings VALUES ('audit_head', ?)", (json.dumps(self._head(last)),))

    def _head(self, seal, db=None):
        """How many entries there are and what the last one looks like. Without it, cutting off the end would go unnoticed."""
        count = (db or self.db).execute("SELECT COUNT(*) FROM audit").fetchone()[0]
        return {"count": count, "seal": hmac.new(self.key, f"{count} {seal}".encode(), hashlib.sha256).hexdigest()}

    def audit(self, who, action, detail=""):
        """Who decided what. The console can read this list and has no way to change it."""
        self.writer.leave(partial(self._audit, time.time(), who, action, detail))

    def _audit(self, *entry):
        with self.out:
            self.out.execute("BEGIN IMMEDIATE")  # the command line may write at the same moment
            row = self.out.execute("SELECT seal FROM audit ORDER BY rowid DESC LIMIT 1").fetchone()
            seal = self._seal(row[0] if row else "", *entry)
            self.out.execute("INSERT INTO audit (at, who, action, detail, seal) VALUES (?, ?, ?, ?, ?)", (*entry, seal))
            self.out.execute("INSERT OR REPLACE INTO settings VALUES ('audit_head', ?)", (json.dumps(self._head(seal, self.out)),))
        if self.journal:
            self.journal.write(self.journal.line("decision", {**dict(zip(("who", "action", "detail"), entry[1:])), "seal": seal}))

    def audit_intact(self):
        """Checks the whole chain. Returns (whether it holds, how many entries were checked, when the first wrong one was made)."""
        self.writer.settle()
        last, count = "", 0
        for at, who, action, detail, seal in self.db.execute("SELECT at, who, action, detail, seal FROM audit ORDER BY rowid"):
            last = self._seal(last, at, who, action, detail)
            if not hmac.compare_digest(last, seal or ""):
                return False, count, at
            count += 1
        head = self.get("audit_head")
        return head == self._head(last) if head or count else True, count, None

    def audit_lines(self):
        """The whole log with its seals, for an auditor or another system."""
        self.writer.settle()
        for row in self.db.execute("SELECT at, who, action, detail, seal FROM audit ORDER BY rowid"):
            yield json.dumps(dict(zip(("at", "who", "action", "detail", "seal"), row)), ensure_ascii=False) + "\n"

    def audited(self, limit=100):
        self.writer.settle()
        return [dict(zip(("at", "who", "action", "detail"), row)) for row in self.db.execute("SELECT at, who, action, detail FROM audit ORDER BY rowid DESC LIMIT ?", (limit,))]

    # --- upkeep --------------------------------------------------------------------------
    def tick(self):
        """Has the statistics of the last minutes written."""
        statements = [("DELETE FROM quarantine WHERE until < ?", time.time())]
        if self.hour:  # somebody was counted. The command line, which counts nobody, must not write old numbers back
            statements += [("INSERT INTO hours VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET requests = requests + excluded.requests, stopped = stopped + excluded.stopped", *key, *counts)
                           for key, counts in self.hour.items()]
            statements.append(("INSERT OR REPLACE INTO settings VALUES ('totals', ?)", json.dumps(self.totals)))
        self.keep(*statements)
        self.hour.clear()

    def forget(self, days):
        """Deletes what is older than the retention period. Open incidents stay, whatever their age."""
        limit = time.time() - days * 86400
        old = [item for item in self.incidents.values() if item["status"] in CLOSED and item["updated_at"] < limit]
        for incident in old:
            del self.incidents[incident["id"]]
        self.keep(*(("DELETE FROM incidents WHERE number = ?", incident["number"]) for incident in old), ("DELETE FROM hours WHERE hour < ?", limit // 3600))
        return old

    def statistics(self, days):
        """Requests and stopped attacks per day and kind, for the summary."""
        self.tick()
        self.writer.settle()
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
        self.keep(("INSERT OR REPLACE INTO incidents VALUES (?, ?)", incident["number"], json.dumps(incident)), key=("incident", incident["number"]))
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
        if self.journal and (kind == "incident" or kind == "traffic" and (data["score"] >= config.REVIEW_AT or data["route"] != "app")):
            self.journal.note(kind, data)
        for queue in list(self.listeners):
            if queue.full():
                queue.get_nowait()
            queue.put_nowait((kind, data))

    def listen(self):
        queue = asyncio.Queue(maxsize=500)
        self.listeners.add(queue)
        return queue

    def reset(self):
        self.keep(*((f"DELETE FROM {table}",) for table in ("incidents", "quarantine", "hours")))
        for name in ("rules", "habits", "last_incident", "totals", "dataset"):
            self.drop(name)
        self.hour.clear()
        self.incidents.clear()
        self.traffic.clear()
        self.history.clear()
        self.seconds.clear()
        self.totals = dict.fromkeys(self.totals, 0) | {"since": time.time()}

    def close(self):
        self.tick()
        self.writer.leave(self.out.close)
        self.writer.close()
        self.db.close()
        if self.journal:
            self.journal.close()

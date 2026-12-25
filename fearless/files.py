"""Files that hold a secret, and the file that another system reads along."""
import json
import os
import subprocess
import time
from functools import partial
from logging import handlers, makeLogRecord


def only_ours(path):
    """Windows knows no 0600: take away what the folder passes on, and give the file to this account."""
    user = f"{os.environ.get('USERDOMAIN', '')}\\{os.environ.get('USERNAME', '')}".strip("\\") if os.name == "nt" else ""
    if user:
        subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:F"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def write_private(path, text):
    """Only the account that runs Fearless24 can read this file. It appears whole or not at all."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".new")
    temporary.unlink(missing_ok=True)
    with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as file:
        file.write(text)
    only_ours(temporary)
    os.replace(temporary, path)


class Journal:
    """One line of JSON for each suspicious request, each change of an incident and each decision. The systems a security
    team already has (Splunk, Elastic, Sentinel, Wazuh) read such a file by themselves. Nothing secret gets here: the
    entries are the same the console shows. Five files of 50 MB are kept."""
    KEPT = {"incident": ("id", "title", "status", "attack_type", "score", "method", "route", "count", "updated_at")}

    def __init__(self, path, writer):
        self.writer = writer
        self.file = handlers.RotatingFileHandler(path, maxBytes=50_000_000, backupCount=5, encoding="utf-8", delay=True)

    def note(self, kind, data):
        self.writer.leave(partial(self.write, self.line(kind, data)), line=True)

    def line(self, kind, data):
        from . import config

        kept = {key: data[key] for key in self.KEPT.get(kind, data) if key in data}
        moment = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        return json.dumps({"time": moment, "site": config.SITE_NAME, "kind": kind, **kept}, ensure_ascii=False)

    def write(self, line):
        self.file.emit(makeLogRecord({"msg": line}))

    def close(self):
        self.file.close()

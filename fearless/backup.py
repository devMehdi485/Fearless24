"""A copy of everything Fearless24 knows, taken while it runs, and the way back.

Copying the folder by hand can catch a database in the middle of a change, or without its newest entries, which lie in
a file beside it. SQLite makes the copy here, so each database is whole. The copy holds password hashes, the key that
seals the decisions and perhaps a GitHub token: whoever has it can do what the owner can.
"""
import os
import sqlite3
import sys
import tarfile
import tempfile
from pathlib import Path

from .files import only_ours

BESIDE = ("-wal", "-shm", "-journal", ".lock", ".new")  # belongs to a running program, not to what it knows
COPIES = (".tar.gz", ".tgz")  # an older copy in the same folder. With it, each copy would be twice as large as the last


class BackupError(Exception):
    pass


def _known(data):
    for path in sorted(data.rglob("*")):
        if path.is_file() and not path.name.endswith(BESIDE + COPIES) and path.relative_to(data).parts[0] != "run":  # working copies of the demo shop
            yield path


def _is_database(path):
    with path.open("rb") as file:
        return file.read(16) == b"SQLite format 3\0"


def _whole(path, copy):
    """A copy as of one moment, whatever is written meanwhile."""
    source, target = sqlite3.connect(f"{path.resolve().as_uri()}?mode=rw", uri=True, timeout=30), sqlite3.connect(copy)
    try:
        source.backup(target)
        target.execute("PRAGMA journal_mode = DELETE")  # one file, nothing beside it
        if target.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise BackupError(f"{path} is damaged. This copy would be worthless")
    finally:
        source.close()
        target.close()


def save(data, file):
    """Writes one compressed file, or to the standard output with "-". Returns how many files are in it."""
    if not (data / "fearless.db").exists():
        raise BackupError(f"There is nothing to save in {data}")
    if file == "-":
        return _pack(data, sys.stdout.buffer)
    path = Path(file)
    try:
        out = os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600), "wb")
    except FileExistsError:
        raise BackupError(f"{path} exists already, and it may be the only good copy") from None
    try:
        with out:
            only_ours(path)
            count = _pack(data, out, path.resolve())
            out.flush()
            os.fsync(out.fileno())
        return count
    except BaseException:
        path.unlink(missing_ok=True)  # half a copy is worse than none
        raise


def _pack(data, out, itself=None):
    count = 0
    with tempfile.TemporaryDirectory(prefix="fearless24-") as folder, tarfile.open(fileobj=out, mode="w|gz") as pack:
        for path in _known(data):
            if path.resolve() == itself:
                continue
            copy = path
            try:
                if _is_database(path):
                    copy = Path(folder) / str(count)
                    _whole(path, copy)
                pack.add(copy, path.relative_to(data).as_posix(), recursive=False)
            except FileNotFoundError:  # it was deleted meanwhile
                continue
            count += 1
            if copy is not path:
                copy.unlink()
    return count


def restore(file, data):
    """Puts a copy into a folder that holds nothing yet."""
    if data.exists() and any(data.iterdir()):
        raise BackupError(f"{data} is not empty. Stop Fearless24 and move that folder away first, so that nothing is lost by mistake")
    data.mkdir(parents=True, exist_ok=True)
    try:
        with tarfile.open(fileobj=sys.stdin.buffer if file == "-" else open(file, "rb"), mode="r|gz") as pack:
            pack.extractall(data, filter="data")  # nothing outside this folder, no links, no devices
    except (OSError, EOFError, tarfile.TarError) as error:
        raise BackupError(f"This copy cannot be read: {error}") from error
    if not (data / "fearless.db").exists():
        raise BackupError("This is no copy of Fearless24")
    for path in data.rglob("*"):
        path.chmod(0o700 if path.is_dir() else 0o600)
    return sum(path.is_file() for path in data.rglob("*"))

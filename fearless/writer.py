"""Everything that has to be kept is written down here, on a thread of its own.

A disk can hang for many seconds: it is nearly full, a backup runs, a neighbour in the data centre keeps it busy. A
program that writes where it also answers makes every visitor wait for that. Three hours of traffic on a busy laptop
showed it: a few times the whole site stood still, once for 20 seconds. So whoever has something to keep leaves it here
and goes on. A decision of a person is the exception: the console confirms it once it is written.
"""
import asyncio
import logging
import sqlite3
import threading
import time

log = logging.getLogger("fearless.writer")
LINES = 50_000  # so many lines of a log may wait, a few megabytes
ABSENT = object()


class Writer:
    def __init__(self, patience=(sqlite3.OperationalError, OSError)):
        self.patience = patience  # what goes away again: full, locked, not there at the moment
        self.change = threading.Condition()
        self.waiting = {}  # key -> (number, work, value), the oldest first
        self.current, self.began = None, 0.0
        self.number, self.lost, self.trouble, self.over = 0, 0, "", False
        self.thread = threading.Thread(target=self._run, name="writer", daemon=True)

    def leave(self, work, key=None, value=None, line=False):
        """Has `work` done after everything that was left before. With a key it takes the place of what was left under
        the same key and is not done yet. A line of a log is given up when too many wait or the disk refuses it."""
        with self.change:
            if line and len(self.waiting) >= LINES:
                self.lost += 1
                return
            self.number += 1
            key = (line, self.number) if key is None else key
            self.waiting.pop(key, None)  # and not at its old place: something in between may count on the order
            self.waiting[key] = (self.number, work, value)
            if not self.thread.ident:
                self.thread.start()
            self.change.notify_all()

    def left(self, key):
        """What was left under a key and is not on the disk yet."""
        with self.change:
            if key in self.waiting:
                return self.waiting[key][2]
            return self.current[1][2] if self.current and self.current[0] == key else ABSENT

    # --- waiting for it -----------------------------------------------------------------------
    def _done(self, number):
        first = self.current[1] if self.current else next(iter(self.waiting.values()), None)
        return first is None or first[0] > number

    def settle(self, seconds=10):
        """Waits until everything left so far is written. Returns whether it was in time."""
        with self.change:
            number = self.number
            return self.change.wait_for(lambda: self._done(number), seconds)

    async def settled(self, seconds=10):
        """The same for the console, which runs beside the visitors."""
        number, end = self.number, time.monotonic() + seconds
        while True:
            with self.change:
                if self._done(number):
                    return True
            if time.monotonic() > end:
                return False
            await asyncio.sleep(0.005)

    @property
    def stuck(self):
        """For how many seconds the disk has not taken what it was given last."""
        began = self.began
        return round(time.monotonic() - began) if self.current and began else 0

    # --- the thread ---------------------------------------------------------------------------------
    def _run(self):
        while True:
            with self.change:
                self.change.wait_for(lambda: self.waiting or self.over)
                if not self.waiting:
                    return
                key = next(iter(self.waiting))
                self.began, self.current = time.monotonic(), (key, self.waiting.pop(key))
            self._do(self.current[1][1], isinstance(key, tuple) and key[0] is True)
            with self.change:
                self.current = None
                self.change.notify_all()

    def _do(self, work, line):
        while True:
            try:
                work()
                if self.trouble:
                    log.warning("Writing works again")
                self.trouble = ""
                return
            except self.patience as error:
                if line:
                    self.lost += 1
                    return
                if not self.trouble:
                    log.error("Nothing can be written, and it is tried again every second: %s", error)
                self.trouble = str(error)
                time.sleep(1)
            except Exception:
                log.exception("Something could not be written")
                return

    def close(self, seconds=8):
        """Docker gives a program ten seconds to end."""
        if not self.settle(seconds):
            log.error("%d records were not written before the end", len(self.waiting) + 1)
        with self.change:
            self.over = True
            self.change.notify_all()

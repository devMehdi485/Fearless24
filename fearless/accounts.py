"""Who may use the console. Without any account it works like before: open, but only on this computer."""
import hashlib
import hmac
import secrets
import time
from collections import defaultdict, deque

ROLES = ("admin", "viewer")  # a viewer sees everything and decides nothing
SHORTEST = 12
STAY = 12 * 3600  # seconds until somebody has to sign in again
GUESSES = 5  # wrong passwords a minute, for one name and for one address


def _hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=2**26).hex()


class AccountError(Exception):
    pass


class Accounts:
    def __init__(self, store):
        self.store = store
        self.sessions = {}  # hash of the cookie -> (name, until)
        self.failed = defaultdict(deque)

    def _role(self, name):
        row = self.store.db.execute("SELECT role FROM users WHERE name = ?", (name,)).fetchone()
        return row[0] if row else None

    def list(self):
        return [{"name": name, "role": role} for name, role in self.store.db.execute("SELECT name, role FROM users ORDER BY name")]

    @property
    def needed(self):
        return self.store.db.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None

    def add(self, name, password, role="admin"):
        name = name.strip().lower()
        if not name.isidentifier() and not name.replace(".", "").replace("-", "").isalnum():
            raise AccountError("A name may hold letters, digits, dots and dashes")
        if role not in ROLES:
            raise AccountError("The role is admin or viewer")
        if len(password) < SHORTEST:
            raise AccountError(f"The password needs at least {SHORTEST} characters")
        salt = secrets.token_bytes(16)
        with self.store.db:
            self.store.db.execute("INSERT OR REPLACE INTO users VALUES (?, ?, ?)", (name, role, f"{salt.hex()}${_hash(password, salt)}"))
        self.store.audit("command line", f"set up the account {name}", role)

    def remove(self, name):
        name = name.strip().lower()
        if self._role(name) is None:
            raise AccountError(f"There is no account {name}")
        with self.store.db:
            self.store.db.execute("DELETE FROM users WHERE name = ?", (name,))
        self.store.audit("command line", f"removed the account {name}")

    def _guessing(self, key):
        window = self.failed[key]
        while window and window[0] < time.monotonic() - 60:
            window.popleft()
        return len(window) >= GUESSES

    def stored(self, name):
        row = self.store.db.execute("SELECT password FROM users WHERE name = ?", (name.strip().lower(),)).fetchone()
        return row[0] if row else None

    @staticmethod
    def fits(password, stored):
        """Takes as long for a name that does not exist, so that nobody can find out which names do. Runs in a thread."""
        salt, expected = (stored or "00$").split("$")
        return hmac.compare_digest(_hash(password[:1000], bytes.fromhex(salt)), expected) and stored is not None

    def too_many(self, name, address):
        return self._guessing("name " + name.strip().lower()) or self._guessing("address " + address)

    def sign_in(self, name, address, right):
        """Returns the cookie of a new session, or None."""
        name = name.strip().lower()
        if len(self.failed) > 10_000:
            self.failed.clear()
        if not right:
            for key in ("name " + name, "address " + address):
                self.failed[key].append(time.monotonic())
            self.store.audit(name[:40], "was refused at sign-in", address)
            return None
        cookie = secrets.token_urlsafe(32)
        self.sessions = {key: value for key, value in self.sessions.items() if value[1] > time.time()}
        self.sessions[hashlib.sha256(cookie.encode()).hexdigest()] = (name, time.time() + STAY)
        self.store.audit(name, "signed in", address)
        return cookie

    def who(self, cookie):
        """Returns (name, role) of a valid session. A removed account loses its sessions at once."""
        name, until = self.sessions.get(hashlib.sha256((cookie or "").encode()).hexdigest(), ("", 0))
        role = self._role(name) if until > time.time() else None
        return (name, role) if role else None

    def sign_out(self, cookie):
        self.sessions.pop(hashlib.sha256((cookie or "").encode()).hexdigest(), None)

"""Who may use the console. Without any account it works like before: open, but only on this computer."""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from collections import defaultdict, deque
from urllib.parse import quote

ROLES = ("admin", "viewer")  # a viewer sees everything and decides nothing
SHORTEST = 12
STAY = 12 * 3600  # seconds until somebody has to sign in again
GUESSES = 5  # wrong passwords a minute, for one name and for one address


def _hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=2**26).hex()


def one_time_code(secret, step):
    """The six digits an authenticator app shows in one half minute (RFC 6238)."""
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    at = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[at:at + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


class AccountError(Exception):
    pass


class Accounts:
    def __init__(self, store):
        self.store = store
        self.sessions = {}  # hash of the cookie -> (name, until, signed in with a second factor, start of the password)
        self.failed = defaultdict(deque)

    # --- the second factor -----------------------------------------------------------------
    def _second(self, name):
        return self.store.get("second factor " + name, {})

    def has_second(self, name):
        return bool(self._second(name.strip().lower()).get("on"))

    def begin_second(self, name):
        """A new secret for an authenticator app. It counts from the first right code on."""
        if self.has_second(name):
            raise AccountError("This account has a second factor already. Remove it first")
        secret = base64.b32encode(secrets.token_bytes(20)).decode()
        self.store.put("second factor " + name, {"secret": secret, "on": False, "last": 0, "spare": []})
        return {"secret": secret, "link": f"otpauth://totp/Fearless24:{quote(name)}?secret={secret}&issuer=Fearless24"}

    def second_fits(self, name, code):
        """Whether a code is right. Each code works once, and a spare code is used up."""
        name, code = name.strip().lower(), "".join(code.split()).replace("-", "").lower()
        second, now = self._second(name), int(time.time() // 30)
        if not second:
            return False
        for step in (now, now - 1, now + 1):  # clocks differ a little
            if step > second["last"] and hmac.compare_digest(one_time_code(second["secret"], step).encode(), code.encode()):
                self.store.put("second factor " + name, {**second, "last": step})
                return True
        used = hashlib.sha256(code.encode()).hexdigest()
        if second["on"] and used in second["spare"]:
            self.store.put("second factor " + name, {**second, "spare": [item for item in second["spare"] if item != used]})
            self.store.audit(name, "used a spare code", f"{len(second['spare']) - 1} left")
            return True
        return False

    def confirm_second(self, name, code):
        """Turns the second factor on and returns the spare codes. They are shown this one time."""
        if self.has_second(name) or not self.second_fits(name, code):
            raise AccountError("This code is not right. Is the clock of the phone correct?")
        spare = [secrets.token_hex(5) for _ in range(8)]
        self.store.put("second factor " + name, {**self._second(name), "on": True, "spare": [hashlib.sha256(item.encode()).hexdigest() for item in spare]})
        self.store.audit(name, "turned the second factor on")
        self.sessions = {key: value for key, value in self.sessions.items() if value[0] != name or value[2]}
        return spare

    def end_second(self, name, who):
        name = name.strip().lower()
        if self._second(name):
            self.store.drop("second factor " + name)
            self.store.audit(who, f"removed the second factor of {name}")

    def _role(self, name):
        row = self.store.db.execute("SELECT role FROM users WHERE name = ?", (name,)).fetchone()
        return row[0] if row else None

    def list(self):
        return [{"name": name, "role": role, "second_factor": self.has_second(name)} for name, role in self.store.db.execute("SELECT name, role FROM users ORDER BY name")]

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
        self.store.keep(("INSERT OR REPLACE INTO users VALUES (?, ?, ?)", name, role, f"{salt.hex()}${_hash(password, salt)}"))
        self.sessions = {key: value for key, value in self.sessions.items() if value[0] != name}  # whoever was in with the old password is out
        self.store.audit("command line", f"set up the account {name}", role)
        self._written()

    def remove(self, name):
        name = name.strip().lower()
        if self._role(name) is None:
            raise AccountError(f"There is no account {name}")
        self.store.keep(("DELETE FROM users WHERE name = ?", name))
        self.store.audit("command line", f"removed the account {name}")
        self.end_second(name, "command line")
        self._written()

    def _written(self):
        """Accounts are looked up on the disk, because the command line changes them while the program runs."""
        if not self.store.writer.settle(20):
            raise AccountError(f"The disk did not take this: {self.store.writer.trouble or 'no answer for 20 seconds'}")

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

    def sign_in(self, name, address, right, code=""):
        """Returns the cookie of a new session, or None. A wrong code counts like a wrong password."""
        name = name.strip().lower()
        if len(self.failed) > 10_000:
            self.failed.clear()
        second = right and self.has_second(name)
        if second:
            right = self.second_fits(name, code)
        if not right:
            for key in ("name " + name, "address " + address):
                self.failed[key].append(time.monotonic())
            self.store.audit(name[:40], "was refused at sign-in", address)
            return None
        cookie = secrets.token_urlsafe(32)
        self.sessions = {key: value for key, value in self.sessions.items() if value[1] > time.time()}
        self.sessions[hashlib.sha256(cookie.encode()).hexdigest()] = (name, time.time() + STAY, second, self.stored(name)[:16])
        self.store.audit(name, "signed in", address)
        return cookie

    def who(self, cookie):
        """Returns (name, role) of a valid session. A removed account loses its sessions at once."""
        name, until, _, salt = self.sessions.get(hashlib.sha256((cookie or "").encode()).hexdigest(), ("", 0, False, ""))
        role = self._role(name) if until > time.time() else None
        return (name, role) if role and self.stored(name)[:16] == salt else None  # a new password, also one from the command line, ends old sessions

    def with_second(self, cookie):
        return self.sessions.get(hashlib.sha256((cookie or "").encode()).hexdigest(), ("", 0, False, ""))[2]

    def sign_out(self, cookie):
        self.sessions.pop(hashlib.sha256((cookie or "").encode()).hexdigest(), None)

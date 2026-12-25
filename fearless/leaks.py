"""What leaves the site. An attack that nobody recognised still has to carry its loot out through here.

Three questions about an answer, and none of them needs to know the attack:
  - How many people does it name?
  - Does it hold what no page ever shows: password hashes, private keys, the system's list of accounts?
  - Does the one record in it belong to another account than the one that asks?

Only numbers and names of kinds are kept, never anything from the answer itself.
"""
import base64
import json
import re
from collections import OrderedDict

READ = 1_000_000  # bytes of an answer that are looked through
MOST = 3000  # places in it that are looked at closely. So the time this takes has a limit, whatever a page is made of
READABLE = re.compile(r"json|html|xml|csv|text", re.I)
DOMAIN = re.compile(rb"[a-z0-9-]{1,63}(?:\.[a-z0-9-]{2,63}){1,4}", re.I)
IN_A_NAME = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-"
SECRETS = {
    "password hashes": re.compile(rb"\$2[abxy]\$\d\d\$[./A-Za-z0-9]{53}|\$argon2(?:id|i|d)\$v=|\$[56]\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}|pbkdf2_sha\d+\$\d+\$|scrypt:\d+:\d+:\d+\$"),
    "a private key": re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    "the accounts of the server": re.compile(rb"root:[^:\s]{0,120}:0:0:"),
}
HINTS = {"password hashes": (b"$2", b"$argon2", b"$5$", b"$6$", b"pbkdf2_", b"scrypt:"), "a private key": (b"-----BEGIN",), "the accounts of the server": (b"root:",)}
DIGEST = re.compile(rb"(?<![0-9a-f])(?:[0-9a-f]{128}|[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f])")
# Fields that say to whom a record belongs, and which other name means the same.
OWNER = {"userid": "user", "ownerid": "user", "uid": "user", "customerid": "customer", "memberid": "member", "patientid": "patient", "accountid": "account", "clientid": "client"}
TOKEN = re.compile(r"(?:access|id|auth|session)?_?(?:token|jwt)|sessionid|session_id", re.I)
PROFILE = re.compile(r"/(?:me|self|profile|whoami|userinfo|account|current[_-]?user|user)/?$", re.I)
PERSON = ("username", "user_name", "login", "email", "user", "account", "handle")


def _plain(name):
    return re.sub(r"[^a-z]", "", str(name).lower())


def _places(page, sign):
    at = page.find(sign)
    for _ in range(MOST):
        if at < 0:
            return
        yield at
        at = page.find(sign, at + 1)


def _addresses(page):
    """The different e-mail addresses in a page."""
    for other in (b"%40", b"&#64;"):
        if other in page:
            page = page.replace(other, b"@")
    found = set()
    for at in _places(page, b"@"):
        before = page[max(0, at - 64):at]
        name, domain = before[len(before.rstrip(IN_A_NAME)):], DOMAIN.match(page, at + 1, at + 200)
        if name and domain:
            found.add((name + b"@" + domain[0]).lower())
    return found


def _claims(token):
    """What a signed token says about its owner. The site checks the signature; a wrong token opens nothing anyway."""
    parts = token.split(".")
    if len(parts) != 3 or len(parts[1]) > 8000:
        return {}
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, UnicodeDecodeError):
        return {}
    return claims if isinstance(claims, dict) else {}


def _levels(data, depth=3):
    """The objects of an answer that are not part of a list. What is in a list is an offer, not a record."""
    if isinstance(data, dict) and depth:
        yield data
        for value in list(data.values())[:50]:
            yield from _levels(value, depth - 1)


class Leaks:
    SESSIONS = 20_000

    def __init__(self, hashed):
        self.hashed = hashed  # how a session token is remembered
        self.own = OrderedDict()  # session -> {"user": "3"}

    def clear(self):
        self.own.clear()

    def _remember(self, session, whose):
        if whose:
            self.own[session] = {**self.own.pop(session, {}), **whose}
            if len(self.own) > self.SESSIONS:
                self.own.popitem(last=False)

    def _owner(self, fields):
        return {OWNER[_plain(name)]: str(value) for name, value in fields.items() if _plain(name) in OWNER and isinstance(value, (int, str)) and not isinstance(value, bool) and value != ""}

    def _learn(self, request, session, data, signing_in):
        """Whose session this is, as the site itself says it: when it signs somebody in, or shows them their profile."""
        levels = list(_levels(data, 2))
        whose = {}
        for fields in levels:
            whose |= self._owner(fields)
            if "user" not in whose and isinstance(fields.get("id"), (int, str)) and any(name in fields for name in PERSON):
                whose["user"] = str(fields["id"])
        if signing_in:
            for fields in levels:
                for name, value in fields.items():
                    if isinstance(value, str) and len(value) >= 16 and TOKEN.fullmatch(str(name)):
                        self._remember(self.hashed(value), whose)
        elif session and request["method"] == "GET" and PROFILE.search(request["path"]):
            self._remember(session, whose)

    def look(self, request, token, session, status, kind, page, signing_in=False):
        """Returns {"people": how many, "secrets": [kinds], "foreign": whether the record is somebody else's, "names": whom it names}."""
        found = {"people": 0, "secrets": [], "foreign": False, "names": []}
        if status != 200 or not page or not READABLE.search(kind):
            return found
        page = page[:READ]
        found["people"] = len(_addresses(page))
        found["secrets"] = [name for name, pattern in SECRETS.items() if any(pattern.match(page, at) for hint in HINTS[name] for at in _places(page, hint))]
        if not found["secrets"] and found["people"] >= 3 and len(set(DIGEST.findall(page[:200_000]))) >= 3:
            found["secrets"] = ["password hashes"]
        if "json" not in kind.lower() or not (signing_in or session) or len(page) > 100_000:
            return found
        try:
            data = json.loads(page)
        except ValueError:
            return found
        if signing_in:
            found["names"] = [str(fields[name]).strip().lower() for fields in _levels(data, 2) for name in PERSON if isinstance(fields.get(name), str)]
        elif session not in self.own:
            claims = _claims(token)
            self._remember(session, self._owner(claims) | ({"user": str(claims["sub"])} if claims.get("sub") else {}))
        self._learn(request, session, data, signing_in)
        own = self.own.get(session, {})
        if own and not signing_in and request["method"] == "GET":
            found["foreign"] = any(own.get(kind, value) != value for fields in _levels(data) for kind, value in self._owner(fields).items())
        return found

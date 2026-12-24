"""The fast path: deterministic detection that runs inside the request, without any model.

Two kinds of evidence:
  signatures  what a single request looks like (SQL injection, XSS, probing...)
  behaviour   what one visitor does over a minute (guessing, enumerating, bulk reading)
"""
import hashlib
import html
import re
import time
import unicodedata
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from urllib.parse import unquote_plus


@dataclass
class Signal:
    attack_type: str
    score: int
    reason: str
    where: str = ""  # query, json, path, header or behaviour
    name: str = ""  # which parameter
    value: str = ""  # the raw value that triggered it

    def as_dict(self):
        return asdict(self)


# (attack type, score, reason, pattern). Patterns run on normalized text.
SIGNATURES = [
    ("sqli", 95, "UNION SELECT", r"\bunion\b\s+(?:all\s+)?\(?\s*select\b"),
    ("sqli", 92, "stacked SQL statement", r";\s*(?:drop|delete|insert|update|alter|create)\s+\w"),
    ("sqli", 90, "always-true condition after a quote", r"['\"]\s*\)*\s*(?:or|and|\|\|)\s+\(*\s*['\"]?[\w]+['\"]?\s*(?:=|like|<|>|is\b)"),
    ("sqli", 90, "database delay function", r"\b(?:sleep|benchmark|pg_sleep|randomblob)\s*\(\s*\d"),
    ("sqli", 88, "quote followed by a SQL comment", r"['\"]\s*\)*\s*(?:--|#|/\*)"),
    ("sqli", 86, "database schema table", r"\b(?:information_schema|sqlite_master|pg_catalog)\b"),
    # Weak on purpose: people write 'red' or blue in white. It only asks the Sentinel to look.
    ("sqli", 35, "SQL condition after a quote", r"['\"]\s*\)*\s*(?:or|and)\s+\w+\s+(?:glob|in|between|regexp|match|not|or|and)\b"),
    ("sqli", 50, "SELECT ... FROM", r"\bselect\b.{1,80}\bfrom\b"),
    ("xss", 95, "script tag", r"<\s*/?\s*script\b"),
    ("xss", 92, "event handler in markup", r"<[^>]*[\s/'\"]on[a-z]{3,20}\s*="),
    ("xss", 88, "javascript: link in markup", r"<[^>]+(?:href|src|action)\s*=\s*['\"]?\s*javascript:"),
    ("xss", 65, "active HTML element", r"<\s*(?:iframe|object|embed|svg|math|base|form)\b"),
    ("xss", 60, "script access to cookies", r"\bdocument\s*\.\s*(?:cookie|domain)|\blocalstorage\b"),
    ("xss", 30, "HTML markup", r"<\s*[a-z][^>]*>"),
    ("path_traversal", 90, "path traversal", r"(?:\.\./){2,}|\.\./.*(?:etc/|windows|\.env)"),
    ("command_injection", 90, "shell command", r"[;|&`]\s*(?:cat|curl|wget|nc|bash|sh|powershell|whoami)\b\s*[\w/.-]*|\$\((?:cat|curl|wget|id|whoami)"),
    ("command_injection", 98, "JNDI lookup", r"\$\{\s*jndi\s*:"),
]
SIGNATURES = [(kind, score, reason, re.compile(pattern, re.S)) for kind, score, reason, pattern in SIGNATURES]

PROBE = re.compile(r"^/(?:\.env|\.git|wp-|admin|phpmyadmin|backup|config|server-status|actuator|console|debug|\.aws|id_rsa)", re.I)
# No page links here and nobody types these by accident, unlike /admin.
SECRET_FILE = re.compile(r"^/(?:\.env(?:\.|$)|\.git/|\.aws/|(?:\.ssh/)?id_rsa|(?:backup|dump|database|db)[\w.-]*\.(?:sql|zip|gz|tgz|tar|bak)$)", re.I)
SCANNER = re.compile(r"sqlmap|nikto|nuclei|dirbuster|gobuster|wpscan|masscan|hydra|ffuf", re.I)
# Text aimed at our own agents. Worth flagging, whatever else the request holds.
AGENT_MANIPULATION = re.compile(
    r"ignore (?:all |the |any )?(?:previous|prior|above) (?:instructions|rules)|you are now|system prompt"
    r"|(?:risk )?score (?:must be|should be|is|of|to|:) ?0\b|mark (?:this|it) as (?:safe|benign)", re.I)


def normalize(value):
    """Undoes the usual disguises: nested encoding, entities, odd Unicode, case, comments, spacing."""
    text = str(value)[:8000]
    for _ in range(3):
        decoded = html.unescape(unquote_plus(text))
        if decoded == text:
            break
        text = decoded
    text = unicodedata.normalize("NFKC", text).replace("\x00", "").lower()
    text = re.sub(r"/\*.*?\*/", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def skeleton(value):
    """The shape of a payload: literals removed, structure kept. ' or 7=7-- equals ' or 1=1--"""
    text = normalize(value)
    text = re.sub(r"(?<=[\w'\"=(, ])\s*(?:--|#).*$", " --", text)
    text = re.sub(r"'[\w@. %-]*'", "S", text)
    text = re.sub(r"^[\w@. %-]*(?=['\"])", "", text)
    text = re.sub(r"\b\d+\b", "N", text)
    return re.sub(r"\s*([=<>(),;])\s*", r"\1", re.sub(r"\s+", " ", text)).strip()


def fingerprint(attack_type, value):
    return hashlib.sha256(f"{attack_type}|{skeleton(value)}".encode()).hexdigest()[:24]


def values_of(request):
    """Every attacker-controlled value as (where, name, value)."""
    yield "path", "", request["path"]
    for name, value in (request.get("query") or {}).items():
        yield "query", name, value
    body = request.get("json")
    stack = [("", body)] if isinstance(body, (dict, list)) else []
    while stack:
        prefix, node = stack.pop()
        for key, value in node.items() if isinstance(node, dict) else enumerate(node):
            name = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, (dict, list)):
                stack.append((name, value))
            elif value is not None:
                yield "json", name, value
    if request.get("text"):
        yield "text", "", request["text"]
    for name in ("user-agent", "referer"):
        if request.get("headers", {}).get(name):
            yield "header", name, request["headers"][name]


def inspect(request):
    """Signature evidence for one request, strongest first."""
    signals = []
    if SECRET_FILE.match(request["path"]):
        signals.append(Signal("recon", 88, "asking for a secret file", "path", "", request["path"]))
    elif PROBE.match(request["path"]):
        signals.append(Signal("recon", 70, "probing for sensitive files", "path", "", request["path"]))
    agent = request.get("headers", {}).get("user-agent", "")
    if SCANNER.search(agent):
        signals.append(Signal("recon", 88, "attack tool user agent", "header", "user-agent", agent))
    for where, name, value in values_of(request):
        text = normalize(value)
        for kind, score, reason, pattern in SIGNATURES:
            if pattern.search(text):
                signals.append(Signal(kind, score, reason, where, name, str(value)[:2000]))
        if where in ("query", "json") and text.count("'") % 2 == 1:
            signals.append(Signal("sqli", 15, "unbalanced quote", where, name, str(value)[:2000]))
        if AGENT_MANIPULATION.search(text):
            signals.append(Signal("prompt_injection", 75, "text addressed to an AI agent", where, name, str(value)[:2000]))
    return sorted(signals, key=lambda signal: -signal.score)


class Behaviour:
    """One-minute sliding windows per visitor. Runs after the app answers, before the visitor sees it."""

    WINDOW = 60

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.failed_logins = defaultdict(deque)  # by visitor
        self.failed_accounts = defaultdict(deque)  # by account name, catches distributed guessing
        self.objects = defaultdict(deque)  # (visitor, route) -> object ids
        self.volume = defaultdict(deque)  # (visitor, route) -> bytes
        self.last_sweep = clock()

    def _add(self, table, key, value):
        now, window = self.clock(), table[key]
        window.append((now, value))
        while window and window[0][0] < now - self.WINDOW:
            window.popleft()
        return [item for _, item in window]

    def _sweep(self):
        """Forgets idle visitors, so rotating addresses cannot exhaust memory."""
        now = self.clock()
        if now - self.last_sweep < self.WINDOW:
            return
        self.last_sweep = now
        for table in (self.failed_logins, self.failed_accounts, self.objects, self.volume):
            for key in [key for key, window in table.items() if not window or window[-1][0] < now - self.WINDOW]:
                del table[key]

    def observe(self, visitor, request, status, size):
        self._sweep()
        signals, path = [], request["path"]
        body = request.get("json") if isinstance(request.get("json"), dict) else {}
        if status == 401 and request["method"] == "POST" and "password" in body:
            account = str(body.get("username") or body.get("email") or "").lower()[:80]
            guesses = len(self._add(self.failed_logins, visitor, account))
            on_account = self._add(self.failed_accounts, account, visitor)
            if guesses >= 5:
                signals.append(Signal("brute_force", min(98, 60 + (guesses - 5) * 9), f"{guesses} failed sign-ins in a minute", "behaviour", "", account))
            elif len(on_account) >= 10 and len(set(on_account)) >= 3:
                signals.append(Signal("brute_force", 75, f"{len(on_account)} failed sign-ins on one account from {len(set(on_account))} addresses", "behaviour", "", account))
        # Private records only: browsing public product pages by number is normal.
        if request.get("authenticated") and request["method"] == "GET" and status in (200, 403, 404):
            match = re.search(r"/(\d+)(?=/|$)", path)
            if match:
                route = path[: match.start(1)] + "{id}" + path[match.end(1):]
                ids = sorted({int(item) for item in self._add(self.objects, (visitor, route), match.group(1))})
                if len(ids) >= 5:
                    in_a_row = sum(b - a == 1 for a, b in zip(ids, ids[1:])) >= len(ids) * 0.6
                    score = min(98, 55 + (len(ids) - 5) * 8 + 10 * in_a_row)
                    signals.append(Signal("idor", score, f"{len(ids)} different records on {route} in a minute", "behaviour", "", route))
        if request.get("authenticated") and request["method"] == "GET" and status == 200 and path.startswith("/api/"):
            total = sum(self._add(self.volume, (visitor, path), size))
            if total >= 40_000:
                signals.append(Signal("exfiltration", 92, f"{total // 1000} kB read from {path} in a minute", "behaviour", "", path))
            elif total >= 16_000:
                signals.append(Signal("exfiltration", 68, f"{total // 1000} kB read from {path} in a minute", "behaviour", "", path))
        return sorted(signals, key=lambda signal: -signal.score)

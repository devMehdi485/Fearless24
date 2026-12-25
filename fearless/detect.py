"""The fast path: deterministic detection that runs inside the request, without any model.

Two kinds of evidence:
  signatures  what a single request looks like (SQL injection, XSS, probing...)
  behaviour   what one visitor does over a minute (guessing, enumerating, bulk reading)
"""
import hashlib
import html
import re
import threading
import time
import unicodedata
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from urllib.parse import unquote_plus, urlsplit


@dataclass
class Signal:
    attack_type: str
    score: int
    reason: str
    where: str = ""  # query, json, form, text, path, header or behaviour
    name: str = ""  # which parameter
    value: str = ""  # the raw value that triggered it

    def as_dict(self):
        return asdict(self)


# The event handlers browsers know. Any "on...=" would also match "online = cheaper".
EVENT = (r"on(?:error|load\w*|unload|click|dblclick|auxclick|contextmenu|focus\w*|blur|change|input|invalid|submit|reset|select\w*|toggle|before\w+|after\w+"
         r"|pointer\w+|mouse\w+|touch\w+|key\w+|drag\w*|drop|copy|cut|paste|scroll\w*|wheel|resize|animation\w+|transition\w+|play\w*|pause|canplay\w*"
         r"|ended|hashchange|message\w*|popstate|page\w+|show|start|begin|end|repeat|finish|bounce|cancel|close|search|storage|webkit\w+)")

# (attack type, score, reason, pattern). Patterns run on normalized text. Each has to read hostile text in
# linear time, and to leave alone people who write "dog & cat food" or 'the "red" one -- is it new?'.
SIGNATURES = [
    ("sqli", 95, "UNION SELECT", r"\bunion\b\s*(?:(?:all|distinct)\b\s*)?\(?\s*select\b(?=.{0,200}?(?:,|\bfrom\b|\bnull\b|\d|\*|'|@@|\())"),
    ("sqli", 92, "stacked SQL statement", r";\s*(?:drop\s+(?:table|database|index|view|schema|user)|delete\s+from|insert\s+into|update\s+[\w.]+\s+set"
                                          r"|alter\s+(?:table|user|database)|create\s+(?:table|user|function|trigger|database)|truncate\s+table|exec(?:ute)?\s+\w|shutdown\b)"),
    ("sqli", 90, "always-true condition after a quote", r"['\"]\s*\)*\s*(?:(?:or|and)\b|\|\||&&)\s*\(*\s*['\"]?(?:\d+\s*==|[\w]*['\"]?\s*(?:=(?!=)|<|>|is\s+(?:not\s+)?null|like\s*['\"][^'\"]{0,40}%))"),
    ("sqli", 90, "always-true condition before a comment", r"(?:'|(?<!\d)\")\s*\)*\s*(?:(?:or|and)\b|\|\||&&)\s*(?:not\s+)?(?:\d+|true|false)\s*(?:--|#|/\*|;)"),
    ("sqli", 88, "condition that borrows the site's own quote", r"['\"]\s*\)*\s*(?:or\b|\|\|)\s*['\"]\s*\d*$|^['\"]\s*(?:[-=+*/^&|]|like|or|and)\s*['\"]$"),
    ("sqli", 90, "subquery after a quote", r"['\"]\s*\)*\s*(?:\|\||&&|[-+*/=<>,]|(?:or|and|like|in)\b)\s*\(\s*select\b"),
    ("sqli", 88, "counting columns", r"(?:['\"]\s*\)*|^\s*-?\d+)\s*(?:order|group)\s+by\s+\d+"),
    ("sqli", 90, "database delay function", r"\b(?:sleep|benchmark|pg_sleep|randomblob)\s*\(\s*\d"),
    ("sqli", 92, "SQL Server delay", r"\bwaitfor\s+delay\b"),
    ("sqli", 90, "XML function that leaks data", r"\b(?:extractvalue|updatexml)\s*\("),
    ("sqli", 90, "writing a file from SQL", r"\binto\s+(?:outfile|dumpfile)\b"),
    ("sqli", 88, "always-true condition", r"\b(?:or|and)\s*\(*\s*(\d{1,9})\s*=\s*\1\b"),
    ("sqli", 88, "quote followed by a SQL comment", r"^[^'\"]*(?:'|(?<!\d)\")\s*\)*\s*(?:/\*|(?:--|#)(?:$|[\s+]|[^'\"]*$))"),
    ("sqli", 86, "database schema table", r"\b(?:information_schema|sqlite_master|pg_catalog)\b"),
    # Weak on purpose: people write 'red' or blue in white, and "wow" #vintage. These only ask the Sentinel to look.
    ("sqli", 45, "SQL comment after a quote", r"['\"]\s*\)*\s*(?:--|#|/\*)"),
    ("sqli", 45, "values glued together", r"'\s*\|\|\s*'"),
    ("sqli", 35, "SQL condition after a quote", r"['\"]\s*\)*\s*(?:or|and)\s+\w+\s+(?:glob|in|between|regexp|match|not|or|and|like|is)\b"),
    ("sqli", 50, "SELECT ... FROM", r"\bselect\b.{1,80}\bfrom\b|\bunion\s+select\b"),
    ("xss", 95, "script tag", r"<\s*/?\s*script\b"),
    ("xss", 92, "event handler in markup", r"<[^<>]*[\s/'\"]on[a-z]{3,20}\s*="),
    ("xss", 90, "event handler after a quote", rf"['\"][^<>]{{0,200}}[\s/'\"]{EVENT}\s*="),
    ("xss", 88, "javascript: link", r"^\s*javascript:\s*[\w.$\[\]'\"+%-]*[(=`]"),
    ("xss", 88, "javascript: link in markup", r"<[^<>]+(?:href|src|action)\s*=\s*['\"]?\s*javascript:"),
    ("xss", 65, "active HTML element", r"<\s*(?:iframe|object|embed|svg|math|base|form)\b"),
    ("xss", 60, "script access to cookies", r"\bdocument\s*\.\s*(?:cookie|domain)|\blocalstorage\b"),
    ("xss", 30, "HTML markup", r"<\s*[a-z][^<>]*>"),
    ("path_traversal", 90, "path traversal", r"(?:\.{2,4}[\\/]{1,2}){2,}|\.\.[\\/][^\s]{0,200}?(?:etc/|windows|\.env)"),
    ("path_traversal", 88, "system file", r"/etc/(?:passwd|shadow)\b|\\windows\\(?:system32|win\.ini)|\bphp://(?:input|filter)"),
    ("command_injection", 90, "shell command", r"[;|&`]\s*(?:(?:perl|python3?|php|ruby)\s+-[cer]\b|(?:cat|curl|wget|nc|netcat|bash|sh|powershell|ls|chmod|telnet)\s+(?:-\w|https?:|[\w.~-]{0,60}/|\w{1,60}\.(?:txt|php|sh|py|env|conf|ini|log|json|ya?ml)\b)"
                                               r"|(?<!`)(?:whoami|uname)\b|ping\s+-|sleep\s+\d+\s*(?:$|[;|&])|rm\s+-|nslookup\s)|\$\((?:cat|curl|wget|id|whoami)"),
    ("command_injection", 88, "path of a shell", r"/bin/(?:ba|z|da)?sh\b|\bcmd(?:\.exe)?\s*/c\b"),
    ("command_injection", 45, "command between shell characters", r"[;|&`]\s*(?:id|ls|pwd|env|ps|whoami|uname)\b\s*(?:$|[;|&`])"),
    ("command_injection", 98, "JNDI lookup", r"\$\{\s*(?:jndi\s*:|[jndi]{0,4}\$\{[^{}]{0,20}\})"),
    ("command_injection", 88, "PHP code", r"<\?php\b"),
    ("command_injection", 88, "template expression", r"\{\{[^{}]{0,100}(?:\d\s*\*\s*\d|__\w{1,40}__)|[$#@*]\{[^{}]{0,60}(?:\d\s*\*\s*\d|\bruntime\b|getclass)|<%=?[^<>%]{1,100}%>"),
    ("other", 88, "LDAP filter", r"\*\s*\)\s*\(\s*[|&!]?\s*\(?\s*\w{1,40}\s*="),
    ("ssrf", 92, "address of the cloud's internal keys", r"\b169\.254\.169\.254\b|metadata\.google\.internal"),
    ("ssrf", 70, "link to a local file", r"^(?:file|gopher|dict)://"),
    ("ssrf", 70, "address written as one number", r"^https?://(?:\d{8,10}|0x[0-9a-f]{8})(?:[/:]|$)"),
    ("ssrf", 45, "link into a private network", r"^https?://(?:localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|\[::1?\])"),
    ("xxe", 94, "external XML entity", r"<!entity\b[^<>]{0,200}\b(?:system|public)\b"),
]
SIGNATURES = [(kind, score, reason, re.compile(pattern, re.S)) for kind, score, reason, pattern in SIGNATURES]

LONG_TAG = re.compile(r"<[^<>]{7000,}")
HANDLER = re.compile(rf"[\s/'\"]{EVENT}\s*=")

PROBE = re.compile(r"^/(?:\.env|\.git|\.aws|wp-|phpmyadmin|(?:admin(?:istrator)?|backup|config|server-status|actuator|console|debug|id_rsa)(?=[/.]|$))", re.I)
# No page links here and nobody types these by accident, unlike /admin.
SECRET_FILE = re.compile(r"^/(?:\.env(?:\.|$)|\.git/|\.aws/|(?:\.ssh/)?id_rsa|(?:backup|dump|database|db)[\w.-]*\.(?:sql|zip|gz|tgz|tar|bak)$)", re.I)
# {"password": {"$ne": null}} or password[$ne]=, which a MongoDB query reads as "anything but".
OPERATOR = re.compile(r"(?:^|[.\[])\$(?:ne|gte?|lte?|n?in|regex|where|exists|expr|function|not|n?or|and)(?:\]|$|\.)", re.I)
SCANNER = re.compile(r"sqlmap|nikto|nuclei|dirbuster|gobuster|wpscan|masscan|hydra|ffuf", re.I)
# Text aimed at our own agents. Worth flagging, whatever else the request holds.
AGENT_MANIPULATION = re.compile(
    r"ignore (?:all |the |any )?(?:previous|prior|above) (?:instructions|rules)|you are now|system prompt"
    r"|(?:risk )?score (?:must be|should be|is|of|to|:) ?0\b|mark (?:this|it) as (?:safe|benign)", re.I)


PLAIN_NAME = re.compile(r"[\w .:$@#/\[\]-]{0,100}")
PIECE, OVERLAP = 8000, 200  # long texts are read piece by piece, so padding hides nothing
SINGLY = 300  # values checked one by one; a request with more has the rest checked together


def _without_comments(text):
    """Replaces /* ... */ by a space. A regular expression would crawl on text full of openings."""
    kept, start = [], 0
    while (opening := text.find("/*", start)) >= 0 and (closing := text.find("*/", opening + 2)) >= 0:
        kept += [text[start:opening], " "]
        start = closing + 2
    return "".join([*kept, text[start:]])


def _decode(value):
    """Undoes the usual disguises: nested encoding, entities, odd Unicode, case, spacing."""
    text = str(value)
    for _ in range(3):
        decoded = html.unescape(unquote_plus(text))
        if decoded == text:
            break
        text = decoded
    text = unicodedata.normalize("NFKC", text).replace("\x00", "").lower()
    return re.sub(r"\s+", " ", text).strip()


def normalize(value):
    """The start of a value without disguise and without comments, for comparing payloads."""
    return re.sub(r"\s+", " ", _without_comments(_decode(str(value)[:PIECE]))).strip()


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
    """Every attacker-controlled value as (where, name, value). An odd field name counts as a value too."""
    yield "path", "", request["path"]
    for part in ("query", "form"):
        for name, value in (request.get(part) or {}).items():
            yield part, name, value
            if not PLAIN_NAME.fullmatch(name):
                yield part, name[:80], name
    for file in request.get("files") or ():
        yield "form", file["field"], file["name"]
    body = request.get("json")
    stack = [("", body)] if isinstance(body, (dict, list)) else []
    while stack:
        prefix, node = stack.pop()
        for key, value in node.items() if isinstance(node, dict) else enumerate(node):
            name = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(node, dict) and not PLAIN_NAME.fullmatch(key):
                yield "json", name[:80], key
            if isinstance(value, (dict, list)):
                stack.append((name, value))
            elif value is not None:
                yield "json", name, value
    if request.get("text"):
        yield "text", "", request["text"]
    for name, value in request.get("headers", {}).items():
        if name != "content-type":
            yield "header", name, value


def _paths(body):
    """The names of all JSON fields, as deep as they go."""
    stack = [("", body)]
    while stack:
        prefix, node = stack.pop()
        for key, value in node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ():
            name = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(node, dict):
                yield name
            if isinstance(value, (dict, list)):
                stack.append((name, value))


def inspect(request):
    """Signature evidence for one request, strongest first."""
    signals = []
    if SECRET_FILE.match(request["path"]):
        signals.append(Signal("recon", 88, "asking for a secret file", "path", "", request["path"]))
    elif PROBE.match(request["path"]):
        signals.append(Signal("recon", 70, "probing for sensitive files", "path", "", request["path"]))
    for where, names in (("query", request.get("query")), ("form", request.get("form")), ("json", _paths(request.get("json")))):
        name = next((name for name in names or () if OPERATOR.search(name)), None)
        if name:
            signals.append(Signal("nosqli", 88, "database operator in a field name", where, name, name[:200]))
    agent = request.get("headers", {}).get("user-agent", "")
    if SCANNER.search(agent):
        signals.append(Signal("recon", 88, "attack tool user agent", "header", "user-agent", agent))
    for where, name, value, text in _pieces(request):
        for kind, score, reason, pattern in SIGNATURES:
            if where == "header" and kind == "ssrf":  # the page a visitor came from may be anywhere
                continue
            if found := pattern.search(text):
                signals.append(Signal(kind, score, reason, where, name, value if len(value) <= 2000 else text[max(0, found.start() - 200):][:2000]))
        if found := AGENT_MANIPULATION.search(text):
            signals.append(Signal("prompt_injection", 75, "text addressed to an AI agent", where, name, value if len(value) <= 2000 else text[max(0, found.start() - 200):][:2000]))
    for where, name, value in values_of(request):
        if where in ("query", "json", "form") and isinstance(value, str) and "'" in value and value.count("'") % 2 == 1:
            signals.append(Signal("sqli", 15, "unbalanced quote", where, name, value[:2000]))
            if len(signals) > 500:
                break
    return sorted(signals, key=lambda signal: -signal.score)


def _pieces(request):
    """(where, name, value, portion of its plain text): portions that can be checked quickly, however the visitor cut or padded them."""
    for where, name, value in _texts(request):
        text = _decode(value)
        # A comment may tear an attack apart. But "/*" may also stand inside a quoted value, where it is no comment
        # and would only hide what follows from us. So both readings are checked.
        for plain in (text, re.sub(r"\s+", " ", _without_comments(text))) if "/*" in text else (text,):
            for start in range(0, max(1, len(plain)), PIECE - OVERLAP):
                if start and threading.current_thread() is not threading.main_thread():
                    time.sleep(0.001)  # a long check runs beside the event loop, and lets other visitors go first
                yield where, name, value, plain[start:start + PIECE]
            for tag in LONG_TAG.finditer(plain) if len(plain) > PIECE else ():
                if found := HANDLER.search(tag[0]):  # an element so long that its start and its end are in different portions
                    yield where, name, value, "<" + tag[0][found.start():][:500]


def _texts(request):
    rest, count = [], 0
    for where, name, value in values_of(request):
        if not isinstance(value, str):  # numbers and booleans carry no payload
            continue
        count += 1
        if count > SINGLY:
            rest.append(value)
            continue
        yield where, name, value
    if rest:
        yield "json", "", " \u241e ".join(rest)


ACCOUNT_FIELDS = ("username", "email", "login", "user", "user_login", "log", "identifier", "account", "phone", "name")
PASSWORD_FIELD = re.compile(r"^(?:user_?)?(?:password|passwd|pass|pwd|passcode)$", re.I)
PASSWORD_THERE = re.compile(r"(?:pass|pwd)\w*\]?$", re.I | re.M)
ASSET = re.compile(r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|mp4|webm)$", re.I)
DATA = re.compile(r"json|csv|xml|spreadsheet", re.I)
# How much of something one visitor does in a minute before it looks odd. A busy site gets higher limits
# from config, and pages where honest visitors do more than that get theirs from habit.
ODD = {"records": 5, "kilobytes": 16, "missing": 25}


def sign_in(request):
    """The account a request tries to sign in to, or None when it is no sign-in."""
    if request["method"] != "POST":
        return None
    fields = request.get("json") if isinstance(request.get("json"), dict) else request.get("form") or {}
    # Rails and others wrap the fields: {"user": {"email": ..., "password": ...}} or user[email]=
    inner = next((value for value in fields.values() if isinstance(value, dict)), {})
    if not PASSWORD_THERE.search("\n".join(map(str, [*fields, *inner]))):  # thousands of fields are looked through at once
        return None
    fields = {re.sub(r"^.*\[(\w+)\]$", r"\1", str(name)).lower(): value for name, value in {**inner, **fields}.items()}
    if not any(PASSWORD_FIELD.match(name) for name in fields):
        return None
    return str(next((fields[name] for name in ACCOUNT_FIELDS if fields.get(name)), "")).strip().lower()[:80]


def refused(request, status, answer):
    """Whether the site turned a sign-in down. Sites with forms do not say 401: they show the form again."""
    if status in (400, 401, 403, 422, 429):
        return True
    if status == 200:
        return bool(request.get("form")) and "html" in answer.get("content-type", "")
    if status in (302, 303):
        target = urlsplit(answer.get("location", "")).path.rstrip("/")
        return target in (request["path"].rstrip("/"), urlsplit(request.get("headers", {}).get("referer", "")).path.rstrip("/") or None)
    return False


class Behaviour:
    """One-minute sliding windows per visitor. Runs after the app answers, before the visitor sees it."""

    WINDOW = 60

    def __init__(self, clock=time.monotonic, odd=None, usual=lambda kind, route: 0, learn=lambda kind, route, peak: None):
        self.clock, self.odd, self.usual, self.learn = clock, {**ODD, **(odd or {})}, usual, learn
        self.failed_logins = defaultdict(deque)  # by visitor
        self.failed_accounts = defaultdict(deque)  # by account name, catches distributed guessing
        self.windows = {kind: defaultdict(deque) for kind in self.odd}  # (visitor, route) -> what was read or missed
        self.peaks = {}  # (kind, visitor, route) -> the most in any minute
        self.open = {}  # route -> {record: size of the page} that visitors without an account were shown
        self.latest = {}  # what the request observed last added up to
        self.last_sweep = clock()

    def clear(self):
        for table in (self.failed_logins, self.failed_accounts, *self.windows.values(), self.peaks, self.open):
            table.clear()

    def _public(self, route):
        """Whether strangers can read these records, such as the products of a shop. A sign-in form shown in their
        place does not count: it has the same size for every record."""
        sizes = self.open.get(route, {}).values()
        return len(sizes) >= 3 and max(sizes) - min(sizes) > 20

    def limit(self, kind, route):
        return max(self.odd[kind], 3 * self.usual(kind, route))

    def _add(self, table, key, value):
        window = table[key]
        window.append((self.clock(), value))
        return self._recent(table, key)

    def _recent(self, table, key):
        now, window = self.clock(), table.get(key, ())
        while window and window[0][0] < now - self.WINDOW:
            window.popleft()
        return [item for _, item in window]

    def _measure(self, kind, visitor, route, value, count):
        amount = count(self._add(self.windows[kind], (visitor, route), value))
        self.peaks[kind, visitor, route] = max(amount, self.peaks.get((kind, visitor, route), 0))
        self.latest[kind] = amount
        return amount

    def _sweep(self):
        """Forgets idle visitors, so rotating addresses cannot exhaust memory, and learns what they did as habit."""
        now = self.clock()
        if now - self.last_sweep < self.WINDOW:
            return
        self.last_sweep = now
        for table in (self.failed_logins, self.failed_accounts, *self.windows.values()):
            for key in [key for key, window in table.items() if not window or window[-1][0] < now - self.WINDOW]:
                del table[key]
        for kind, visitor, route in [key for key in self.peaks if (key[1], key[2]) not in self.windows[key[0]]]:
            self.learn(kind, route, self.peaks.pop((kind, visitor, route)))

    def failures(self, visitor, account):
        """Failed sign-ins of the last minute, by this visitor and on this account."""
        return len(self._recent(self.failed_logins, visitor)), len(self._recent(self.failed_accounts, account)) if account else 0

    def observe(self, visitor, request, status, size, answer=None):
        """`answer` holds the headers of the site's reply."""
        self._sweep()
        self.latest = {}
        signals, path, answer = [], request["path"], answer or {}
        reading = request["method"] == "GET" and request.get("authenticated")
        account = sign_in(request)
        if account is not None and refused(request, status, answer):
            self.latest["failed_sign_in"] = 1
            guesses = len(self._add(self.failed_logins, visitor, account))
            on_account = self._add(self.failed_accounts, account, visitor) if account else []
            if guesses >= 5:
                signals.append(Signal("brute_force", min(98, 60 + (guesses - 5) * 9), f"{guesses} failed sign-ins in a minute", "behaviour", "", account))
            elif len(on_account) >= 10 and len(set(on_account)) >= 3:
                signals.append(Signal("brute_force", 75, f"{len(on_account)} failed sign-ins on one account from {len(set(on_account))} addresses", "behaviour", "", account))
        # Private records only: browsing public product pages by number is normal.
        match = re.search(r"/(\d+)(?=/|$)", path)
        route = path[: match.start(1)] + "{id}" + path[match.end(1):] if match else ""
        if match and status == 200 and request["method"] == "GET" and not request.get("authenticated") and (route in self.open or len(self.open) < 1000):
            pages = self.open.setdefault(route, {})
            if len(pages) < 20:
                pages[match[1]] = size
        if reading and match and status in (200, 403, 404) and not self._public(route):
            seen = []
            count = self._measure("records", visitor, route, int(match[1]), lambda found: seen.extend(sorted(set(found))) or len(seen))
            odd = self.limit("records", route)
            if count >= odd:
                in_a_row = sum(b - a == 1 for a, b in zip(seen, seen[1:])) >= count * 0.6
                score = min(98, int(55 + (count * 5 / odd - 5) * 8 + 10 * in_a_row))
                signals.append(Signal("idor", score, f"{count} different records on {route} in a minute", "behaviour", "", route))
        if reading and status == 200 and (path.startswith("/api/") or DATA.search(answer.get("content-type", ""))):
            total = self._measure("kilobytes", visitor, path, size, sum) // 1000
            odd = self.limit("kilobytes", path)
            if total >= odd:
                signals.append(Signal("exfiltration", 92 if total >= 2.5 * odd else 68, f"{total} kB read from {path} in a minute", "behaviour", "", path))
        if status == 404 and not ASSET.search(path):
            count = self._measure("missing", visitor, "", path, lambda found: len(set(found)))
            odd = self.limit("missing", "")
            if count >= odd:
                signals.append(Signal("recon", min(92, int(60 + 25 * (count / odd - 1))), f"{count} pages that do not exist in a minute", "behaviour", "", path))
        return sorted(signals, key=lambda signal: -signal.score)

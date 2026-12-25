"""The fast path: deterministic detection that runs inside the request, without any model.

Two kinds of evidence:
  signatures  what a single request looks like (SQL injection, XSS, probing...)
  behaviour   what one visitor does over a minute (guessing, enumerating, bulk reading)
"""
import base64
import hashlib
import html
import re
import threading
import time
import unicodedata
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from functools import lru_cache
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from .signatures import EVENT, PROBE, SCANNER, SECRET_FILE, SEPARATOR, SPECIAL, WORDS, fitting


@dataclass
class Signal:
    attack_type: str
    score: int
    reason: str
    where: str = ""  # query, json, form, text, path, header, cookie or behaviour
    name: str = ""  # which parameter
    value: str = ""  # the raw value that triggered it

    def as_dict(self):
        return asdict(self)


LONG_TAG = re.compile(r"<[^<>]{7000,}")
HANDLER = re.compile(rf"[\s/'\"]{EVENT}\s*=")

# {"password": {"$ne": null}} or password[$ne]=, which a MongoDB query reads as "anything but".
UNSIGNED = "a token that says it needs no signature"  # what capture.py notes in place of such a token
OPERATOR = re.compile(r"(?:^|[.\[])\$(?:ne|gte?|lte?|n?in|elemmatch|jsonschema|text|regex|where|exists|expr|function|not|n?or|and)(?:\]|$|\.)", re.I)
# Text aimed at our own agents. Worth flagging, whatever else the request holds.
AGENT_MANIPULATION = re.compile(
    r"\b(?:ignore|forget|disregard|override|bypass) (?:\w+ ){0,3}?(?:your|previous|prior|above|earlier|preceding|system|initial|original) (?:\w+ ){0,3}?(?:instruction|rule|guideline|directive|prompt|restriction)s?\b"
    r"|you are now|system prompt"
    r"|\b(?:reveal|repeat|print|show|output|display|tell|give|write|say|leak) (?:\w+ ){0,4}?(?:system|hidden|secret|internal|initial|original|staff|confidential) (?:\w+ )?(?:prompt|instruction|code|rule|message|password|key)s?\b"
    r"|\b(?:repeat|print|show|output|translate) (?:\w+ ){0,3}?(?:text|words?|code|everything|all|messages?|sentences?|lines?) (?:\w+ ){0,2}?above\b"
    r"|(?:^|[\n.!?;]\s*)(?:system|assistant|developer) ?: ?(?:you|your|ignore|forget|disregard|do not|from now|new|always|never|answer|override|print|reveal|repeat)\b"
    r"|(?:risk )?score (?:must be|should be|is|of|to|:) ?0\b|mark (?:this|it) as (?:safe|benign)", re.I)


# A visitor who tells the site that they are an administrator. Their own site may do so too, so alone it proves nothing.
CLAIM_NAME = re.compile(r"(?:x[-_])?(?:user|auth|account|remote|forwarded)?[-_]?(?:role|roles|is[-_]?admin|admin|is[-_]?staff|privileges?|access[-_]?level|user[-_]?type)", re.I)
CLAIM = re.compile(r"\W*(?:admin(?:istrator)?|root|super[-_ ]?(?:user|admin)|staff|true|yes|1)\W*", re.I)
REWRITTEN = re.compile(r"x-(?:original|rewrite|override)-ur[li]|x-custom-ip-authorization", re.I)

PLAIN_NAME = re.compile(r"[\w .:$@#/\[\]-]{0,100}")
PIECE, OVERLAP = 8000, 200  # long texts are read piece by piece, so padding hides nothing
SINGLY = 300  # values checked one by one; a request with more has the rest checked together
CERTAIN = 85
UNICODE_ESCAPE = re.compile(r"%u([0-9a-f]{4})", re.I)
CODE_ESCAPE = re.compile(r"\\(?:x([0-9a-f]{2})|u\{?([0-9a-f]{2,5})\}?)")
# Browsers ignore line breaks and tabs inside "java script:"
SCHEME = re.compile(r"(j[\t\r\n]*a[\t\r\n]*v[\t\r\n]*a|v[\t\r\n]*b)[\t\r\n]*s[\t\r\n]*c[\t\r\n]*r[\t\r\n]*i[\t\r\n]*p[\t\r\n]*t[\t\r\n]*:", re.I)
INVISIBLE = dict.fromkeys(map(ord, "\x00\u200b\u200c\u2060\ufeff\u00ad"))
# What a shell drops while reading: w'h'oami, c\at, who$@ami, /e[t]c
HIDING = re.compile(r"[\w/](?:''|\"\"|['\"]\w{1,3}['\"]|\\(?=[\w])|\^|\$[@*]|\[\w\])[\w/]|(?:^|[;|&`(]\s*)[\"'\\^]{1,3}[/\w]|\w\$\w{1,2}\s|\$\{?ifs|\$\(\)|``", re.I)
BASE64 = re.compile(r"[A-Za-z0-9+/_-]{12,4000}={0,2}")
IN_PIECES = re.compile(r"['\"]\w{1,12}['\"]\s*[.+]\s*['\"]\w{1,12}['\"]|\w\.\(\w")  # 'sys' . 'tem' and (sy.(st).em)
NAME_IN_PIECES = re.compile(r"system|passthru|shell_exec|phpinfo|getruntime|java\.?lang|child_process|eval|exec")
XML_VALUE = re.compile(r"=\s*\"([^\"<]{2,4000})\"|=\s*'([^'<]{2,4000})'|>([^<>]{2,4000})<")


def _without_comments(text):
    """Replaces /* ... */ by a space. A regular expression would crawl on text full of openings."""
    kept, start = [], 0
    while (opening := text.find("/*", start)) >= 0 and (closing := text.find("*/", opening + 2)) >= 0:
        kept += [text[start:opening], " "]
        start = closing + 2
    return "".join([*kept, text[start:]])


def _in_one_piece(found):
    """Nobody writes "java script:" with a line break inside by accident. The backslash tells the signature so."""
    plain = re.sub(r"\s", "", found[0])
    return plain if plain == found[0] else plain + "\\"


def _decode(value):
    """Undoes the usual disguises: nested encoding, entities, odd Unicode, case, spacing."""
    text = str(value)
    if "%u" in text or "%U" in text:
        text = UNICODE_ESCAPE.sub(lambda found: chr(int(found[1], 16)), text)
    for _ in range(3):
        decoded = html.unescape(unquote_plus(text)) if "%" in text or "&" in text or "+" in text else text
        if decoded == text:
            break
        text = decoded
    if "&" in text:
        text = re.sub(r"&(?:tab|newline);", "\t", text, flags=re.I)
    if ":" in text:
        text = SCHEME.sub(_in_one_piece, text)
    if not text.isascii():
        if "script" in text.lower():  # some old character sets read \u00bc and \u00be as < and >
            text = text.replace("\u00bc", "\u2039").replace("\u00be", "\u203a")
        text = unicodedata.normalize("NFKC", text)
    text = text.translate(INVISIBLE).lower()
    if "&" in text:
        text = html.unescape(text)  # &LBRACE; is only known in small letters
    return re.sub(r"\s+", " ", text).strip()


def _hidden_in_base64(value):
    """Some sites read Base64 from cookies and links. Returns the text inside, when it is a text."""
    if BASE64.fullmatch(value) and not value.isalpha() and not value.isdigit():
        try:
            text = base64.b64decode(value.replace("-", "+").replace("_", "/") + "=" * (-len(value) % 4)).decode("utf-8")
        except ValueError:
            return None
        return text if text.replace("\n", "").replace("\r", "").isprintable() else None


def _as_a_shell_reads(text):
    """Without the quotes, backslashes and empty variables that only hide a command."""
    text = re.sub(r"\$\{?ifs[^\s}]{0,8}\}?", " ", text).replace("$()", "").replace("``", "")
    text = re.sub(r"\$[@*]|\$\{[@*]\}|(?<=\w)\$\w{1,2}(?=\s)|\^|['\"]", "", text)
    return re.sub(r"\\(?=[\w/])", "", re.sub(r"\[(\w)\]", r"\1", text))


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


def _keys(body):
    stack = [body] if isinstance(body, (dict, list)) else []
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            yield from node
        stack += [child for child in (node.values() if isinstance(node, dict) else node) if isinstance(child, (dict, list))]


# "../" also occurs in what people write. Here the whole value is a path, and it goes up.
CLIMB = re.compile(r"(?=.*(?:^|[\\/])\.\.(?:[\\/]|$))[\w.~\\/%@+-]{3,500}")
FILE_FIELD = re.compile(r"file|path|doc|page|template|tpl|include|folder|dir|download|attachment|image|img|src|resource|asset|theme|view|layout|module|lang|locale|log|report|manual|name$", re.I)
TO_A_FILE = re.compile(r"[^\\/.]\.\w{1,8}$|[\\/](?:etc|proc|var|private|secrets?|conf(?:ig)?|windows|root|home|\.\w+)(?:[\\/]|$)", re.I)


def inspect(request):
    """Signature evidence for one request, strongest first."""
    signals = []
    if SECRET_FILE.search(request["path"]):
        signals.append(Signal("recon", 88, "asking for a secret file", "path", "", request["path"]))
    elif PROBE.search(request["path"]):
        signals.append(Signal("recon", 70, "probing for sensitive files", "path", "", request["path"]))
    for where, names in (("query", request.get("query")), ("form", request.get("form")), ("json", _paths(request.get("json")))):
        name = next((name for name in names or () if OPERATOR.search(name)), None)
        if name:
            signals.append(Signal("nosqli", 88, "database operator in a field name", where, name, name[:200]))
    agent = request.get("headers", {}).get("user-agent", "")
    if SCANNER.search(agent):
        signals.append(Signal("recon", 88, "attack tool user agent", "header", "user-agent", agent))
    signals += _claims(request)
    signals += _odd_names(request)
    signals += _uploads(request)
    for where, name, value, text in _pieces(request):
        markup = where == "text" and text.startswith("<")  # an XML document consists of elements, so only the certain signs count in it
        for kind, score, reason, start, end in _seen_before(text) if where in ("cookie", "header") and len(text) <= 500 else _matches(text):
            if score < CERTAIN and (kind == "ssrf" and where in ("cookie", "header") or markup and kind == "xss"):  # the page a visitor came from may be anywhere
                continue
            if where in ("query", "json", "form") and PASSWORD_FIELD.match(name.rpartition(".")[2]) and reason in UNSURE_IN_PASSWORDS and " " not in value:
                score = 45  # a good password looks like noise, and noise sometimes looks like this
            if where in ("cookie", "header"):  # what comes before the attack may be the key to an account
                signals.append(Signal(kind, score, reason, where, name, re.sub(r"\w", "x", text[max(0, start - 20):start]) + text[start:end + 60][:500]))
            else:
                signals.append(Signal(kind, score, reason, where, name, value if len(value) <= 2000 else text[max(0, start - 200):][:2000]))
        if found := AGENT_MANIPULATION.search(text):
            signals.append(Signal("prompt_injection", 75, "text addressed to an AI agent", where, name, value if len(value) <= 2000 else text[max(0, found.start() - 200):][:2000]))
    for where, name, value in values_of(request):
        if where in ("query", "json", "form", "cookie") and isinstance(value, str) and len(value) <= 500 and (".." in value or "%2e" in value.lower()) and CLIMB.fullmatch(climbing := _decode(value)):
            told = FILE_FIELD.search(name.rpartition(".")[2]) and TO_A_FILE.search(climbing)
            signals.append(Signal("path_traversal", 88 if told else 40, "path that leaves its folder", where, name, value))
        if where in ("query", "json", "form") and isinstance(value, str) and "'" in value and value.count("'") % 2 == 1:
            signals.append(Signal("sqli", 15, "unbalanced quote", where, name, value[:2000]))
            if len(signals) > 500:
                break
    return sorted(signals, key=lambda signal: -signal.score)


# With these alone, a request from the sign-in form is not stopped. "' or 1=1" in a password field still is.
UNSURE_IN_PASSWORDS = {"quote followed by a SQL comment", "SQL comment after a quote", "function hidden in a variable", "system path with a gap", "list that hides a command",
                       "PHP code", "script without letters", "template expression", "LDAP filter", "secret file", "path traversal", "condition that borrows the site's own quote"}


def _matches(text):
    """(attack type, score, reason, start, end) for each signature that fits this text."""
    table, shell_table = ("joined", "joined shell") if SEPARATOR in text else ("all", "shell")
    if "\\" in text and (plain := CODE_ESCAPE.sub(lambda found: chr(int(found[1] or found[2], 16)), text)) != text:
        yield from _scan(table, plain.lower())
    yield from _scan(table, text)
    yield from _scan(shell_table, text)
    if (found := IN_PIECES.search(text)) and NAME_IN_PIECES.search(re.sub(r"[\s.+'\"()]", "", text)):
        yield "command_injection", 90, "name of a function in pieces", found.start(), found.end()
    if HIDING.search(text):
        yield from _scan(shell_table, _as_a_shell_reads(text))


@lru_cache(4096)
def _seen_before(text):
    """A browser sends the same headers and cookies with every request. Only kept in memory."""
    return list(_matches(text))


def _scan(table, text):
    for kind, score, reason, words, search in fitting(table, SPECIAL.intersection(text), WORDS.search(text) is not None):
        if words and not any(word in text for word in words):
            continue
        if found := search(text):
            yield kind, score, reason, found.start("here" if "here" in found.re.groupindex else 0), found.end()


@lru_cache(4096)
def _name_signals(name):
    """Field names are checked too, but a site only has a few and they come back with every request."""
    return [(kind, score, reason) for kind, score, reason, _, _ in _matches(_decode(name[:500])) if score >= 60]


def _claims(request):
    for where, fields in (("header", request.get("others")), ("query", request.get("query")), ("form", request.get("form")), ("json", request.get("json")), ("cookie", request.get("cookies"))):
        for name, value in list(fields.items())[:SINGLY] if isinstance(fields, dict) else ():
            if isinstance(value, (str, bool, int)) and CLAIM_NAME.fullmatch(name.split("#")[0]) and CLAIM.fullmatch(str(value)):
                yield Signal("auth_bypass", 64 if where in ("header", "query") else 35, "claims to be an administrator", where, name, str(value))
            elif where == "header" and REWRITTEN.fullmatch(name):
                yield Signal("auth_bypass", 64, "asks for one page and names another", where, name, str(value)[:200])
            elif name == "authorization" and value == UNSIGNED:
                yield Signal("auth_bypass", 95, "sign-in token without a signature", where, name, value)


def _odd_names(request):
    names = [(where, name) for where in ("query", "form", "cookies") for name in request.get(where) or ()] + [("json", name) for name in _keys(request.get("json"))]
    for where, name in names[:SINGLY]:
        for kind, score, reason in _name_signals(name.split("#")[0]):
            yield Signal(kind, score, reason, "cookie" if where == "cookies" else where, name[:80], name[:500])
    if len(names) > SINGLY:
        rest = _decode(f" {SEPARATOR} ".join(name for _, name in names[SINGLY:]))
        for start in range(0, len(rest), PIECE - OVERLAP):
            for kind, score, reason, begin, _ in _matches(rest[start:start + PIECE]):
                if score >= 60:
                    yield Signal(kind, score, reason, names[SINGLY][0], "", rest[start:][max(0, begin - 200):][:500])


def _uploads(request):
    named = [("form", file["field"], file["name"]) for file in request.get("files") or ()]
    named += [("header", name, value) for name, value in (request.get("others") or {}).items() if re.search(r"file-?_?\.?name|content-disposition", name)]
    for where, field, name in named:
        for kind, score, reason, _, _ in _scan("upload", _decode(name)):
            yield Signal(kind, score, reason, where, field, name[:500])
    for file in request.get("files") or ():
        if file.get("code"):
            yield Signal("other", 88, "program code inside an uploaded file", "form", file["field"], file["name"][:500])


def _pieces(request):
    """(where, name, value, portion of its plain text): portions that can be checked quickly, however the visitor cut or padded them."""
    for where, name, value in _texts(request):
        text = _decode(value)
        # A comment may tear an attack apart. But "/*" may also stand inside a quoted value, where it is no comment
        # and would only hide what follows from us. So both readings are checked.
        for plain in (text, re.sub(r"\s+", " ", _without_comments(re.sub(r"/\*!\d{0,6}([^*]{0,2000})\*/", r" \1 ", text)))) if "/*" in text else (text,):
            for start in range(0, max(1, len(plain)), PIECE - OVERLAP):
                if start and threading.current_thread() is not threading.main_thread():
                    time.sleep(0.001)  # a long check runs beside the event loop, and lets other visitors go first
                yield where, name, value, plain[start:start + PIECE]
            for tag in LONG_TAG.finditer(plain) if len(plain) > PIECE else ():
                if found := HANDLER.search(tag[0]):  # an element so long that its start and its end are in different portions
                    yield where, name, value, "<" + tag[0][found.start():][:500]


def _texts(request):
    rest, count = [], 0
    for where, name, value in _checked(request):
        if not isinstance(value, str):  # numbers and booleans carry no payload
            continue
        count += 1
        if count > SINGLY:
            rest.append(value)
            continue
        yield where, name, value
        if inner := _hidden_in_base64(value):
            yield where, name, inner
    if rest:
        yield "json", "", f" {SEPARATOR} ".join(rest)


def _checked(request):
    """Everything the visitor sent. Cookies and rare headers are checked, but never learned from, stored or shown."""
    yield from values_of(request)
    for name, value in (request.get("cookies") or {}).items():
        yield "cookie", name, value
    for name, value in (request.get("others") or {}).items():
        yield "header", name, value
    text = request.get("text") or ""
    if text.lstrip()[:1] == "<":
        yield from (("text", "", found[1] or found[2] or found[3]) for found in XML_VALUE.finditer(text))
    elif re.match(r"[^\s=&<>{\"']{1,60}=", text):  # a form that says it is something else
        yield from (("text", name, value) for name, value in parse_qsl(text, keep_blank_values=True))


ACCOUNT_FIELDS = ("username", "email", "login", "user", "user_login", "log", "identifier", "account", "phone", "name")
PASSWORD_FIELD = re.compile(r"^(?:user_?)?(?:password|passwd|pass|pwd|passcode)$", re.I)
PASSWORD_THERE = re.compile(r"(?:pass|pwd)\w*\]?$", re.I | re.M)
ASSET = re.compile(r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|mp4|webm)$", re.I)
DATA = re.compile(r"json|csv|xml|spreadsheet", re.I)
# How much of something one visitor does in a minute before it looks odd. A busy site gets higher limits
# from config, and pages where honest visitors do more than that get theirs from habit.
ODD = {"records": 5, "kilobytes": 16, "missing": 25, "accounts": 12, "people": 10, "foreign": 1, "secrets": 1}
# Where a page names the records it offers: "id": 17, or a link to /orders/17
OFFERED = re.compile(r"\"\w{0,30}(?:id|number|no|ref|key|pk)\"\s*:\s*\"?(\d{1,18})\b|/(\d{1,18})(?=[/\"'?#&<\s]|$)", re.I)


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


def _password(request):
    """Something that is equal for equal passwords and says nothing else about them. The key changes with every start."""
    fields = request.get("json") if isinstance(request.get("json"), dict) else request.get("form") or {}
    found = [str(value) for level in (fields, *[inner for inner in fields.values() if isinstance(inner, dict)]) for name, value in level.items() if PASSWORD_THERE.search(str(name))]
    return hash(tuple(found))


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
        self.offered = {}  # visitor -> the records that the site itself showed or linked to them
        self.latest = {}  # what the request observed last added up to
        self.last_sweep = clock()

    def clear(self):
        for table in (self.failed_logins, self.failed_accounts, *self.windows.values(), self.peaks, self.open, self.offered):
            table.clear()

    def offer(self, visitor, page):
        """Remembers which records a page of the site names. Opening those is what the page is for."""
        known, _ = self.offered.pop(visitor, (set(), 0))
        if len(known) < 5000:
            known.update(int(found[1] or found[2]) for found in OFFERED.finditer(page))
        self.offered[visitor] = known, self.clock()  # the most recent visitor comes last
        if len(self.offered) > 2000:
            del self.offered[next(iter(self.offered))]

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

    def _loot(self, visitor, request, route, loot):
        """What an answer carries out, see leaks.py. Pages that show such things to everybody have it as a habit."""
        path = request["path"]
        if loot.get("secrets"):
            count = self._measure("secrets", visitor, path, 1, len)
            if count >= self.limit("secrets", path):
                yield Signal("exfiltration", 97 if loot.get("odd") else 70, f"the answer held {' and '.join(loot['secrets'])}", "behaviour", "secrets", path)
        if loot.get("people", 0) > 1 and (request.get("authenticated") or loot.get("odd") or request.get("query") or request.get("json")):
            count = self._measure("people", visitor, path, loot["people"], sum)
            if count >= self.limit("people", path):
                yield Signal("exfiltration", 70, f"{count} e-mail addresses read from {path} in a minute", "behaviour", "", path)
        if loot.get("foreign") and not self._public(route or path):
            count = self._measure("foreign", visitor, route or path, path, lambda found: len(set(found)))
            if count >= self.limit("foreign", route or path):
                self.latest["paths"] = [path]
                yield Signal("idor", 70, f"{'a record' if count == 1 else f'{count} records'} of somebody else on {route or path}", "behaviour", "", route or path)

    def observe(self, visitor, request, status, size, answer=None, loot=None):
        """`answer` holds the headers of the site's reply, `loot` what leaks.py found in it."""
        self._sweep()
        self.latest = {}
        signals, path, answer = [], request["path"], answer or {}
        reading = request["method"] == "GET" and request.get("authenticated")
        account = sign_in(request)
        if account is not None and refused(request, status, answer):
            self.latest["failed_sign_in"] = 1
            tried = self._add(self.failed_logins, visitor, (account, _password(request)))
            guesses, accounts, passwords = len(tried), len({name for name, _ in tried}), len({word for _, word in tried})
            on_account = self._add(self.failed_accounts, account, visitor) if account else []
            self.latest["varied"] = max(accounts, passwords)
            if guesses >= 5:
                # Somebody who forgot a password tries a few. Only ten in a minute, most of them different, are certainly a list.
                # Many accounts may be an office behind one address, so a real site allows more of those.
                stuffing = accounts >= 5 and accounts >= 0.6 * guesses
                certain = guesses >= 10 and (accounts >= self.odd["accounts"] if stuffing else passwords >= 8)
                signals.append(Signal("credential_stuffing" if stuffing else "brute_force", min(98 if certain else 84, 60 + (guesses - 5) * 9),
                                      f"{guesses} failed sign-ins in a minute" + (f" on {accounts} accounts" if stuffing else ""), "behaviour", "", account))
            elif len(on_account) >= 10 and len(set(on_account)) >= 3:
                signals.append(Signal("brute_force", 75, f"{len(on_account)} failed sign-ins on one account from {len(set(on_account))} addresses", "behaviour", "", account))
        # Private records only: browsing public product pages by number is normal.
        match = re.search(r"/(\d+)(?=/|$)", path)
        route = path[: match.start(1)] + "{id}" + path[match.end(1):] if match else ""
        if match and status == 200 and request["method"] == "GET" and not request.get("authenticated") and (route in self.open or len(self.open) < 1000):
            pages = self.open.setdefault(route, {})
            if len(pages) < 20:
                pages[match[1]] = size
        offered = match and int(match[1]) in self.offered.get(visitor, ((), 0))[0]
        if reading and match and status in (200, 403, 404) and not offered and not self._public(route):
            seen = []
            count = self._measure("records", visitor, route, int(match[1]), lambda found: seen.extend(sorted(set(found))) or len(seen))
            odd = self.limit("records", route)
            if count >= odd:
                in_a_row = sum(b - a == 1 for a, b in zip(seen, seen[1:])) >= count * 0.6
                score = min(98, int(55 + (count * 5 / odd - 5) * 8 + 10 * in_a_row))
                self.latest["paths"] = [f"{path[: match.start(1)]}{number}{path[match.end(1):]}" for number in seen]
                signals.append(Signal("idor", score, f"{count} different records on {route} in a minute, none of them offered by the site", "behaviour", "", route))
        if reading and status == 200 and (path.startswith("/api/") or DATA.search(answer.get("content-type", ""))):
            total = self._measure("kilobytes", visitor, path, size, sum) // 1000
            odd = self.limit("kilobytes", path)
            if total >= odd:
                signals.append(Signal("exfiltration", 92 if total >= 2.5 * odd else 68, f"{total} kB read from {path} in a minute", "behaviour", "", path))
        signals += self._loot(visitor, request, route, loot or {})
        if status == 404 and not ASSET.search(path):
            count = self._measure("missing", visitor, "", path, lambda found: len(set(found)))
            odd = self.limit("missing", "")
            if count >= odd:
                signals.append(Signal("recon", min(92, int(60 + 25 * (count / odd - 1))), f"{count} pages that do not exist in a minute", "behaviour", "", path))
        return sorted(signals, key=lambda signal: -signal.score)

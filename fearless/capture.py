"""Turns a raw HTTP request into what the checks read, and removes what must never be stored.

The body is recognised by its content, not by the type the visitor claims: a payload
does not get past the checks by calling itself a picture.
"""
import base64
import hashlib
import ipaddress
import json
import re
from urllib.parse import parse_qsl, urlsplit

from . import config
from .detect import UNSIGNED, Signal

STORED_HEADERS = ("user-agent", "referer", "content-type")
SECRET_WORDS = {"password", "passwd", "pass", "passphrase", "passcode", "pwd", "secret", "token", "otp", "cvv", "cvc", "iban", "ssn",
                "pin", "apikey", "credential", "credentials", "authorization", "jwt", "session", "sessionid"}
SESSION_COOKIE = re.compile(r"sess|^sid$|[._-]sid$|auth|token|jwt|remember", re.I)
# What browsers and proxies negotiate among themselves, and what only the site itself may read.
NOT_CHECKED = {"host", "connection", "content-length", "content-type", "cookie", "authorization", "accept", "accept-encoding", "accept-language", "accept-charset", "te", "upgrade",
               "transfer-encoding", "cache-control", "pragma", "keep-alive", "proxy-authorization", "proxy-connection", "dnt", "priority"}
# "<?=" alone turns up in large photos by chance, so readable text has to follow.
PROGRAM_CODE = re.compile(rb"<\?php\b|<\?=[ -~]{12}|<jsp:|<%@\s*page\b", re.I)
JAVA_OBJECT = b"\xac\xed\x00\x05"
NO_SESSION = re.compile(r"csrf|xsrf", re.I)
IDENTIFIER = re.compile(r"\d+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{16,}|(?=[^/]*\d)[\w-]{20,}", re.I)


def short_hash(value):
    return hashlib.sha256(value.encode()).hexdigest()[:12] if value else ""


def route_shape(path):
    """/orders/17/items and /orders/18/items are the same page of the site."""
    return "/".join("{id}" if IDENTIFIER.fullmatch(part) else part for part in path.split("/"))[:120]


# --- who is asking --------------------------------------------------------------------
def trusted(address):
    try:
        return any(ipaddress.ip_address(address) in network for network in config.TRUSTED_PROXIES)
    except ValueError:
        return False


def visitor_address(request):
    """The last address in the chain that is not one of our own proxies. Anything before it could be invented."""
    peer = request.client.host if request.client else "unknown"
    if not trusted(peer):
        return peer
    chain = [item.strip()[:45] for item in request.headers.get("x-forwarded-for", "").split(",") if item.strip()]
    return next((item for item in reversed(chain) if not trusted(item)), chain[0] if chain else peer)


def sent_from(request):
    """Whose idea a request was, as far as its browser tells: returns (kind, name of the other website).

    "elsewhere": another website made the browser send it, or a picture or frame in some page did. Whoever sits in front
                 of that browser knows nothing of it.
    "link":      a page was opened. The address may have been typed, or it was a link that somebody else prepared.
    "self":      a form, or a program without a browser.
    An attacker can pretend to be any of them. So this never decides whether a request is stopped, only whether its
    sender is locked out for it.
    """
    headers, reading = request.headers, request.method in ("GET", "HEAD")
    page = headers.get("origin", "") if headers.get("origin", "null") != "null" else headers.get("referer", "")
    try:
        host = (urlsplit(page).hostname or "")[:120]
        own = urlsplit("//" + headers.get("host", "")).hostname or ""
    except ValueError:
        host = own = ""
    site = headers.get("sec-fetch-site", "").lower()
    if site in ("cross-site", "same-site") or not site and host and host != own:
        return "elsewhere", host if host != own else ""
    if not site or not reading:
        return "self", ""
    return ("link", "") if headers.get("sec-fetch-dest", "document").lower() in ("document", "empty") else ("elsewhere", "")


def unknown_proxy(request):
    """A proxy of ours that nobody told us about. All visitors behind it look like one, and could be locked out together."""
    try:
        peer = ipaddress.ip_address(request.client.host)
    except (AttributeError, ValueError):
        return False
    return "x-forwarded-for" in request.headers and peer.is_private and not trusted(str(peer))


def tracked_address(address):
    """One IPv6 customer owns a whole /64 and can change address with every request."""
    try:
        if ipaddress.ip_address(address).version == 6:
            return str(ipaddress.ip_network((address, 64), strict=False))
    except ValueError:
        pass
    return address


def browser_fingerprint(request):
    names = [name for name in request.headers.keys() if name in ("accept", "accept-language", "user-agent", "sec-ch-ua", "dnt")]
    return short_hash("|".join(f"{name}={request.headers[name]}" for name in names))


def session_token(request):
    """What identifies a sign-in: a bearer token or the site's session cookies."""
    bearer = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
    if bearer:
        return bearer
    wanted = config.SESSION_COOKIES
    return "&".join(sorted(f"{name}={value}" for name, value in request.cookies.items() if value and (
        name in wanted if wanted else SESSION_COOKIE.search(name) and not NO_SESSION.search(name))))


# --- what is asked --------------------------------------------------------------------
def _pairs(items):
    """Keeps hidden duplicates visible: ?q=ok&q=<payload>"""
    found = {}
    for name, value in items:
        if name in found:
            found[f"{name}#{len(found)}"] = found[name]
        found[name] = value
    return found


def _multipart(body, boundary):
    """The fields of a form with files. Of a file only its name, type and size are kept."""
    fields, files = [], []
    for part in body.split(b"--" + boundary.encode())[1:]:
        if part.strip() in (b"", b"--"):
            continue
        head, gap, content = (re.split(rb"(\r?\n\r?\n)", part, maxsplit=1) + [b"", b""])[:3]
        disposition = head.decode("utf-8", errors="replace")
        name = re.search(r'\bname="?([^";\r\n]*)', disposition)
        if not gap or not name:  # the site may understand what we do not, so it is checked as it is
            fields.append(("", part.decode("utf-8", errors="replace")))
            continue
        filename = re.search(r'\bfilename\*?=(?:"([^"\r\n]*)|([^\r\n;]*))', disposition)
        content = content.removesuffix(b"\n").removesuffix(b"\r")
        if filename:
            kind = re.search(r"content-type:\s*([^\r\n]+)", disposition, re.I)
            files.append({"field": name[1], "name": filename[1] or filename[2] or "", "type": kind[1] if kind else "", "size": len(content),
                          **({"code": True} if PROGRAM_CODE.search(content) else {})})
        else:
            fields.append((name[1], content.decode("utf-8", errors="replace")))
    return fields, files


def _nested(node, most=64):
    """Whether JSON is nested deeper than any honest request. Nothing after this has to fear endless nesting."""
    level = [node]
    for _ in range(most):
        level = [child for item in level if isinstance(item, (dict, list)) for child in (item.values() if isinstance(item, dict) else item)]
        if not level:
            return False
    return True


def _read_body(body, content_type):
    if body.startswith(JAVA_OBJECT):
        return {"text": "aced0005"}
    boundary = re.search(r'multipart/form-data.*boundary="?([^";\s]+)', content_type, re.I | re.S)
    if boundary:
        fields, files = _multipart(body, boundary[1])
        return {"form": _pairs(fields), **({"files": files} if files else {})}
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return {"text": body.decode("latin-1")} if re.search(r"json|text|xml|form", content_type) else {"binary": len(body)}
    if text.lstrip()[:1] in ("{", "["):
        try:
            found = json.loads(text)
            if not _nested(found):
                return {"json": found}
        except (ValueError, RecursionError):
            pass
        # Broken or absurdly deep. The site's own parser may still make sense of it, so its escapes are undone for the checks.
        return {"text": re.sub(r"\\u([0-9a-fA-F]{4})", lambda match: chr(int(match[1], 16)), text).replace("\\/", "/")}
    if "urlencoded" in content_type.lower():
        return {"form": _pairs(parse_qsl(text, keep_blank_values=True, max_num_fields=None))}
    return {"text": text}


def _text(value):
    """Headers arrive as single bytes. Most of what is not plain English in them is UTF-8."""
    try:
        return value if value.isascii() else value.encode("latin-1").decode("utf-8")
    except UnicodeError:
        return value


def _cookies(header):
    pairs = (part.partition("=") for part in _text(header).split(";"))
    return _pairs((name.strip(), value.strip().strip('"')) for name, _, value in pairs if name.strip())


def _unsigned(token):
    """Whether a sign-in token asks to be believed without a signature. A site that does so lets everybody in."""
    head, dot, rest = token.partition(".")
    if not dot or "." not in rest or not head.startswith("ey") or len(head) > 2000:
        return False
    try:
        return str(json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4))).get("alg", "")).lower() == "none"
    except (ValueError, AttributeError):
        return False


def capture(request, body, token):
    """Cookies and rare headers ("others") are only for the checks. redact() takes them out again."""
    captured = {
        "method": request.method, "path": request.url.path, "query": _pairs(request.query_params.multi_items()), "authenticated": bool(token),
        "headers": {name: value[:500] for name, value in request.headers.items() if name in STORED_HEADERS},
        "cookies": _cookies(request.headers.get("cookie", "")),
        "others": {name: _text(value) for name, value in request.headers.items() if name not in STORED_HEADERS and (name not in NOT_CHECKED or "${" in value)},
    }
    if any(map(_unsigned, [token, *captured["cookies"].values()])):
        captured["others"]["authorization"] = UNSIGNED
    if body:
        captured |= _read_body(body, request.headers.get("content-type", ""))
    return captured


# --- what may be kept -----------------------------------------------------------------
def is_secret(name):
    """Whether a field holds a password, a token or a card number, going by its name."""
    words = re.sub(r"([a-z])([A-Z])", r"\1 \2", str(name)).lower()
    words = [word.rstrip("0123456789") for word in re.split(r"[^a-z0-9]+", words)]
    return not SECRET_WORDS.isdisjoint(words) or re.search(r"cardnumber|ccnumber|cardno|apikey|accesskey|privatekey", "".join(words)) is not None


def mask(value):
    """Hides the letters and keeps the punctuation, which is all the agents need to judge a weak signal."""
    return re.sub(r"\w", "x", str(value))[:200]


KEPT_TEXT, KEPT_VALUES = 8000, 500  # of one request, for the incident, the console and the agents


def redact(captured, signals):
    """Returns the request and its signals as they may be stored, shown and given to a model.

    Secrets never get that far, unless the field itself carries an attack that is certain. Of an endless request
    only the start and the evidence are kept."""
    proof = {signal.name for signal in signals if signal.score >= config.TRAP_AT}
    evidence = {signal.name: signal.value for signal in reversed(signals) if signal.where in ("query", "form", "json")}
    trail = {".".join(parts[:length]) for name in evidence if name for parts in [name.split(".")] for length in range(1, len(parts) + 1)}
    room = [KEPT_VALUES]

    def clean(node, prefix=""):
        named = isinstance(node, dict)
        kept = {}
        for key, value in node.items() if named else enumerate(node):
            name = f"{prefix}.{key}" if prefix else str(key)
            if room[0] > 0 or name in trail:
                room[0] -= 1
                kept[key[:200] if named else key] = hide(key if named else "", value, name)
        return kept if named else list(kept.values())

    def hide(key, value, name):
        if is_secret(key) and value not in (None, "") and not any(item == name or item.startswith(name + ".") for item in proof):
            return "[redacted]"
        if isinstance(value, str) and len(value) > KEPT_TEXT:
            return evidence.get(name) or f"{value[:1000]} [{len(value)} characters]"
        return clean(value, name) if isinstance(value, (dict, list)) else value

    stored = {**{key: value for key, value in captured.items() if key not in ("cookies", "others")}, **{part: clean(captured[part]) for part in ("query", "form", "json") if isinstance(captured.get(part), (dict, list))}}
    stored["headers"] = {name: value.split("?")[0] if name == "referer" else value for name, value in captured["headers"].items()}
    if "text" in captured:  # nobody can tell what is secret in it, so it is only kept as evidence
        suspicious = any(signal.where == "text" for signal in signals)
        stored["text"] = captured["text"][:KEPT_TEXT] if suspicious else f"[{len(captured['text'])} characters]"

    def private(signal):
        if signal.attack_type == "auth_bypass" and signal.reason.startswith("claims"):
            return False  # "admin" or "true", nothing else gets here
        if signal.where == "cookie" or signal.where == "header" and signal.name not in STORED_HEADERS:
            return signal.score < config.TRAP_AT
        return signal.name not in proof and any(is_secret(part) for part in signal.name.split("."))

    kept = [Signal(signal.attack_type, signal.score, signal.reason, signal.where, signal.name, mask(signal.value)) if private(signal) else signal for signal in signals]
    return stored, kept

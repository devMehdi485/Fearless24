"""Reads the source code of a site and lists the places where a visitor's text can do harm.

Python is read as a syntax tree: a value is followed from the request through variables, helpers and other files to
the statement that uses it. JavaScript, TypeScript and PHP are read call by call within one block of code. Everything
else is only searched for secrets. Nothing of the site is run here.

A finding is a suspicion with an address, no proof. The workshop proves it, see workshop.py.
"""
import ast
import hashlib
import math
import re
from collections import Counter
from dataclasses import asdict, dataclass

HIGH, MEDIUM, LOW = "high", "medium", "low"
KINDS = {  # kind -> (what people call it, how bad)
    "sqli": ("SQL injection", HIGH), "command_injection": ("Command injection", HIGH), "code_injection": ("Code injection", HIGH),
    "template_injection": ("Template injection", HIGH), "deserialization": ("Unsafe deserialisation", HIGH), "path_traversal": ("Path traversal", HIGH),
    "xss": ("Cross-site scripting", MEDIUM), "ssrf": ("Requests to addresses chosen by visitors", MEDIUM), "open_redirect": ("Open redirect", LOW),
    "nosql": ("NoSQL injection", MEDIUM), "auth_bypass": ("Access check that believes the visitor", HIGH), "idor": ("Record of somebody else", MEDIUM),
    "exfiltration": ("List of everybody's data", MEDIUM), "prompt_injection": ("Prompt injection", MEDIUM),
    "brute_force": ("Unlimited password guessing", MEDIUM), "secret": ("Secret in the code", HIGH), "weak_password_hash": ("Weak password hash", MEDIUM),
    "unsafe_setting": ("Unsafe setting", MEDIUM), "vulnerable_package": ("Package with a known hole", MEDIUM),
}
LANGUAGES = {".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript", ".ts": "javascript", ".tsx": "javascript", ".php": "php"}
TESTS = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|fixtures|examples?|docs?|migrations)/|(?:^|/)(?:test_[^/]*|[^/]*(?:_test|\.test|\.spec|\.min))\.\w+$", re.I)
PRIVATE = r"(?:users?|customers?|clients?|members?|accounts?|orders?|invoices?|payments?|messages?|addresses|patients?|profiles?|documents?|transactions?|cards?)"


@dataclass
class Finding:
    kind: str
    path: str
    line: int
    code: str
    why: str
    method: str = ""  # with the route: how a visitor gets there, where that can be told
    route: str = ""
    field: str = ""  # the name of what the visitor sends
    sure: bool = True  # False: the pattern alone cannot tell, somebody has to look
    function: str = ""
    id: str = ""

    def __post_init__(self):
        self.code = self.code.strip()[:200]
        # Moving a line does not make it a new finding.
        self.id = "F-" + hashlib.sha256("|".join((self.kind, self.path, self.function, self.route, "".join(self.code.split()))).encode()).hexdigest()[:8]

    def as_dict(self):
        name, severity = KINDS[self.kind]
        return {**asdict(self), "title": name, "severity": severity if self.sure else LOW if severity == LOW else MEDIUM}


def language(path):
    return LANGUAGES.get("." + path.rsplit(".", 1)[-1].lower(), "") if "." in path else ""


def scan(files):
    """All findings in {path: text}, the worst first. A file that cannot be read is reported, not skipped in silence."""
    found, unread = [], []
    code = {path: text for path, text in files.items() if language(path) and not TESTS.search(path)}
    python = {}
    for path, text in code.items():
        if language(path) == "python":
            try:
                python[path] = ast.parse(text)
            except (SyntaxError, ValueError, RecursionError) as error:
                unread.append({"path": path, "why": f"{type(error).__name__}: {error}"[:160]})
    found += Python(python, code).findings()
    for path, text in code.items():
        if language(path) in ("javascript", "php"):
            found += Loose(path, text, language(path)).findings()
    for path, text in files.items():
        if not TESTS.search(path):
            found += secrets_in(path, text)
    unique = {}
    for item in found:
        unique.setdefault((item.kind, item.path, item.line, item.field, item.route), item)
    order = {HIGH: 0, MEDIUM: 1, LOW: 2}
    findings = sorted((item.as_dict() for item in unique.values()), key=lambda item: (order[item["severity"]], not item["sure"], item["path"], item["line"]))
    return {"findings": findings, "unread": unread, "files": len(code), "lines": sum(text.count("\n") + 1 for text in code.values()),
            "languages": sorted({language(path) for path in code})}


# --- Python ----------------------------------------------------------------------------------
REQUEST = re.compile(r"\b(?:request|req|self\.request|flask\.request|info\.context)\.(?:args|form|json|values|GET|POST|cookies|headers|query_params|path_params|data|files|get_json|body|query_string|match_info|query|rel_url)\b")
HANDLER = re.compile(r"\bself\.(?:path|headers|rfile)\b")  # http.server
VERBS = {"get", "post", "put", "patch", "delete", "route", "api_route", "head", "options"}
CLEAN = {  # call -> kinds it makes harmless, None for all of them
    "int": None, "float": None, "bool": None, "len": None, "UUID": None, "uuid.UUID": None, "Decimal": None, "hash": None, "ord": None,
    "html.escape": {"xss"}, "escape": {"xss"}, "markupsafe.escape": {"xss"}, "bleach.clean": {"xss"}, "nh3.clean": {"xss"}, "conditional_escape": {"xss"},
    "shlex.quote": {"command_injection"}, "quote": {"xss", "open_redirect", "path_traversal"}, "urllib.parse.quote": {"xss", "open_redirect", "path_traversal"},
    "escape_html": {"xss"}, "inside_folder": {"path_traversal"}, "local_address": {"open_redirect"}, "json.dumps": {"command_injection"}, "secure_filename": {"path_traversal", "command_injection"}, "os.path.basename": {"path_traversal"}, "safe_join": {"path_traversal"},
    "hashlib.sha256": None, "hashlib.md5": None, "generate_password_hash": None, "url_for": None,
}
PLAIN_TYPES = {"int", "float", "bool", "UUID", "uuid.UUID", "date", "datetime", "Decimal", "PositiveInt", "Literal", "UploadFile", "EmailStr"}
NOT_VISITOR = re.compile(r"Depends|Security|BackgroundTasks|Session|Connection|Engine")
SQL_CALLS = {"execute", "executemany", "executescript", "raw", "text", "read_sql", "read_sql_query", "exec_driver_sql", "fetch", "fetchrow", "fetchval", "RawSQL", "extra"}
FILE_CALLS = {"open", "io.open", "send_file", "FileResponse", "aiofiles.open", "os.remove", "os.unlink", "os.listdir", "os.scandir", "shutil.copy", "shutil.copyfile", "shutil.move",
              "shutil.rmtree", "zipfile.ZipFile", "tarfile.open"}
SHELL_CALLS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "asyncio.create_subprocess_shell", "commands.getoutput"}
ASKING = re.compile(r"^(?:requests|httpx|session|client|http|aiohttp)\.(?:get|post|put|request|head|delete|stream)$|(?:^|\.)urlopen$")
STORED = re.compile(r"\.(?:fetchone|fetchall|fetchmany|scalars?|first|all|mappings|one|execute)\(")


def written(node):
    """The code of a node. Asking for it is slow and happens often, so the answer stays with the node."""
    text = getattr(node, "written", None)
    if text is None:
        text = node.written = ast.unparse(node)
    return text


class Python:
    DEEPEST = 4  # helpers that call helpers

    def __init__(self, trees, texts):
        self.trees, self.texts, self.found, self.done = trees, texts, [], set()
        self.functions = {}  # name -> [(path, node)]
        for path, tree in trees.items():
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.functions.setdefault(node.name, []).append((path, node))

    def findings(self):
        for path, tree in self.trees.items():
            views = self._django_views(tree)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for method, route in self._routes(node) or [("", views.get(node.name, ""))]:
                        tainted = self._given(node, route) if route or self._routes(node) else {}
                        Walk(self, path, node, tainted, method, route, 0).run()
                        if route:
                            self._access(path, node, method, route)
            self._settings(path, tree)
        return self.found

    def report(self, kind, path, node, why, walk, name="", sure=True, value=None):
        lines = self.texts[path].splitlines()
        found = Finding(kind, path, node.lineno, " ".join(line.strip() for line in lines[node.lineno - 1:(node.end_lineno or node.lineno)][:4]), why,
                        walk.method if walk else "", walk.route if walk else "", name, sure, walk.node.name if walk else "")
        found.node, found.walk, found.value = node, walk, value  # for the one who writes the fix
        self.found.append(found)

    @staticmethod
    def _routes(node):
        found = []
        for item in node.decorator_list:
            if isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute) and item.func.attr in VERBS and item.args and isinstance(item.args[0], ast.Constant) and isinstance(item.args[0].value, str):
                methods = next((word.value for word in item.keywords if word.arg == "methods"), None)
                verbs = [str(value.value).upper() for value in getattr(methods, "elts", []) if isinstance(value, ast.Constant)]
                found += [(verb, item.args[0].value) for verb in verbs or (["GET"] if item.func.attr in ("route", "api_route") else [item.func.attr.upper()])]
        if node.name in ("do_GET", "do_POST", "do_PUT", "do_DELETE"):
            found.append((node.name[3:], ""))
        return found

    @staticmethod
    def _django_views(tree):
        views = {}
        for call in ast.walk(tree):
            if isinstance(call, ast.Call) and getattr(call.func, "id", "") in ("path", "re_path", "url") and len(call.args) >= 2 and isinstance(call.args[0], ast.Constant):
                name = written(call.args[1]).split("(")[0].removesuffix(".as_view").rsplit(".", 1)[-1]
                views[name] = "/" + str(call.args[0].value).lstrip("^/").rstrip("$")
        return views

    @staticmethod
    def _given(node, route):
        """The parameters of a page that the visitor fills in. A number or a date cannot carry an attack."""
        plain = set(re.findall(r"<(?:int|float|uuid):(\w+)>|\{(\w+):int\}", route) and sum(re.findall(r"<(?:int|float|uuid):(\w+)>|\{(\w+):int\}", route), ()))
        arguments = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
        defaults = dict(zip([item.arg for item in node.args.args][::-1], node.args.defaults[::-1])) | {
            item.arg: value for item, value in zip(node.args.kwonlyargs, node.args.kw_defaults) if value}
        given = {}
        for item in arguments:
            kind = written(item.annotation) if item.annotation else ""
            default = written(defaults[item.arg]) if item.arg in defaults else ""
            if item.arg in ("self", "cls", "request", "req", "db", "session", "conn", "response") or item.arg in plain or NOT_VISITOR.search(default + " " + kind):
                continue
            if re.sub(r"\s*\|\s*None|Optional\[(.*)\]", r"\1", kind).split("[")[0] in PLAIN_TYPES or kind.endswith(("Request", "Response")):
                continue
            given[item.arg] = item.arg
        return given

    def _access(self, path, node, method, route):
        """Pages whose danger lies in what is missing. A pattern can only point at them."""
        body, walk = written(node), Walk(self, path, node, {}, method, route, 0)
        sql = " ".join(item.value for item in ast.walk(node) if isinstance(item, ast.Constant) and isinstance(item.value, str))
        table = re.search(rf"\b(?:FROM|UPDATE|INTO)\s+({PRIVATE})\b", sql, re.I) or re.search(rf"\b({PRIVATE})\.(?:query|objects)\b", body, re.I)
        named = re.findall(r"[{<](?:\w+:)?(\w*id)\b", route)
        owned = re.search(r"\b(?:owner|user_id|customer_id|account_id|author|created_by)\b", sql + " ".join(written(item) for item in ast.walk(node) if isinstance(item, ast.Compare)))
        owned = owned or self._asks_who(node)
        if table and named and not owned and not re.search(r"is_admin|role|is_staff|permission", body):
            self.report("idor", path, node.body[-1], f"Reads or changes a row of {table[1]} by its number, and nothing compares its owner with who is asking", walk, named[-1], sure=False)
        if table and not named and method == "GET" and not owned and not re.search(r"is_admin|role|is_staff|permission|superuser", body) and re.search(r"fetchall|\.all\(|objects|scalars", body):
            self.report("exfiltration", path, node.body[-1], f"Lists {table[1]}, and nothing checks whether the one who asks may see all of them", walk, sure=False)
        if method == "POST" and re.search(r"login|log-in|signin|sign-in|authenticate|/token\b", route, re.I) and not re.search(r"limiter|throttl|attempts|failures|ratelimit|rate_limit|axes", self._names(path), re.I):
            self.report("brute_force", path, node, "Checks passwords, and nothing limits how many somebody may try", walk, sure=False)
        for word, value in self._header_parameters(node):
            if re.search(r"role|admin|user.?id|is.?staff", word, re.I):
                self.report("auth_bypass", path, value, f"Believes the header {word}, which every visitor can send", walk, word.replace("_", "-"))

    @staticmethod
    def _asks_who(node):
        """Whether the person who is signed in is compared with the record, or is part of the question to the database."""
        person = re.compile(r"\b(?:current_user|get_user|request|session|g\.user|authorization|token)\b")
        people = {target.id for item in ast.walk(node) if isinstance(item, ast.Assign) and person.search(written(item.value)) for target in item.targets if isinstance(target, ast.Name)}
        people |= {item.arg for item, value in zip(node.args.args[::-1], node.args.defaults[::-1]) if re.search(r"Depends|Security", written(value))}
        names = lambda part: any(isinstance(item, ast.Name) and item.id in people for item in ast.walk(part))
        for item in ast.walk(node):
            if isinstance(item, ast.Compare) and not isinstance(item.comparators[0], ast.Constant) and (names(item.left) or names(item.comparators[0])):
                return True
            if isinstance(item, ast.Call) and getattr(item.func, "attr", "") in ("execute", "filter", "filter_by", "get_object_or_404") and any(map(names, [*item.args[1:], *(word.value for word in item.keywords)])):
                return True
        return False

    def _names(self, path):
        """Every name a file uses. Its comments may talk about a limit that does not exist."""
        return " ".join({getattr(node, name) for node in ast.walk(self.trees[path]) for name in ("id", "attr", "name", "module") if isinstance(getattr(node, name, None), str)})

    @staticmethod
    def _header_parameters(node):
        for item, default in zip(node.args.args[::-1], node.args.defaults[::-1]):
            if isinstance(default, ast.Call) and getattr(default.func, "id", getattr(default.func, "attr", "")) == "Header":
                uses = [other for test in ast.walk(node) if isinstance(test, (ast.If, ast.IfExp, ast.Compare)) for other in ast.walk(test) if isinstance(other, ast.Name) and other.id == item.arg]
                alias = next((word.value.value for word in default.keywords if word.arg == "alias" and isinstance(word.value, ast.Constant)), item.arg)
                if uses:
                    yield alias, uses[0]

    def _settings(self, path, tree):
        for call in ast.walk(tree):
            if not isinstance(call, ast.Call):
                continue
            name, words = written(call.func), {item.arg: written(item.value) for item in call.keywords}
            if name in ("hashlib.md5", "hashlib.sha1") and re.search(r"pass(?:word|wd)?|pwd", " ".join(written(item) for item in call.args), re.I):
                self.report("weak_password_hash", path, call, "A fast hash is no protection for passwords. Use bcrypt, scrypt or Argon2", None)
            if words.get("verify") == "False" and ASKING.search(name):
                self.report("unsafe_setting", path, call, "Trusts every certificate, so anybody in between can read and change the answer", None)
            if name.endswith(".run") and words.get("debug") == "True":
                self.report("unsafe_setting", path, call, "Debug mode lets visitors run code when it is on in production", None, sure=False)
            if name == "jwt.decode" and (words.get("verify") == "False" or "'verify_signature': False" in words.get("options", "") or re.search(r"['\"]none['\"]", words.get("algorithms", ""), re.I)):
                self.report("auth_bypass", path, call, "Accepts a sign-in token without checking its signature", None, "authorization")


class Walk:
    """Follows the visitor's values through one function."""

    def __init__(self, owner, path, node, tainted, method, route, depth, safe=None):
        self.owner, self.path, self.node, self.method, self.route, self.depth = owner, path, node, method, route, depth
        self.tainted, self.stored = dict(tainted), {}  # variable -> name of the field it came from
        self.serves = "BaseHTTPRequestHandler" in owner.texts[path]  # there, self.path is what the visitor typed
        self.checked = set()  # variables that were compared with a list of allowed values
        self.safe = dict(safe or {})  # variable -> kinds of attack its value was made harmless for

    def run(self):
        key = (id(self.node), tuple(sorted(self.tainted.items())), tuple(sorted((name, *sorted(kinds)) for name, kinds in self.safe.items())), self.route, self.method)
        if key in self.owner.done or self.depth > self.owner.DEEPEST:
            return
        self.owner.done.add(key)
        for _ in range(2):  # a loop can carry a value upwards
            for statement in self._statements(self.node.body):
                self._assign(statement)
        for statement in self._statements(self.node.body):
            for node in self._parts(statement):
                if isinstance(node, ast.Call):
                    self._call(node)
                elif isinstance(node, (ast.JoinedStr, ast.BinOp)):
                    self._markup(node)

    def _statements(self, body):
        for statement in body:
            yield statement
            for name in ("body", "orelse", "finalbody"):
                if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    yield from self._statements(getattr(statement, name, []))
            for other in [*getattr(statement, "handlers", []), *getattr(statement, "cases", [])]:
                yield from self._statements(other.body)

    @staticmethod
    def _parts(statement):
        """The expressions of a statement, without those of the statements inside it."""
        waiting = [item for item in ast.iter_child_nodes(statement) if isinstance(item, (ast.expr, ast.withitem, ast.keyword))]
        while waiting:
            node = waiting.pop()
            yield node
            waiting += [item for item in ast.iter_child_nodes(node)]

    def _assign(self, node):
        if isinstance(node, ast.If) and any(isinstance(item, (ast.Raise, ast.Return, ast.Continue)) for item in node.body):
            # if x not in ALLOWED: raise   /   if not re.fullmatch(..., x): raise
            for test in ast.walk(node.test):
                if isinstance(test, ast.Compare) and isinstance(test.ops[0], ast.NotIn) and isinstance(test.left, ast.Name):
                    self.checked.add(test.left.id)
                if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) and re.match(r"(?:re\.fullmatch|\w+\.isdigit|\w+\.isalnum|\w+\.isdecimal|\w+\.fullmatch)\(", written(test.operand)):
                    self.checked |= {item.id for item in ast.walk(test.operand) if isinstance(item, ast.Name)}
        pairs = []
        if isinstance(node, ast.Assign):
            pairs = [(target, node.value) for target in node.targets]
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and node.value:
            pairs = [(node.target, node.value)]
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            pairs = [(node.target, node.iter)]
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            pairs = [(item.optional_vars, item.context_expr) for item in node.items if item.optional_vars]
        for walrus in self._parts(node):
            if isinstance(walrus, ast.NamedExpr):
                pairs.append((walrus.target, walrus.value))
            elif isinstance(walrus, ast.comprehension):
                pairs.append((walrus.target, walrus.iter))
        for target, value in pairs:
            if any(isinstance(item, ast.JoinedStr) and re.search(r"<[a-zA-Z!/]", written(item)) for item in ast.walk(value)):
                continue  # a piece of a page. What the visitor has in it is reported where it was put together
            names = [item.id for item in ast.walk(target) if isinstance(item, ast.Name)]
            origin = self.origin(value)
            row = STORED.search(written(value)) or any(isinstance(item, ast.Name) and item.id in self.stored for item in ast.walk(value))
            for name in names:
                if row:
                    self.stored[name] = name
                elif origin is not None:
                    self.tainted[name], self.safe[name] = origin, self._harmless(value)
                elif not isinstance(node, ast.AugAssign) and isinstance(value, ast.Constant):
                    self.tainted.pop(name, None)

    def _harmless(self, value):
        return {kind for kind in ("sqli", "xss", "path_traversal", "command_injection", "open_redirect") if self.origin(value, kind) is None}

    def origin(self, node, kind=None, stored=False):
        """The field a value came from, or None when no visitor can choose it."""
        if isinstance(node, ast.Name):
            if node.id in self.checked or kind in self.safe.get(node.id, ()):
                return None
            return self.tainted.get(node.id, self.stored.get(node.id) if stored else None)
        if isinstance(node, ast.Constant) or isinstance(node, (ast.Lambda, ast.Compare)):
            return None
        if isinstance(node, (ast.GeneratorExp, ast.ListComp, ast.SetComp)):
            return self.origin(node.elt, kind, stored)
        if isinstance(node, ast.IfExp):
            return self.origin(node.body, kind, stored) or self.origin(node.orelse, kind, stored)
        if isinstance(node, (ast.Attribute, ast.Subscript, ast.Call)):
            text = written(node)
            whole = REQUEST.match(text) or self.serves and HANDLER.match(text)
            if isinstance(node, ast.Call):
                name = written(node.func)
                short = name.rsplit(".", 1)[-1]
                clean = CLEAN.get(name, CLEAN.get(short, ()))
                if clean is None or kind and kind in clean:
                    return None
                if STORED.search(text) and not whole:
                    return self.stored.get(short, "a stored text") if stored else None
            if whole:
                key = re.search(r"""(?:get|getlist)\(\s*['"]([\w.-]+)['"]|\[\s*['"]([\w.-]+)['"]\s*\]""", text)
                return (key[1] or key[2]) if key else "request"
            if isinstance(node, ast.Attribute):
                inner = self.origin(node.value, kind, stored)
                return None if inner is None else node.attr if isinstance(node.value, ast.Name) and inner == node.value.id else inner
            if isinstance(node, ast.Subscript):
                inner = self.origin(node.value, kind, stored)
                return None if inner is None else str(node.slice.value) if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str) else inner
        if isinstance(node, ast.FormattedValue) and re.fullmatch(r"[^a-z]*[dfeg%]", written(node.format_spec)[2:-1] if node.format_spec else ""):
            return None  # {number:d} accepts numbers only
        for child in ast.iter_child_nodes(node):
            found = self.origin(child.value if isinstance(child, ast.keyword) else child, kind, stored)
            if found is not None:
                return found
        return None

    def _call(self, call):
        name = written(call.func)
        short, first = name.rsplit(".", 1)[-1], call.args[0] if call.args else None
        words = {item.arg: item.value for item in call.keywords}
        tell = lambda kind, value, why, sure=True: self._tell(kind, call, value, why, sure)
        if first is not None:
            if short in SQL_CALLS and not (short == "text" and "sqlalchemy" not in self.owner.texts[self.path]) and not (short in ("fetch", "extra", "raw") and "." not in name):
                if not isinstance(first, ast.Constant) and not (short == "execute" and isinstance(first, ast.Call) and written(first.func).endswith("text")):
                    tell("sqli", first, "The visitor's text becomes part of an SQL statement")
            shell = getattr(words.get("shell"), "value", False) is True and name.startswith("subprocess.") or name in SHELL_CALLS
            constants = [item.value for item in call.args if isinstance(item, ast.Constant)]
            if shell:
                tell("command_injection", first, "The visitor's text becomes part of a shell command")
            elif "-c" in constants and any(str(item).rsplit("/", 1)[-1] in ("sh", "bash", "cmd", "powershell") for item in constants):
                for item in call.args:
                    tell("command_injection", item, "The visitor's text becomes part of a shell command")
            elif constants[:1] and constants[0] in ("cat", "head", "tail", "less", "type"):
                for item in call.args[1:]:
                    tell("path_traversal", item, "The visitor chooses which file is read")
            if name in FILE_CALLS or short in ("FileResponse", "send_file"):
                tell("path_traversal", first, "The visitor chooses which file is opened")
            if name in ("eval", "exec", "compile"):
                tell("code_injection", first, "The visitor's text is run as code")
            if name in ("pickle.loads", "pickle.load", "marshal.loads", "dill.loads", "jsonpickle.decode") or name == "yaml.load" and "safe" not in written(words.get("Loader", first)).lower():
                tell("deserialization", first, "The visitor's data can create any object, and so run code")
            if short in ("render_template_string", "from_string") or name in ("Template", "jinja2.Template"):
                tell("template_injection", first, "The visitor's text is run as a template")
            if ASKING.search(name):
                tell("ssrf", first, "The visitor chooses which address the server asks, internal ones included")
            if short in ("redirect", "RedirectResponse", "HttpResponseRedirect"):
                tell("open_redirect", first, "The visitor chooses where the site sends people")
            if re.search(r"chat|complet|generate|ask_model|llm|prompt", name, re.I) and isinstance(first, (ast.JoinedStr, ast.BinOp)):
                tell("prompt_injection", first, "The visitor's text becomes part of the instructions of a language model", False)
            if short in ("Markup", "mark_safe", "HTMLResponse", "HttpResponse") and not isinstance(first, (ast.JoinedStr, ast.BinOp)):
                value = self.origin(first, "xss", stored=short in ("Markup", "mark_safe"))
                if value is not None and not isinstance(first, ast.Name):
                    tell("xss", first, "The visitor's text is placed in the page as it is")
        if short in ("read_text", "read_bytes", "write_text", "write_bytes", "unlink") and isinstance(call.func, ast.Attribute):
            tell("path_traversal", call.func.value, "The visitor chooses which file is opened")
        if short == "get" and REQUEST.match(name) and "headers" in name and isinstance(first, ast.Constant) and re.search(r"role|admin|user.?id|is.?staff", str(first.value), re.I):
            self.owner.report("auth_bypass", self.path, call, f"Believes the header {first.value}, which every visitor can send", self, str(first.value))
        self._follow(call, short)

    def _follow(self, call, short):
        """Into helpers, also in other files, when exactly one function has this name."""
        known = self.owner.functions.get(short, [])
        if len(known) != 1:
            return
        path, node = known[0]
        names = [item.arg for item in [*node.args.posonlyargs, *node.args.args]]
        if names[:1] in (["self"], ["cls"]):
            names = names[1:]
        page = lambda value: any(isinstance(item, ast.JoinedStr) and re.search(r"<[a-zA-Z!/]", written(item)) for item in ast.walk(value))  # reported where it was put together
        passed = {name: self.origin(value) for name, value in zip(names, call.args) if not page(value)}
        passed |= {item.arg: self.origin(item.value) for item in call.keywords if item.arg}
        safe = {name: kinds for name, value in [*zip(names, call.args), *((item.arg, item.value) for item in call.keywords if item.arg)] if passed.get(name) is not None and (kinds := self._harmless(value))}
        if passed := {name: value for name, value in passed.items() if value is not None and name}:
            Walk(self.owner, path, node, passed, self.method, self.route, self.depth + 1, safe).run()

    def _tell(self, kind, node, value, why, sure=True):
        name = self.origin(value, kind)
        if name is not None:
            self.owner.report(kind, self.path, node, why, self, name, sure, value)

    def _markup(self, node):
        """Text with tags in it is a page."""
        if isinstance(node, ast.JoinedStr):
            fixed, pieces = "".join(item.value for item in node.values if isinstance(item, ast.Constant)), [item for item in node.values if isinstance(item, ast.FormattedValue)]
        elif isinstance(node.op, (ast.Add, ast.Mod)):
            fixed = "".join(item.value for item in ast.walk(node) if isinstance(item, ast.Constant) and isinstance(item.value, str))
            pieces = [node.right] if isinstance(node.op, ast.Mod) else [node.left, node.right]
        else:
            return
        if not re.search(r"<[a-zA-Z!/]", fixed):
            return
        for stored in (False, True):
            for piece in pieces:
                name = self.origin(piece, "xss", stored)
                if name is not None:
                    self.owner.report("xss", self.path, node, "Text from the database is placed in the page as it is. Whoever may write there can run scripts here" if stored
                                      else "The visitor's text is placed in the page as it is", self, name, sure=not stored)
                    return


# --- JavaScript, TypeScript and PHP --------------------------------------------------------------
QUOTES = {"javascript": "'\"`", "php": "'\"`"}
SOURCES = {
    "javascript": r"\b(?:req|request|ctx|ctx\.request|c\.req|event)\.(?:query|body|params|param|headers|cookies|queryStringParameters|header)\b|\bsearchParams\.get\(|\bformData\.get\(|\breq\.get\(|await\s+(?:req|request)\.(?:json|formData|text)\(|\blocation\.(?:search|hash|href)\b",
    "php": r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\s*\[\s*['\"](?:HTTP_|REQUEST_URI|QUERY_STRING|PHP_SELF)|\$request->(?:input|query|get|post|header|cookie|all)\b|php://input",
}
CLEANERS = {  # what a call makes harmless
    "javascript": {None: r"parseInt|Number|parseFloat|Boolean|BigInt", "xss": r"escapeHtml|escapeHTML|encodeURIComponent|DOMPurify\.sanitize|validator\.escape|sanitizeHtml|he\.encode|_\.escape",
                   "path_traversal": r"path\.basename|insideFolder", "command_injection": r"shellQuote|shellEscape|quote", "sqli": r"\w+\.escape|escapeId", "open_redirect": r"encodeURIComponent|localAddress", "nosql": r"String"},
    "php": {None: r"intval|floatval|\(\s*int\s*\)|\(\s*float\s*\)|count|strlen|md5|sha1|password_hash|abs|ctype_digit", "xss": r"htmlspecialchars|htmlentities|strip_tags|urlencode|rawurlencode|json_encode|\be",
            "path_traversal": r"basename|array_diff", "command_injection": r"escapeshellarg", "sqli": r"mysqli_real_escape_string|\$\w+->(?:real_escape_string|quote|escapeString)", "open_redirect": r"urlencode|rawurlencode"},
}
SINKS = {
    "javascript": [
        ("sqli", r"\.(?:query|execute|raw|all|get|run|each|exec|prepare|\$queryRawUnsafe|\$executeRawUnsafe|whereRaw|orderByRaw)\s*\(", "The visitor's text becomes part of an SQL statement"),
        ("command_injection", r"(?<![\w.])(?:child_process\.|cp\.)?(?:exec|execSync)\s*\(", "The visitor's text becomes part of a shell command"),
        ("path_traversal", r"(?:\.|\b)(?:readFile|readFileSync|createReadStream|sendFile|download|unlink|unlinkSync|writeFile|writeFileSync|readdir|readdirSync)\s*\(", "The visitor chooses which file is opened"),
        ("code_injection", r"(?<![\w.])(?:eval|Function|vm\.runInNewContext|vm\.runInThisContext)\s*\(", "The visitor's text is run as code"),
        ("xss", r"\b(?:res|reply|response|ctx)\.(?:send|write|end|html)\s*\(|\bdocument\.write\s*\(|\.insertAdjacentHTML\s*\(", "The visitor's text is placed in the page as it is"),
        ("open_redirect", r"\b(?:res|reply|response|ctx)\.redirect\s*\(", "The visitor chooses where the site sends people"),
        ("ssrf", r"(?<![\w.])(?:fetch|axios(?:\.\w+)?|got|needle|superagent\.\w+|https?\.get)\s*\(", "The visitor chooses which address the server asks, internal ones included"),
        ("nosql", r"\.(?:find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|countDocuments)\s*\(", "The visitor can send an operator such as $ne instead of a text"),
    ],
    "php": [
        ("sqli", r"->\s*(?:query|exec|prepare|multi_query|querySingle)\s*\(|\b(?:mysqli_query|mysqli_multi_query|pg_query|sqlite_query)\s*\(|\bDB::(?:select|statement|raw|insert|update|delete)\s*\(|->(?:whereRaw|orderByRaw|selectRaw)\s*\(", "The visitor's text becomes part of an SQL statement"),
        ("command_injection", r"(?<![\w>:])(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(", "The visitor's text becomes part of a shell command"),
        ("path_traversal", r"(?<![\w>:])(?:file_get_contents|readfile|fopen|file|unlink|copy|rename|include|include_once|require|require_once|show_source|highlight_file)\b\s*\(?", "The visitor chooses which file is opened"),
        ("code_injection", r"(?<![\w>:])(?:eval|assert|create_function)\s*\(", "The visitor's text is run as code"),
        ("deserialization", r"(?<![\w>:])unserialize\s*\(", "The visitor's data can create any object, and so run code"),
        ("xss", r"(?<![\w>$])(?:echo|print)\b|<\?=", "The visitor's text is placed in the page as it is"),
        ("open_redirect", r"(?<![\w>:])header\s*\(", "The visitor chooses where the site sends people"),
        ("ssrf", r"(?<![\w>:])curl_(?:init|setopt)\s*\(", "The visitor chooses which address the server asks, internal ones included"),
    ],
}
JS_ROUTE = re.compile(r"\b(?:app|router|server|api|fastify|route|r)\.(get|post|put|patch|delete|all)\s*\(\s*(['\"`])(/[^'\"`]*)\2")


def closing(text, start, quotes="'\"`"):
    """The position behind the bracket that closes the one at start. Strings and comments may hold brackets of their own."""
    depth, at = 0, start
    while at < len(text):
        sign = text[at]
        if sign in quotes:
            at = string_end(text, at)
            continue
        if text.startswith("//", at) and (at == 0 or text[at - 1] != ":"):
            at = text.find("\n", at) if "\n" in text[at:] else len(text)
            continue
        if text.startswith("/*", at):
            at = (text.find("*/", at) + 2) or len(text)
            continue
        depth += (sign in "([{") - (sign in ")]}")
        at += 1
        if depth == 0:
            return at
    return len(text)


def string_end(text, start):
    sign, at = text[start], start + 1
    while at < len(text):
        if text[at] == "\\":
            at += 2
        elif sign == "`" and text.startswith("${", at):
            at = closing(text, at + 1)
        elif text[at] == sign:
            return at + 1
        elif text[at] == "\n" and sign != "`" and at - start > 2000:
            return at
        else:
            at += 1
    return len(text)


def arguments(text, start):
    """The arguments of the call whose bracket opens at start, as (from, to) without the blanks around them."""
    end, at, first, found = closing(text, start) - 1, start + 1, start + 1, []
    while at < end:
        if text[at] in "'\"`":
            at = string_end(text, at)
        elif text[at] in "([{":
            at = closing(text, at)
        else:
            if text[at] == ",":
                found.append((first, at))
                first = at + 1
            at += 1
    found.append((first, end))
    trimmed = []
    for begin, stop in found:
        piece = text[begin:stop]
        if piece.strip():
            trimmed.append((begin + len(piece) - len(piece.lstrip()), stop - (len(piece) - len(piece.rstrip()))))
    return trimmed, end + 1


class Loose:
    def __init__(self, path, text, kind):
        self.path, self.text, self.kind = path, text, kind
        self.starts = [0] + [match.end() for match in re.finditer("\n", text)]
        self.tainted = []  # (name, from, to, field)
        self.routes = []
        if kind == "javascript":
            for match in JS_ROUTE.finditer(text):
                self.routes.append((match.start(), closing(text, text.index("(", match.start())), match[1].upper().replace("ALL", "GET"), match[3]))
            named = re.search(r"(?:^|/)(?:app|pages)/(.*?)/?(?:route|index)?\.(?:js|ts|jsx|tsx)$", path)
            if named:  # Next.js: the folder is the address
                address = "/" + re.sub(r"\([^)]*\)/", "", named[1]).removesuffix("/page").removesuffix("/route")
                verbs = [(match.start(), match[1]) for match in re.finditer(r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b", text)]
                for at, verb in verbs or [(0, "GET")]:
                    self.routes.append((at, len(text) if not verbs else closing(text, text.find("{", closing(text, text.find("(", at)))), verb, re.sub(r"\[(?:\.\.\.)?(\w+)\]", r":\1", address)))
        else:
            address = re.sub(r"(?:^|.*?/)(?:public|www|htdocs|web|html|public_html)/", "", path)
            self.routes = [(0, len(text), "", "/" + re.sub(r"(?:^|/)index\.php$", "", address))]

    def line(self, at):
        import bisect
        return bisect.bisect_right(self.starts, at)

    def _scope_end(self, at):
        """The end of the block a position is in."""
        depth = 0
        while at < len(self.text):
            sign = self.text[at]
            if sign in "'\"`":
                at = string_end(self.text, at)
                continue
            depth += (sign == "{") - (sign == "}")
            if depth < 0:
                return at
            at += 1
        return len(self.text)

    def _follow(self):
        name = r"\$\w+" if self.kind == "php" else r"[A-Za-z_$][\w$]*"
        pattern = re.compile(rf"(?:\b(?:const|let|var)\s+)?(?<![\w$.>])(\{{[^{{}}=;]*\}}|{name})\s*(?::\s*[\w<>\[\]| ]+)?(\.=|\+=|=)(?![=>])\s*")
        for _ in range(2):
            for match in pattern.finditer(self.text):
                end = self._expression_end(match.end())
                field_name = self.origin(match.end(), end)
                if field_name is None:
                    continue
                names = [match[1]] if not match[1].startswith("{") else [part.split("=")[0].split(":")[-1].strip().lstrip(".") for part in match[1][1:-1].split(",")]
                scope = self._scope_end(end)
                for item in names:
                    entry = (item, end, scope, item if match[1].startswith("{") else field_name)
                    if item and entry not in self.tainted:
                        self.tainted.append(entry)

    def _expression_end(self, at):
        depth = 0
        while at < len(self.text):
            sign = self.text[at]
            if sign in "'\"`":
                at = string_end(self.text, at)
                continue
            if sign in "([{":
                at = closing(self.text, at)
                continue
            if sign in ")]};," or sign == "\n" and self.kind == "javascript" and not re.match(r"\s*[+.?:&|]", self.text[at:at + 80]) and not self.text[:at].rstrip().endswith(("+", "?", ":", "=", "&&", "||")):
                return at
            at += 1
        return at

    def origin(self, start, end, kind=None):
        """The field the visitor's text in this stretch of code came from, or None."""
        for at, stop, name in self.visitors(start, end, kind):
            return name
        return None

    def visitors(self, start, end, kind=None):
        """Every place in a stretch of code that holds the visitor's text and is not made harmless there."""
        text, found = self.text[start:end], []
        words = [CLEANERS[self.kind][None], *([CLEANERS[self.kind][kind]] if CLEANERS[self.kind].get(kind) else [])]
        safe = [(match.start(), closing(text, match.end() - 1) if text[match.end() - 1] == "(" else match.end() + 60) for match in re.finditer(rf"(?<![\w$])(?:{'|'.join(words)})\s*\(?", text) if match[0].strip()]
        safe = [(a, b) for a, b in safe if text[a:b].endswith(")") or text[a:a + 1] == "("]
        inside = lambda at: any(a <= at < b for a, b in safe)
        spoken = self._spoken(text)
        for match in re.finditer(SOURCES[self.kind], text):
            if inside(match.start()) or spoken(match.start()):
                continue
            stop = match.end()
            stop = closing(text, stop - 1) if text[stop - 1] == "(" else stop
            chain = re.match(r"(?:\s*\??(?:\.|->)\s*\w+|\s*\??\.?\[[^\]]*\])*", text[stop:])
            whole = text[match.start():stop + (chain.end() if chain else 0)]
            key = re.findall(r"""(?:\.|->)(\w+)|\[\s*['"]?([\w-]+)['"]?\s*\]|\(\s*['"]([\w-]+)['"]""", whole)
            names = [a or b or c for a, b, c in key if (a or b or c) not in ("query", "body", "params", "headers", "cookies", "param", "get", "input", "trim", "toString", "json", "request", "header")]
            found.append((start + match.start(), start + match.start() + len(whole), names[0] if names else "request"))
        for name, since, until, field_name in self.tainted:
            if not (since <= start and end <= until + 1):
                continue
            for match in re.finditer(rf"(?<![\w$.>'\"-]){re.escape(name)}(?![\w$'\"]|\s*:(?!:))", text) if self.kind == "javascript" else re.finditer(rf"{re.escape(name)}\b", text):
                if not inside(match.start()) and not spoken(match.start()):
                    chain = re.match(r"(?:\??\.\w+(?!\w*\())+" if self.kind == "javascript" else r"(?:\[[^\]]*\])*", text[match.end():])
                    found.append((start + match.start(), start + match.end() + (chain.end() if chain else 0), field_name))
        return sorted(set(found))

    def _spoken(self, text):
        """Which positions are words inside a string, where a variable's name is just a word."""
        spans, at = [], 0
        while at < len(text):
            if text[at] in "'\"`":
                end = string_end(text, at)
                if text[at] == "'" or text[at] == '"' and self.kind == "javascript":
                    spans.append((at, end))
                elif text[at] == "`" and self.kind == "javascript":
                    last = at
                    for hole in re.finditer(r"\$\{", text[at:end]):
                        if at + hole.start() >= last:
                            spans.append((last, at + hole.start()))
                            last = closing(text, at + hole.end() - 1)
                    spans.append((last, end))
                at = end
            else:
                at += 1
        return lambda position: any(a <= position < b for a, b in spans)

    def _report(self, kind, at, end, why, name, sure=True):
        route = next(((method, address) for begin, stop, method, address in self.routes[::-1] if begin <= at < stop), ("", ""))
        found = Finding(kind, self.path, self.line(at), " ".join(self.text[at:end].split()), why, *route, name, sure)
        found.start, found.end = at, end
        return found

    def findings(self):
        self._follow()
        found = []
        for kind, pattern, why in SINKS[self.kind]:
            for match in re.finditer(pattern, self.text):
                if self._comment(match.start()):
                    continue
                if match[0].rstrip().endswith("("):
                    parts, end = arguments(self.text, match.end() - 1)
                else:
                    end = re.compile(r"\?>|;|$").search(self.text, match.end()).start()
                    parts = [(match.end(), end)]
                found += self._judge(kind, why, match, parts, end)
        found += self._settings()
        return found

    def _comment(self, at):
        line = self.text[self.text.rfind("\n", 0, at) + 1:at].lstrip()
        return line.startswith(("//", "*", "#", "/*"))

    def _judge(self, kind, why, match, parts, end):
        if not parts:
            return []
        call = match[0]
        begin, stop = parts[1] if re.match(r"(?:mysqli_|pg_|sqlite_)", call) and len(parts) > 1 else parts[0]
        first = self.text[begin:stop]
        name = self.origin(begin, stop, kind)
        if kind == "sqli":
            built = first
            if re.fullmatch(r"\$?\w+", first):  # const sql = `...`; db.query(sql)
                built = next((self.text[item.start():self._expression_end(item.end())] for item in
                              reversed(list(re.finditer(rf"(?<![\w$]){re.escape(first)}\s*\.?=(?!=)\s*", self.text[:begin])))), first)
            if not re.search(r"\b(?:select|insert|update|delete|where|from|order\s+by|values)\b", built, re.I):
                return []
        if kind == "command_injection" and self.kind == "javascript" and "child_process" not in self.text:
            return []
        if kind == "xss" and self.kind == "javascript" and name is not None and "<" not in first and not re.fullmatch(SOURCES["javascript"] + r"[\w.\[\]'\"]*", first):
            return []  # res.send({ name: req.body.name }) is JSON, not a page
        if kind == "path_traversal" and self.kind == "javascript" and "root" in "".join(self.text[a:b] for a, b in parts[1:2]):
            return []  # sendFile(name, { root }) checks by itself
        if kind == "open_redirect" and self.kind == "php" and not re.search(r"location\s*:", first, re.I):
            return []
        if kind == "nosql":
            if not re.search(r"mongoose|mongodb|\$set", self.text) or name is None or re.search(r"String\(|\.toString\(", first):
                return []
            found = self._report(kind, match.start(), end, why, name, sure=False)
            found.parts, found.value, found.call = parts, (begin, stop), call
            return [found]
        if kind == "ssrf" and self.kind == "php" and call.startswith("curl_setopt") and "CURLOPT_URL" not in self.text[match.start():end]:
            return []
        if name is None:
            return []
        found = self._report(kind, match.start(), end, why, name)
        found.parts, found.value, found.call = parts, (begin, stop), call  # for the one who writes the fix
        return [found]

    def _settings(self):
        found = []
        if self.kind == "javascript":
            for match in re.finditer(r"\.innerHTML\s*\+?=\s*", self.text):
                end = self._expression_end(match.end())
                name = self.origin(match.end(), end, "xss")
                if name is not None:
                    found.append(self._report("xss", match.start(), end, "The visitor's text is placed in the page as it is", name))
            for match in re.finditer(r"""(?:req|request)\.(?:headers\s*\[\s*|headers\.|get\(\s*|header\(\s*)['"]?(x-[\w-]*(?:role|admin|user-?id)[\w-]*)""", self.text, re.I):
                found.append(self._report("auth_bypass", match.start(), match.end(), f"Believes the header {match[1]}, which every visitor can send", match[1]))
            for match in re.finditer(r"algorithms\s*:\s*\[[^\]]*['\"]none['\"]", self.text, re.I):
                found.append(self._report("auth_bypass", match.start(), match.end(), "Accepts a sign-in token without checking its signature", "authorization"))
            for match in re.finditer(r"rejectUnauthorized\s*:\s*false", self.text):
                found.append(self._report("unsafe_setting", match.start(), match.end(), "Trusts every certificate, so anybody in between can read and change the answer", ""))
        else:
            for match in re.finditer(r"(?<![\w>])(?:md5|sha1)\s*\(\s*\$\w*pass\w*|(?<![\w>])(?:md5|sha1)\s*\(\s*\$_POST\[['\"]pass", self.text, re.I):
                found.append(self._report("weak_password_hash", match.start(), match.end() + 1, "A fast hash is no protection for passwords. Use password_hash", ""))
            for match in re.finditer(r"\$_SERVER\s*\[\s*['\"](HTTP_X_\w*(?:ROLE|ADMIN|USER_?ID)\w*)", self.text):
                found.append(self._report("auth_bypass", match.start(), match.end() + 2, f"Believes the header {match[1][5:].replace('_', '-').lower()}, which every visitor can send", match[1][5:].replace("_", "-").lower()))
        return found


# --- secrets, in every file --------------------------------------------------------------------
KNOWN_SECRETS = [
    ("an AWS key", r"\bAKIA[0-9A-Z]{16}\b"), ("a GitHub token", r"\b(?:ghp|gho|ghs|ghu)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b"),
    ("a live Stripe key", r"\b[rs]k_live_[A-Za-z0-9]{20,}\b"), ("a Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{20,}\b"),
    ("a Google key", r"\bAIza[0-9A-Za-z_-]{35}\b"), ("a private key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ("a database address with its password", r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@'\"]+:[^\s@'\"${}<>]{6,}@[^\s'\"]+"),
]
NAMED_SECRET = re.compile(r"""(?i)\b(\w*(?:password|passwd|secret|api_?key|access_?key|private_?key|auth_?token)\w*)['"]?\s*(?:=|:|=>)\s*['"]([^'"\s]{12,})['"]""")
NO_SECRET = re.compile(r"(?i)example|change.?me|placeholder|your[_-]|xxx|dummy|test|demo|sample|\$\{|\{\{|process\.env|os\.environ|<[a-z]|localhost|127\.0\.0\.1|\*\*\*|^[a-z_.-]+$|[{(]")


def _randomness(text):
    return -sum(count / len(text) * math.log2(count / len(text)) for count in Counter(text).values())


def secrets_in(path, text):
    """The value itself is never repeated, neither in the console nor in a pull request."""
    found = []

    def tell(at, what, name=""):
        found.append(Finding("secret", path, text.count("\n", 0, at) + 1, f"{name or what} = [hidden]", f"Everybody who can read the code can read {what}. Replace it, then keep the new one outside the code", field=name))

    for what, pattern in KNOWN_SECRETS:
        for match in re.finditer(pattern, text):
            if not NO_SECRET.search(match[0].split("@")[-1] if "://" in match[0] else match[0][:10] if "PRIVATE" not in match[0] else ""):
                tell(match.start(), what)
    for match in NAMED_SECRET.finditer(text):
        if not NO_SECRET.search(match[2]) and _randomness(match[2]) > 3.2 and not any(item.line == text.count("\n", 0, match.start()) + 1 for item in found):
            tell(match.start(), "this secret", match[1])
    if re.search(r"(?:^|/)\.env(?:\.production|\.local)?$", path) and re.search(r"(?m)^\w*(?:KEY|SECRET|PASSWORD|TOKEN)\w*=\S{8,}", text) and not found:
        tell(0, "the settings of this server", path.rsplit("/", 1)[-1])
    return found


def fits(finding, method, path):
    """Whether a request to this page passes through the code of a finding."""
    route = finding.get("route")
    if not route or finding.get("method") and finding["method"] != method:
        return False
    pattern = re.sub(r"\\?\{\w+(?::[^}]*)?\\?\}|<(?:\w+:)?\w+>|:\w+|\*+", "\0", route)
    pattern = re.escape(pattern).replace("\0", "[^/]+").rstrip("/")
    if not pattern:
        return path in ("", "/")
    return bool(re.search(("(?:^|/)" if finding["path"].endswith(".php") else "") + pattern.lstrip("/" if finding["path"].endswith(".php") else "") + "/?$", path or "/"))


if __name__ == "__main__":  # in a process of its own, so that reading a large project never slows a visitor down
    import json
    import os
    import sys

    getattr(os, "nice", lambda _: None)(10)
    sys.setrecursionlimit(5000)
    print(json.dumps(scan(json.loads(sys.stdin.buffer.read()))))

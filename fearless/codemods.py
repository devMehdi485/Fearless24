"""Rule-based code fixes, used when no LLM is configured or its patches fail.

These are real source transformations, not canned answers: each one looks for the
vulnerable pattern in the handler it is given and edits only that spot. Results go
through the same policy check and sandbox as an LLM patch, and the dashboard labels
them "codemod" so nobody mistakes them for model output.
"""
import ast
import json
import re


class NoFix(Exception):
    """The vulnerable pattern was not found in this handler."""


def _edit(source, edits):
    """Applies (start offset, end offset, text) edits, last one first."""
    for start, end, text in sorted(edits, reverse=True):
        source = source[:start] + text + source[end:]
    return source


def _offsets(source):
    """Converts ast line/column positions (utf-8 bytes) to string offsets."""
    lines = source.splitlines(keepends=True)
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line))
    return lambda line, col: starts[line - 1] + len(lines[line - 1].encode()[:col].decode())


def _statement_after(source, node, text):
    at = _offsets(source)
    indent = " " * node.col_offset
    end = at(node.end_lineno, node.end_col_offset)
    return end, end, "".join(f"\n{indent}{line}" for line in text.splitlines())


def fix_sqli(source):
    """execute(f"... '{value}' ...")  ->  execute("... ? ...", (value,))"""
    at, edits = _offsets(source), []
    for call in ast.walk(ast.parse(source)):
        if not (isinstance(call, ast.Call) and getattr(call.func, "attr", "") == "execute" and call.args):
            continue
        query = call.args[0]
        if not isinstance(query, ast.JoinedStr) or len(call.args) > 1:
            continue
        text, params, parts = "", [], query.values
        for index, part in enumerate(parts):
            if isinstance(part, ast.Constant):
                value = part.value
                if index > 0:  # drop the closing quote that belonged to the previous value
                    value = re.sub(r"^%?'", "", value)
                text += value
                continue
            opening = re.search(r"'(%?)$", text)
            following = parts[index + 1].value if index + 1 < len(parts) and isinstance(parts[index + 1], ast.Constant) else ""
            closing = re.match(r"(%?)'", following)
            expression = ast.unparse(part.value)
            if opening and closing:
                text = text[: opening.start()]
                if opening.group(1) or closing.group(1):
                    expression = f'f"{opening.group(1)}{{{expression}}}{closing.group(1)}"'
            text += "?"
            params.append(expression)
        replacement = f'"{text}", ({", ".join(params)},)'
        edits.append((at(query.lineno, query.col_offset), at(query.end_lineno, query.end_col_offset), replacement))
    if not edits:
        raise NoFix("no SQL built from an f-string")
    return {"function": _edit(source, edits), "explanation": "Send values as bound parameters instead of pasting them into the SQL text."}


def fix_xss(source):
    """{row['x']} or {parameter} inside HTML f-strings  ->  {html.escape(str(...))}"""
    tree = ast.parse(source)
    function = tree.body[0]
    at, edits = _offsets(source), []
    parameters = {arg.arg for arg in function.args.args}
    in_sql = {id(child) for call in ast.walk(tree) if isinstance(call, ast.Call) and getattr(call.func, "attr", "") == "execute"
              for child in ast.walk(call)}
    for node in ast.walk(tree):
        if not isinstance(node, ast.FormattedValue) or id(node) in in_sql:
            continue
        value = node.value
        if isinstance(value, ast.Subscript) or (isinstance(value, ast.Name) and value.id in parameters):
            edits.append((
                at(value.lineno, value.col_offset), at(value.end_lineno, value.end_col_offset),
                f"html.escape(str({ast.get_source_segment(source, value)}))",
            ))
    if not edits:
        raise NoFix("no unescaped value in an HTML f-string")
    return {"imports": "import html", "function": _edit(source, edits), "explanation": "Escape every value before placing it in the page."}


def _assigned_from(function, predicate):
    for node in function.body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and predicate(ast.unparse(node.value)):
            return node.targets[0].id, node
    raise NoFix("the expected assignment was not found")


def fix_idor(source):
    """Refuses rows that belong to somebody else, with the same 404 as a missing row."""
    function = ast.parse(source).body[0]
    user, _ = _assigned_from(function, lambda text: "current_user(" in text)
    row, _ = _assigned_from(function, lambda text: text.endswith(".fetchone()"))
    missing = next((node for node in function.body if isinstance(node, ast.If) and ast.unparse(node.test) == f"{row} is None"), None)
    if missing is None:
        raise NoFix("no missing-row check to extend")
    check = (
        f'if {row}["user_id"] != {user}["id"] and {user}["role"] != "admin":\n'
        f"    {ast.unparse(missing.body[0])}"
    )
    return {"function": _edit(source, [_statement_after(source, missing, check)]),
            "explanation": "Check that the record belongs to the signed-in user. Others get the same 404 as a missing record."}


def fix_exfiltration(source):
    """Restricts a bulk listing to administrators."""
    function = ast.parse(source).body[0]
    user, node = _assigned_from(function, lambda text: "current_user(" in text)
    check = f'if {user}["role"] != "admin":\n    raise HTTPException(403, "Administrators only")'
    edits = [_statement_after(source, node, check)]
    if any(arg.arg == "limit" for arg in function.args.args):
        edits[0] = (*edits[0][:2], edits[0][2] + "\n" + " " * node.col_offset + "limit = max(1, min(limit, 100))")
    return {"function": _edit(source, edits),
            "explanation": "Only administrators may list customers, and one request returns at most 100."}


THROTTLE = '''LOGIN_FAILURES = {}
LOGIN_FAILURES_LOCK = threading.Lock()


def check_login_throttle(username, limit=5, window=60):
    with LOGIN_FAILURES_LOCK:
        recent = [at for at in LOGIN_FAILURES.get(username.lower(), []) if at > time.monotonic() - window]
        LOGIN_FAILURES[username.lower()] = recent
        if len(recent) >= limit:
            raise HTTPException(429, "Too many attempts, try again in a minute")


def record_login_failure(username):
    with LOGIN_FAILURES_LOCK:
        LOGIN_FAILURES.setdefault(username.lower(), []).append(time.monotonic())'''


def fix_brute_force(source):
    """Allows five failed sign-ins per account and minute."""
    function = ast.parse(source).body[0]
    name = re.search(r"\b(\w+)\.username\b", source)
    failure = next((node for node in ast.walk(function) if isinstance(node, ast.Raise) and "401" in ast.unparse(node)), None)
    if not name or failure is None:
        raise NoFix("no failed sign-in to count")
    at = _offsets(source)
    first = function.body[0]
    begin, fail = at(first.lineno, first.col_offset), at(failure.lineno, failure.col_offset)
    return {
        "imports": "import threading\nimport time",
        "helpers": THROTTLE,
        "function": _edit(source, [
            (begin, begin, f"check_login_throttle({name.group(0)})\n" + " " * first.col_offset),
            (fail, fail, f"record_login_failure({name.group(0)})\n" + " " * failure.col_offset),
        ]),
        "explanation": "Pause sign-in for an account after five failures in a minute.",
    }


ADDRESS_THROTTLE = '''ADDRESS_FAILURES = {}
ADDRESS_FAILURES_LOCK = threading.Lock()


def check_address_throttle(address, limit=15, window=60):
    with ADDRESS_FAILURES_LOCK:
        recent = [at for at in ADDRESS_FAILURES.get(address, []) if at > time.monotonic() - window]
        ADDRESS_FAILURES[address] = recent
        if address and len(recent) >= limit:
            raise HTTPException(429, "Too many attempts, try again in a minute")


def record_address_failure(address):
    with ADDRESS_FAILURES_LOCK:
        ADDRESS_FAILURES.setdefault(address, []).append(time.monotonic())'''


def fix_credential_stuffing(source):
    """Allows fifteen failed sign-ins per visitor address and minute, whatever the accounts are."""
    function = ast.parse(source).body[0]
    failure = next((node for node in ast.walk(function) if isinstance(node, ast.Raise) and "401" in ast.unparse(node)), None)
    if failure is None or not function.args.args or "x_forwarded_for" in source:
        raise NoFix("no failed sign-in to count")
    at, first, last = _offsets(source), function.body[0], function.args.args[-1]
    default = function.args.defaults[-1] if function.args.defaults else None
    after = default if default and default.end_lineno >= last.end_lineno else last
    begin, fail, end = at(first.lineno, first.col_offset), at(failure.lineno, failure.col_offset), at(after.end_lineno, after.end_col_offset)
    return {
        "imports": "import threading\nimport time",
        "helpers": ADDRESS_THROTTLE,
        "function": _edit(source, [
            (end, end, ', x_forwarded_for: str = Header(default="")'),
            (begin, begin, "check_address_throttle(x_forwarded_for)\n" + " " * first.col_offset),
            (fail, fail, "record_address_failure(x_forwarded_for)\n" + " " * failure.col_offset),
        ]),
        "explanation": "Pause sign-in for an address after fifteen failures in a minute, whichever accounts it tries.",
    }


def _given(function):
    """Names that hold what the visitor sent."""
    return {arg.arg for arg in function.args.args}


def _from_visitor(node, given):
    return any(isinstance(item, ast.Name) and item.id in given for item in ast.walk(node))


def fix_path_traversal(source):
    """f"{FOLDER}/{name}"  ->  the same, once name is known to be a plain file name"""
    function = ast.parse(source).body[0]
    given = _given(function)
    names = [ast.unparse(part.value) for node in ast.walk(function) if isinstance(node, ast.JoinedStr) and "/" in "".join(
        piece.value for piece in node.values if isinstance(piece, ast.Constant)) for part in node.values if isinstance(part, ast.FormattedValue) and _from_visitor(part.value, given)]
    if not names:
        raise NoFix("no path built from what the visitor sent")
    refusal = next((ast.get_source_segment(source, node) for node in ast.walk(function) if isinstance(node, ast.Raise) and "404" in ast.unparse(node)), 'raise HTTPException(404, "Not found")')
    first, at = function.body[0], _offsets(source)
    indent, begin = " " * first.col_offset, at(first.lineno, first.col_offset)
    guard = "".join(f'if not re.fullmatch(r"\\w[\\w. -]*", {name}):\n{indent}    {refusal}\n{indent}' for name in dict.fromkeys(names))
    return {"imports": "import re", "function": _edit(source, [(begin, begin, guard)]), "explanation": "Accept only plain file names, so that no path can leave the folder."}


def fix_command_injection(source):
    """f'grep "^{city}" file'  ->  "grep " + shlex.quote(f"^{city}") + " file\""""
    function = ast.parse(source).body[0]
    given, at, edits = _given(function), _offsets(source), []
    for call in ast.walk(function):
        if not isinstance(call, ast.Call):
            continue
        words = [item.value for item in call.args if isinstance(item, ast.Constant)]
        shell = "-c" in words or any(item.arg == "shell" and ast.unparse(item.value) == "True" for item in call.keywords) or ast.unparse(call.func) in ("os.system", "os.popen")
        for command in call.args if shell else ():
            if isinstance(command, ast.JoinedStr) and _from_visitor(command, given):
                edits.append((at(command.lineno, command.col_offset), at(command.end_lineno, command.end_col_offset), quoted_command(command, lambda value: _from_visitor(value, given))))
    if not edits:
        raise NoFix("no shell command built from what the visitor sent")
    return {"imports": "import shlex", "function": _edit(source, edits), "explanation": "Quote what the visitor sent, so that the shell reads it as one word."}


def quoted_command(command, theirs):
    """The f-string of a shell command as a sum of strings, with every word that holds the visitor's text quoted as a whole."""
    template, values = "", []
    for part in command.values:
        if isinstance(part, ast.Constant):
            template += part.value
        else:
            template += f"\0{len(values)}\0"
            values.append(part)

    def f_string(text):
        pieces = re.split(r"\0(\d+)\0", text)
        node = ast.JoinedStr([values[int(piece)] if index % 2 else ast.Constant(piece) for index, piece in enumerate(pieces) if piece])
        return ast.unparse(node) if len(pieces) > 1 else json.dumps(text, ensure_ascii=False)

    parts, last = [], 0
    for word in re.finditer(r"\"[^\"]*\"|'[^']*'|[^\s\"']+", template):
        inside = [values[int(number)] for number in re.findall(r"\0(\d+)\0", word[0])]
        if any(theirs(value) for value in inside):
            text = word[0][1:-1] if word[0][0] in "\"'" else word[0]
            parts += [f_string(template[last:word.start()])] if word.start() > last else []
            parts.append(f"shlex.quote({f_string(text)})")
            last = word.end()
    if last < len(template):
        parts.append(f_string(template[last:]))
    return " + ".join(parts)


def fix_prompt_injection(source):
    """model(f"rules... {text}")  ->  model(f"rules...", data=text)"""
    function = ast.parse(source).body[0]
    given, at, edits = _given(function), _offsets(source), []
    for call in ast.walk(function):
        prompt = call.args[0] if isinstance(call, ast.Call) and len(call.args) == 1 and not call.keywords else None
        if not isinstance(prompt, ast.JoinedStr) or getattr(call.func, "attr", "") == "execute":
            continue
        theirs = [part for part in prompt.values if isinstance(part, ast.FormattedValue) and _from_visitor(part.value, given)]
        if len(theirs) != 1:
            continue
        kept = [part for part in prompt.values if part is not theirs[0]]
        if isinstance(prompt.values[prompt.values.index(theirs[0]) - 1], ast.Constant):  # its label, such as "Customer: "
            label = prompt.values[prompt.values.index(theirs[0]) - 1]
            label.value = re.sub(r"\n[^\n]{0,40}:\s*$", "", label.value)
        rules = ast.unparse(ast.JoinedStr(kept))
        edits.append((at(prompt.lineno, prompt.col_offset), at(prompt.end_lineno, prompt.end_col_offset), f"{rules}, data={ast.unparse(theirs[0].value)}"))
    if not edits:
        raise NoFix("no prompt with the visitor's text pasted into it")
    return {"function": _edit(source, edits), "explanation": "Hand the visitor's text to the model as data, apart from its instructions."}


def fix_auth_bypass(source):
    """if user is no admin and header is not "admin": refuse  ->  if user is no admin: refuse"""
    function = ast.parse(source).body[0]
    at, edits = _offsets(source), []
    defaults = dict(zip([arg.arg for arg in function.args.args][-len(function.args.defaults):], function.args.defaults)) if function.args.defaults else {}
    claimed = {name for name, value in defaults.items() if re.match(r"(Header|Query|Cookie)\(", ast.unparse(value)) and name != "authorization"}
    for node in ast.walk(function):
        if isinstance(node, ast.If) and isinstance(node.test, ast.BoolOp) and isinstance(node.test.op, ast.And) and any(isinstance(item, ast.Raise) for item in node.body):
            kept = [value for value in node.test.values if not _from_visitor(value, claimed)]
            if kept and len(kept) < len(node.test.values):
                edits.append((at(node.test.lineno, node.test.col_offset), at(node.test.end_lineno, node.test.end_col_offset), " and ".join(ast.get_source_segment(source, value) for value in kept)))
    if not edits:
        raise NoFix("no access check that believes the request")
    return {"function": _edit(source, edits), "explanation": "Decide by the signed-in user alone. What the request claims about itself no longer counts."}


FIXES = {
    "sqli": fix_sqli, "xss": fix_xss, "idor": fix_idor, "exfiltration": fix_exfiltration, "brute_force": fix_brute_force,
    "credential_stuffing": fix_credential_stuffing, "path_traversal": fix_path_traversal, "command_injection": fix_command_injection,
    "prompt_injection": fix_prompt_injection, "auth_bypass": fix_auth_bypass,
}


def propose(attack_type, handler_source):
    if attack_type not in FIXES:
        raise NoFix(f"no rule-based fix for {attack_type}")
    return {"imports": "", "helpers": "", **FIXES[attack_type](handler_source)}

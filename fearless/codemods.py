"""Rule-based code fixes, used when no LLM is configured or its patches fail.

These are real source transformations, not canned answers: each one looks for the
vulnerable pattern in the handler it is given and edits only that spot. Results go
through the same policy check and sandbox as an LLM patch, and the dashboard labels
them "codemod" so nobody mistakes them for model output.
"""
import ast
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


FIXES = {
    "sqli": fix_sqli, "xss": fix_xss, "idor": fix_idor,
    "exfiltration": fix_exfiltration, "brute_force": fix_brute_force,
}


def propose(attack_type, handler_source):
    if attack_type not in FIXES:
        raise NoFix(f"no rule-based fix for {attack_type}")
    return {"imports": "", "helpers": "", **FIXES[attack_type](handler_source)}

"""Reads and edits the protected app's source code.

The Surgeon never edits files freely. It proposes one replacement function, and
this module finds the vulnerable handler, checks the proposal against a strict
policy, splices it in and produces the diff.
"""
import ast
import builtins
import difflib
import re
import symtable
from dataclasses import dataclass

ALLOWED_IMPORTS = {
    "collections", "datetime", "fastapi", "fastapi.responses", "hashlib", "hmac", "html", "math",
    "re", "secrets", "shlex", "sqlite3", "threading", "time", "typing", "urllib.parse",
}
FORBIDDEN_NAMES = {
    "eval", "exec", "compile", "open", "input", "globals", "locals", "vars", "getattr", "setattr", "delattr",
    "breakpoint", "os", "sys", "subprocess", "socket", "shutil", "importlib", "builtins", "ctypes", "pickle",
}


class PatchRejected(Exception):
    """The proposed code breaks the patch policy."""


@dataclass
class Handler:
    name: str
    method: str
    route: str
    source: str
    start: int  # first line, decorators included (1-based)
    end: int

    def path_params(self, path):
        pattern = re.sub(r"\{(\w+)[^}]*\}", r"(?P<\1>[^/]+)", self.route)
        match = re.fullmatch(pattern, path)
        return match.groupdict() if match else None


def fill_route(route, params):
    """The path of a page, with the numbers and names of a captured request in it."""
    return re.sub(r"\{(\w+)[^}]*\}", lambda match: params.get(match.group(1), "1"), route)


def handlers(source):
    lines = source.splitlines(keepends=True)
    found = []
    for node in ast.parse(source).body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            if (
                isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)
                and decorator.func.attr in ("get", "post", "put", "patch", "delete")
                and decorator.args and isinstance(decorator.args[0], ast.Constant)
            ):
                start = min(item.lineno for item in node.decorator_list)
                text = "".join(lines[start - 1:node.end_lineno])
                found.append(Handler(node.name, decorator.func.attr.upper(), decorator.args[0].value, text, start, node.end_lineno))
    return found


def find_handler(source, method, path):
    matches = [item for item in handlers(source) if item.method == method and item.path_params(path) is not None]
    # A literal route such as /api/orders/export wins over /api/orders/{id}.
    return min(matches, key=lambda item: item.route.count("{"), default=None)


def text_fields(source, entry):
    """The fields of a page that take any text, as (where, name), and a harmless request with all of them."""
    tree = ast.parse(source)
    node = next(item for item in tree.body if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == entry.name)
    bodies = {item.name: [line.target.id for line in item.body if isinstance(line, ast.AnnAssign) and isinstance(line.target, ast.Name) and ast.unparse(line.annotation).startswith("str")]
              for item in tree.body if isinstance(item, ast.ClassDef)}
    fields, defaults = [], dict(zip([argument.arg for argument in node.args.args][::-1], node.args.defaults[::-1]))
    for argument in node.args.args:
        kind, default = ast.unparse(argument.annotation) if argument.annotation else "", defaults.get(argument.arg)
        if "{" + argument.arg in entry.route:
            continue
        if kind in bodies:
            fields += [("json", name) for name in bodies[kind]]
        elif kind.startswith("str") and default is not None and ast.unparse(default).startswith("Header("):
            fields += [("header", argument.arg.replace("_", "-"))] if argument.arg != "authorization" else []
        elif kind.startswith("str"):
            fields.append(("query", argument.arg))
    request = {"method": entry.method, "path": fill_route(entry.route, {}), "authenticated": True, "json": {name: "x" for where, name in fields if where == "json"} or None,
               "query": {name: "x" for where, name in fields if where == "query"}, "sent": {}}
    return fields, request


def handler_named(source, name):
    return next((item for item in handlers(source) if item.name == name), None)


def stored_sinks(source, entry):
    """HTML pages that display the table this handler writes to (stored XSS)."""
    tables = set(re.findall(r"INSERT\s+INTO\s+(\w+)", entry.source, re.I))
    return [
        item for item in handlers(source)
        if "HTMLResponse" in item.source and any(re.search(rf"FROM\s+{table}\b", item.source, re.I) for table in tables)
    ]


def _signature(node):
    return node.name, [ast.unparse(item) for item in node.decorator_list], [arg.arg for arg in node.args.args]


def check_policy(imports, helpers, function, original):
    """Refuses code the Surgeon has no business writing, whoever talked it into writing it."""
    try:
        tree = ast.parse("\n".join([imports, helpers, function]))
        new = ast.parse(function).body
    except SyntaxError as error:
        raise PatchRejected(f"not valid Python: {error.msg}, in this line: {(error.text or '').strip()[:200]}") from error
    old = ast.parse(original).body[0]
    if len(new) != 1 or not isinstance(new[0], type(old)):
        raise PatchRejected("the function section must hold exactly one function")
    if ast.dump(new[0]) == ast.dump(old):
        raise PatchRejected("the function is the same as before")
    old_name, old_decorators, old_args = _signature(old)
    new_name, new_decorators, new_args = _signature(new[0])
    if (new_name, new_decorators) != (old_name, old_decorators):
        raise PatchRejected("the function name and route must not change")
    if [arg for arg in new_args if arg in old_args] != old_args:
        raise PatchRejected("existing parameters must be kept")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules = [item.name for item in node.names]
        elif isinstance(node, ast.ImportFrom):
            modules = [node.module or "."]
        else:
            modules = []
        for module in modules:
            if module not in ALLOWED_IMPORTS:
                raise PatchRejected(f"import of {module} is not allowed")
        if isinstance(node, ast.Name) and (node.id in FORBIDDEN_NAMES or node.id.startswith("__")):
            raise PatchRejected(f"use of {node.id} is not allowed")
        if isinstance(node, ast.Attribute) and node.attr.startswith("__"):
            raise PatchRejected(f"use of {node.attr} is not allowed")
    for node in ast.parse(helpers).body:
        if not isinstance(node, (ast.FunctionDef, ast.Assign, ast.AnnAssign, ast.Import, ast.ImportFrom)):
            raise PatchRejected("helpers may only define functions and constants")
    for node in ast.parse(imports).body:
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            raise PatchRejected("the imports section may only hold imports")


def unknown_names(source):
    """Names the code uses without defining or importing them. Each would crash the app when it is reached."""
    module = symtable.symtable(source, "app", "exec")
    known = {symbol.get_name() for symbol in module.get_symbols() if symbol.is_assigned() or symbol.is_imported() or symbol.is_namespace()}
    known |= set(dir(builtins)) | {"__file__"}
    unknown, tables = set(), [module]
    while tables:
        table = tables.pop()
        tables += table.get_children()
        unknown |= {symbol.get_name() for symbol in table.get_symbols()
                    if symbol.is_referenced() and (table is module or symbol.is_global()) and symbol.get_name() not in known}
    return unknown


def splice(source, handler_name, imports="", helpers="", function=""):
    """Returns the source with the handler replaced and its imports and helpers added."""
    handler = handler_named(source, handler_name)
    if handler is None:
        raise PatchRejected(f"handler {handler_name} no longer exists")
    lines = source.splitlines()
    block = function.strip().splitlines()
    if helpers.strip() and helpers.strip() not in source:
        block = helpers.strip().splitlines() + ["", ""] + block
    lines[handler.start - 1:handler.end] = block
    new_imports = [line for line in imports.strip().splitlines() if line.strip() and line.strip() not in lines]
    if new_imports:
        first = next(i for i, line in enumerate(lines) if line.startswith(("import ", "from ")))
        lines[first:first] = new_imports
    result = "\n".join(lines) + "\n"
    missing = unknown_names(result) - unknown_names(source)
    if missing:
        raise PatchRejected(f"the code uses {', '.join(sorted(missing))} without defining or importing it")
    return result


def unified_diff(before, after, path="target_app/app.py"):
    return "".join(difflib.unified_diff(
        before.splitlines(keepends=True), after.splitlines(keepends=True), f"a/{path}", f"b/{path}"
    ))

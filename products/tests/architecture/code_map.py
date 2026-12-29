"""Reads the product code as text and answers four questions: who imports whom, who uses a private member of whom, who runs SQL on whose table, who uses whose table definition.

What cannot be read from the text (a module, a member or a table whose name is put together when the code runs) is a finding of its own, see unreadable().
Nothing is imported or run. Owners are not listed by hand: a table belongs to the module that has its CREATE TABLE, a private member belongs to the module that defines it.
Every function takes {module name: source text}, so that a test can ask the same questions about a wrong example.

A tool reaches another tool in one way: a function in its other_tools.py that loads the api.py of that tool, `vault().get(…)`. Both are followed to the module
that defines the member, so neither hides a cycle, a private member or a table. The table COMMANDS of a cli.py counts as imports of the modules that it names."""
from __future__ import annotations

import ast
import re
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[2]
FOLDERS = ("frameworks", "packages")


def sources() -> dict[str, str]:
    """{"tool_gateway.call_gateway": text} of the shared parts and of all tools. A package is named after its folder. The support for tests is not part of a product."""
    out = {}
    for src in sorted(p for d in FOLDERS for p in (TOOLS / d).glob("*/src") if p.parent.name != "tool-testing"):
        for f in sorted(src.rglob("*.py")):
            parts = f.relative_to(src).with_suffix("").parts
            out[".".join(parts[:-1] if parts[-1] == "__init__" else parts)] = f.read_text(encoding="utf-8")
    return dict(sorted(out.items()))


def _private(name: str) -> bool:
    return name.startswith("_") and not (name.startswith("__") and name.endswith("__"))


LOADERS = ("importlib", "runpy", "pkgutil", "imp", "zipimport")
HARMLESS = ("importlib.metadata", "importlib.resources")
RUNS_TEXT = ("exec", "eval", "compile", "__import__")   # as a call; `re.compile` is an attribute of a module and not meant
NAMESPACES = ("globals", "locals", "vars")


def _loads_by_name(n) -> str:
    """How this node gets at a module without an import statement that names it, or ""."""
    if isinstance(n, ast.Import):
        return next((a.name for a in n.names if a.name.split(".")[0] in LOADERS and a.name not in HARMLESS), "")
    if isinstance(n, ast.ImportFrom) and not n.level:
        base = n.module or ""
        if base.split(".")[0] in LOADERS and base not in HARMLESS and any(f"{base}.{a.name}" not in HARMLESS for a in n.names):
            return base
        return next((f"{base}.{a.name}" for a in n.names if base == "builtins" and a.name in (*RUNS_TEXT, *NAMESPACES) or (base, a.name) == ("sys", "modules")), "")
    if isinstance(n, ast.Name) and n.id == "__import__" or isinstance(n, ast.Attribute) and n.attr == "__import__":
        return "__import__"
    if isinstance(n, ast.Attribute) and ast.unparse(n) == "sys.modules":
        return "sys.modules"
    return ""


class Module:
    def __init__(self, name: str, text: str, all_names: set[str]):
        self.name, self.tree, self.all = name, ast.parse(text), all_names
        self.package = name if any(n.startswith(name + ".") for n in all_names) else name.rpartition(".")[0]
        self.targets: set[str] = set()        # modules that this one imports, wherever the import stands
        self.modules: dict[str, str] = {}     # local name → module
        self.members: dict[str, tuple] = {}   # local name → (module, member)
        self.dynamic = False
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    if self._known(a.name):
                        self._add(a.name)
                        self.modules[a.asname or a.name] = a.name
            elif isinstance(n, ast.ImportFrom):
                base = n.module or ""
                if n.level:
                    up = self.package.split(".")[:len(self.package.split(".")) - n.level + 1]
                    base = ".".join(up + ([n.module] if n.module else []))
                for a in n.names:
                    if f"{base}.{a.name}" in all_names:
                        self._add(f"{base}.{a.name}")
                        self.modules[a.asname or a.name] = f"{base}.{a.name}"
                    elif base in all_names:
                        self._add(base)
                        self.members[a.asname or a.name] = (base, a.name)
            self.dynamic |= bool(_loads_by_name(n))
        named = [(t.id, n.value) for n in ast.walk(self.tree) if isinstance(n, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and isinstance(n.value, (ast.Name, ast.Attribute))
                 for t in (n.targets if isinstance(n, ast.Assign) else [n.target]) if isinstance(t, ast.Name)]
        while more := {local: owner for local, value in named if local not in self.modules and (owner := self.module_of(value))}:
            self.modules |= more  # `other = gate` is a second name of the module
        self.bound: dict[int, dict[str, list]] = {}
        self.tools: dict[str, str] = {}       # local name of a function of other_tools.py → the api module that it returns, see read()
        if name.endswith(".cli"):
            for m in _command_modules(self.tree):
                self._add(f"{self.package}.{m}")
        if self.dynamic:  # a module that loads by name: every text in it that is a module counts as an import
            for _, text in _texts(self.tree):
                for one in (text, text.partition(LATER)[0], text.rpartition(LATER)[2]):
                    for t in (one, f"{self.package}.{one}"):
                        if self._known(t):
                            self._add(t)

    def _known(self, name: str) -> bool:
        return name in self.all

    def _add(self, name: str) -> None:
        if name != self.name:
            self.targets.add(name)

    def module_of(self, node) -> str | None:
        """The module that an expression such as `gate` or `tool_gateway.call_gateway` stands for."""
        if isinstance(node, ast.Name):
            return self.modules.get(node.id)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and not node.args and not node.keywords:
            return self.tools.get(node.func.id)
        if isinstance(node, ast.Attribute):
            dotted = ast.unparse(node)
            return self.modules.get(dotted) or (dotted if dotted in self.all and dotted.split(".")[0] in {m.split(".")[0] for m in self.modules} else None)
        return None

    def defined(self) -> set[str]:
        """Every name that this module gives a value, also as an attribute (`self._x = …`)."""
        out = set()
        for n in ast.walk(self.tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                out.add(n.name)
            elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                out.add(n.id)
            elif isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Store):
                out.add(n.attr)
        return out


def _command_modules(tree) -> list[str]:
    """The modules that the table COMMANDS of a cli.py names: {"scan": ("component_scan", "help"), …}."""
    table = next((n.value for n in tree.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "COMMANDS" for t in n.targets)), None)
    return [v.elts[0].value for v in table.values if isinstance(v, ast.Tuple) and isinstance(v.elts[0], ast.Constant)] if isinstance(table, ast.Dict) else []


OTHER = ".other_tools"
INTERFACE = re.compile(r"\w+\.(?:\w+_)?api")  # what a tool offers to other tools: api.py, or offboarding_api.py for one part of it


def accessor(f) -> tuple[str, str | None] | None:
    """(interface module, name of the tool when it may be missing) for a function of an other_tools.py. There are exactly two forms:

    def vault():                                         def vault():
        from credential_management import api                with optional("credential-management"):
        return api                                               from credential_management import api
                                                             return api"""
    if not isinstance(f, ast.FunctionDef) or len(f.body) != 2 or not isinstance(r := f.body[1], ast.Return) or not isinstance(r.value, ast.Name):
        return None
    first, tool = f.body[0], None
    if isinstance(first, ast.With) and len(first.items) == 1 and len(first.body) == 1 and isinstance(call := first.items[0].context_expr, ast.Call) \
            and isinstance(call.func, ast.Name) and call.func.id == "optional" and len(call.args) == 1 and isinstance(call.args[0], ast.Constant):
        first, tool = first.body[0], str(call.args[0].value)
    if not isinstance(first, ast.ImportFrom) or first.level or [(a.name, a.asname) for a in first.names] != [(r.value.id, None)]:
        return None
    module = f"{first.module}.{r.value.id}"
    return (module, tool) if INTERFACE.fullmatch(module) and tool in (None, first.module.replace("_", "-")) else None


def accessors(m: Module) -> dict[str, str]:
    """The functions of an other_tools.py: name → interface module."""
    return {f.name: found[0] for f in m.tree.body if (found := accessor(f))}


def read(src: dict[str, str]) -> dict[str, Module]:
    mods = {name: Module(name, text, set(src)) for name, text in src.items()}
    known = {name: accessors(m) for name, m in mods.items() if name.endswith(OTHER)}
    for m in mods.values():
        m.tools = {local: api for local, (owner, f) in m.members.items() if (api := known.get(owner, {}).get(f)) in mods}
    return mods


def origin(mods: dict[str, Module], owner: str, member: str) -> tuple[str, str]:
    """Where a member is defined, when the module only passes it on, as every api.py does."""
    seen = set()
    while (owner, member) not in seen and owner in mods and member in mods[owner].members and mods[owner].members[member][0] in mods:
        seen.add((owner, member))
        owner, member = mods[owner].members[member]
    return owner, member


def foreign_members(mods: dict[str, Module], m: Module) -> set[tuple[str, str]]:
    """(api module, member) of every use of another tool. A use without a member counts as the whole api."""
    out = set()
    for n in ast.walk(m.tree):
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Call) and (api := m.module_of(n.value)):
            out.add((api, n.attr))
    named = {id(n.value.func) for n in ast.walk(m.tree) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Call) and m.module_of(n.value)}
    return out | {(m.tools[n.id], "") for n in ast.walk(m.tree) if isinstance(n, ast.Name) and n.id in m.tools and id(n) not in named}


# ---------- 1. imports ----------

def imports(src: dict[str, str]) -> dict[str, set[str]]:
    """module → modules that it uses. A use of another tool counts for the module that uses it and the one that defines the member; other_tools.py has no imports of its own then."""
    mods = read(src)
    out = {name: set() if name.endswith(OTHER) and accessors(m) else set(m.targets) for name, m in mods.items()}
    for name, m in mods.items():
        out[name] |= {origin(mods, api, member)[0] if member else api for api, member in foreign_members(mods, m)} - {name}
    return out


def loads(src: dict[str, str]) -> dict[str, set[str]]:
    """module → modules that Python loads for it at the latest when its functions run: the api.py of another tool loads everything that it offers."""
    mods = read(src)
    out = {name: set() if name.endswith(OTHER) and accessors(m) else set(m.targets) for name, m in mods.items()}
    for name, m in mods.items():
        out[name] |= {api for api, _ in foreign_members(mods, m)}
        out[name] |= {".".join(x.split(".")[:i]) for x in {name, *out[name]} for i in range(1, x.count(".") + 1)} & set(src) - {name}
    return out


def cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    """Every simple cycle once, starting at its first name in the alphabet. Only inside strongly connected parts, so that a graph without cycles is quick."""
    reach = {}
    for a in graph:
        seen, todo = set(), [a]
        while todo:
            for b in graph.get(todo.pop(), ()):
                if b not in seen:
                    seen.add(b)
                    todo.append(b)
        reach[a] = seen
    out = []

    def walk(path):
        for b in sorted(graph.get(path[-1], ())):
            if b == path[0]:
                out.append([*path, b])
            elif b > path[0] and b not in path and path[0] in reach.get(b, ()):
                walk([*path, b])
    for a in sorted(graph):
        if a in reach[a]:
            walk([a])
    return out


# ---------- 2. private members ----------

def _reached(mods: dict[str, Module], m: Module, node) -> str | None:
    """Like module_of, also through the import of another module: `a.b` where a imports b."""
    if (owner := m.module_of(node)) or not isinstance(node, ast.Attribute):
        return owner
    via = _reached(mods, m, node.value)
    return mods[via].modules.get(node.attr) if via else None


def private_uses(src: dict[str, str]) -> list[str]:
    """`from x import _y`, `x._y`, a method or attribute `_y` of an object or a parent class of another module, and getattr(x, "_y")."""
    mods = read(src)
    defines = {name: {d for d in m.defined() if _private(d)} for name, m in mods.items()}
    out = []
    for name, m in mods.items():
        for local, (owner, member) in m.members.items():
            if _private(member):
                out.append((name, 0, f"import {owner}.{member}"))
            elif (target := mods[owner].modules.get(member)):  # `from .a import b`, where a only imported b: the way of a private use of b
                m.modules.setdefault(local, target)
        overridden = {id(f) for c in ast.walk(m.tree) if isinstance(c, ast.ClassDef) for b in c.bases for f in c.body
                      if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and _private(f.name) and _foreign_base(m, b, f.name, defines)}
        for n in ast.walk(m.tree):
            member = None
            if isinstance(n, ast.Attribute) and _private(n.attr):
                member, on = n.attr, n.value
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("getattr", "setattr", "hasattr") and len(n.args) > 1 and isinstance(n.args[1], ast.Constant) and _private(str(n.args[1].value)):
                member, on = n.args[1].value, n.args[0]
            elif id(n) in overridden:
                out.append((name, n.lineno, f"overrides {n.name} of a class of another module"))
            if not member:
                continue
            owner = _reached(mods, m, on)
            up = isinstance(on, ast.Call) and isinstance(on.func, ast.Name) and on.func.id == "super"
            if owner and owner != name:
                out.append((name, n.lineno, f"{owner}.{member}"))
            elif up or member not in defines[name]:
                owners = [o for o in defines if o != name and member in defines[o] and (o in m.targets)]
                if owners:
                    out.append((name, n.lineno, f"{'super()' if up else ast.unparse(on)}.{member} of {', '.join(owners)}"))
    return [f"{a}:{line} {what}" for a, line, what in sorted(set(out))]


def _foreign_base(m: Module, base, method: str, defines) -> bool:
    if isinstance(base, ast.Name):
        owner = m.members.get(base.id, (None,))[0]
    else:
        owner = m.module_of(base.value) if isinstance(base, ast.Attribute) else None
    return bool(owner) and owner != m.name and method in defines.get(owner, ())


# ---------- 3. tables ----------

CREATE = re.compile(r"\bCREATE\s+(?:TEMP(?:ORARY)?\s+|VIRTUAL\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[\"'`\[]?(\w+)", re.I)
USE = re.compile(r"\b(FROM|JOIN|UPDATE(?:\s+OR\s+\w+)?|INTO|(?:ALTER|DROP)\s+TABLE(?:\s+IF\s+EXISTS)?|INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?\w+\s+ON|TRIGGER\s[^;]*?\sON)\s+((?:[\"'`\[]?\w+[\"'`\]]?(?:\s+(?:AS\s+)?\w+)?\s*,\s*)*[\"'`\[]?\w+)", re.I)
SQL = re.compile(r"\s*(SELECT|INSERT|UPDATE|DELETE|WITH|REPLACE|CREATE|ALTER|DROP)\b", re.I)
UPPER = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|FROM|JOIN|INTO|WHERE)\b")


LATER = "\0"  # stands in a text for a part that is known only when the code runs


def _text(n, done: set[int]) -> str:
    """The text of one expression. `done` gets every node that is part of it."""
    done.add(id(n))
    if isinstance(n, ast.Constant):
        return n.value if isinstance(n.value, str) else LATER
    if isinstance(n, ast.JoinedStr):
        return "".join(_text(v, done) for v in n.values)
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
        return _text(n.left, done) + _text(n.right, done)
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mod) and isinstance(n.left, (ast.Constant, ast.JoinedStr, ast.BinOp)):
        return re.sub(r"%(?:\(\w+\))?s", LATER, _text(n.left, done))
    if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Constant) and isinstance(n.func.value.value, str):
        if n.func.attr == "format":
            done.add(id(n.func.value))
            return re.sub(r"\{[^{}]*\}", LATER, n.func.value.value)
        if n.func.attr == "join" and len(n.args) == 1 and isinstance(n.args[0], (ast.List, ast.Tuple)):
            done.add(id(n.func.value))
            return n.func.value.value.join(_text(x, done) for x in n.args[0].elts)
    done.discard(id(n))  # nothing was read here, so what is inside is still to be looked at
    return LATER


def _texts(tree):
    """(line, text) of every string. An f-string is one text, and so is text that `+`, `%`, format() or join() of a list puts together."""
    done: set[int] = set()
    for n in ast.walk(tree):  # parents come before children
        if id(n) not in done and (isinstance(n, (ast.JoinedStr, ast.BinOp, ast.Call)) or isinstance(n, ast.Constant) and isinstance(n.value, str)):
            text = _text(n, done)
            if text.strip(LATER + " "):
                yield n.lineno, text


def table_owners(src: dict[str, str]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for name, text in src.items():
        for _, t in _texts(ast.parse(text)):
            for table in CREATE.findall(t):
                out.setdefault(table.lower(), set()).add(name)
    return out


NAME_OF_TABLE = r"\b(?:FROM|JOIN|INTO|UPDATE(?:\s+OR\s+\w+)?|TABLE(?:\s+IF\s+(?:NOT\s+)?EXISTS)?)\s+"
NAMED_LATER = re.compile(NAME_OF_TABLE + r"(?:[\"'`\[]?\w*" + LATER + r"|$)", re.I)  # the name of the table, or a part of it, is put in when the code runs


def _bindings(m: Module, scope, name: str) -> list:
    """What `name` can be in this function or module: assigned values, and what a loop goes over."""
    if id(scope) not in m.bound:
        m.bound[id(scope)] = _all_bindings(scope)
    return m.bound[id(scope)].get(name, [])


def _all_bindings(scope) -> dict[str, list]:
    out: dict[str, list] = {}
    for n in ast.walk(scope):
        targets, value = (n.targets, n.value) if isinstance(n, ast.Assign) else ([n.target], n.value) if isinstance(n, (ast.AnnAssign, ast.NamedExpr)) else \
            ([n.target], n.iter) if isinstance(n, (ast.For, ast.comprehension)) else ([], None)
        for t in {t.id for x in targets for t in ast.walk(x) if isinstance(t, ast.Name)} if value is not None else ():
            out.setdefault(t, []).append(value)
    return out


def _parameters(f) -> set[str]:
    return {a.arg for a in (*f.args.posonlyargs, *f.args.args, *f.args.kwonlyargs, f.args.vararg, f.args.kwarg) if a} if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) else set()


def _values(mods, m: Module, function, node, seen: frozenset = frozenset()) -> tuple[set[str], bool]:
    """(texts that this expression can hold, all of it could be read). Follows names to their assignments, also into the module that they are imported from."""
    texts, whole = {t for _, t in _texts(node)}, True
    for n in ast.walk(node):
        if isinstance(n, ast.Attribute) and (owner := m.module_of(n.value)):
            owner, member = origin(mods, owner, n.attr)
            key, places = (owner, member), [(mods[owner], None, v) for v in _bindings(mods[owner], mods[owner].tree, member)]
        elif isinstance(n, ast.Name) and n.id not in m.modules:
            local = _bindings(m, function, n.id) if function else []
            if not local and n.id in _parameters(function):
                whole = False
                continue
            if not local and n.id in m.members:
                owner, member = origin(mods, *m.members[n.id])
                key, places = (owner, member), [(mods[owner], None, v) for v in _bindings(mods[owner], mods[owner].tree, member)]
            else:
                key, places = (m.name, n.id), [(m, function if local else None, v) for v in local or _bindings(m, m.tree, n.id)]
        else:
            continue
        if key in seen:
            continue
        if not places:
            whole = False
        for where, scope, value in places:
            more, ok = _values(mods, where, scope, value, seen | {key})
            texts |= more
            whole &= ok and bool(more)
    return texts, whole


def _pieces(function_or_module):
    """(expression, its text) of every SQL text in which the name of a table is put in later."""
    done: set[int] = set()
    for n in ast.walk(function_or_module):  # parents come before children
        if isinstance(n, (ast.JoinedStr, ast.BinOp, ast.Call, ast.Constant)) and id(n) not in done:
            text = _text(n, done)
            if SQL.match(text) and NAMED_LATER.search(text):
                yield n, text


def _functions(tree):
    """(name, node) of every function, and of the code outside of them."""
    out = [(f.name, f) for f in ast.walk(tree) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))]
    return out + [("", ast.Module([n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))], []))]


def _named_later(src) -> list[tuple[str, str, int, set[str], bool]]:
    """(module, function, line, texts that can become the name, all could be read)."""
    mods, out = read(src), []
    for name, m in mods.items():
        for function, node in _functions(m.tree):
            for n, text in _pieces(node):
                texts, whole = _values(mods, m, node, n)
                if not NAMED_LATER.search(re.sub(r"(?<=\w)" + LATER, " ", text)) and (rest := texts - {text}) and all(t[:1].isspace() for t in rest):
                    continue  # the name is complete, and what follows it starts with a space: "FROM alerts" + " WHERE …"
                out.append((name, function, n.lineno, texts, whole and any(re.fullmatch(r"\w+", t) for t in texts)))
    return out


def foreign_sql(src: dict[str, str], known=()) -> list[str]:
    """SQL on a table of another module, also when the name comes from a variable, a loop, a constant of the module or an imported constant.
    `known`: functions, as "module.function", whose names that are put in later have a reason in the test."""
    owners, out = table_owners(src), []
    for name, function, line, texts, _ in _named_later(src):
        if f"{name}.{function}" in known:
            continue
        out += [f"{name}:{line} names {t} of {', '.join(sorted(owners[t.lower()]))}" for t in sorted(texts) if t.lower() in owners and name not in owners[t.lower()]]
    for name, text in src.items():
        for line, t in _texts(ast.parse(text)):
            if not (SQL.match(t) or UPPER.search(t)):
                continue
            for verb, names in USE.findall(t):
                for part in names.split(","):
                    table = re.match(r"\W*(\w+)", part)[1].lower()
                    if table in owners and name not in owners[table]:
                        out.append(f"{name}:{line} {re.sub(r'\s+', ' ', verb.upper())} {table} of {', '.join(sorted(owners[table]))}")
    return sorted(set(out))


# ---------- what the text does not say ----------

def unreadable(src: dict[str, str]) -> list[str]:
    """Forms that these functions cannot follow, as "module.function form". Each one could hide what the rules above forbid, so each needs a reason in the test."""
    out = []
    for name, m in read(src).items():
        for function, node in _functions(m.tree):
            inner = {id(x) for f in ast.walk(node) if f is not node and isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) for x in ast.walk(f)}
            for n in ast.walk(node):
                if id(n) in inner:
                    continue
                form = _loads_by_name(n)
                if isinstance(n, ast.Call):
                    called = ast.unparse(n.func).removeprefix("builtins.")
                    if called in RUNS_TEXT + NAMESPACES:
                        form = f"{called}()"
                    elif called.rpartition(".")[2] in ("getattr", "setattr", "hasattr", "delattr") and len(n.args) > 1 and not isinstance(n.args[1], ast.Constant):
                        form = f"{called}({ast.unparse(n.args[0])}, {ast.unparse(n.args[1])})"
                    elif called.rpartition(".")[2] in ("attrgetter", "methodcaller"):
                        form = f"{called}()"
                elif isinstance(n, ast.Attribute) and n.attr in ("__dict__", "__getattribute__", "__globals__", "__subclasses__"):
                    form = ast.unparse(n)
                elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id in ("getattr", "setattr", "exec", "eval") and not any(isinstance(c, ast.Call) and c.func is n for c in ast.walk(node)):
                    form = f"{n.id} under another name"
                if form:
                    out.append(f"{name}.{function} {form}".replace(". ", " "))
    out += [f"{name}.{function} SQL".replace(". ", " ") for name, function, _, _, whole in _named_later(src) if not whole]
    return sorted(set(out))


# ---------- 4. table definitions ----------

def foreign_schemas(src: dict[str, str]) -> list[str]:
    """A name whose value holds a CREATE TABLE, used in a module that did not write it."""
    mods, out = read(src), []
    holds = {}
    for name, m in mods.items():
        found: set[str] = set()
        while True:  # SCHEMA = OTHER + "…" holds it too
            before = len(found)
            for n in m.tree.body:
                if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None and (
                        any(CREATE.search(t) for _, t in _texts(n.value)) or any(isinstance(x, ast.Name) and x.id in found for x in ast.walk(n.value))):
                    found |= {t.id for t in (n.targets if isinstance(n, ast.Assign) else [n.target]) if isinstance(t, ast.Name)}
            if len(found) == before:
                break
        holds[name] = found
    for name, m in mods.items():
        for owner, member in (origin(mods, *x) for x in m.members.values()):
            if member in holds.get(owner, ()):
                out.append(f"{name} imports {owner}.{member}")
        for n in ast.walk(m.tree):
            if isinstance(n, ast.Attribute) and (via := m.module_of(n.value)):
                owner, member = origin(mods, via, n.attr)
                if owner != name and member in holds.get(owner, ()):
                    out.append(f"{name}:{n.lineno} uses {owner}.{member}")
    return out

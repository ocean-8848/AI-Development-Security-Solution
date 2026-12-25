"""Reads the product code as text and answers four questions: who imports whom, who uses a private member of whom, who runs SQL on whose table, who uses whose table definition.

Nothing is imported or run. Owners are not listed by hand: a table belongs to the module that has its CREATE TABLE, a private member belongs to the module that defines it.
Every function takes {module name: source text}, so that a test can ask the same questions about a wrong example."""
from __future__ import annotations

import ast
import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src"


def sources() -> dict[str, str]:
    """{"adss.gate": text}. A package is named after its folder."""
    out = {}
    for f in sorted(SRC.rglob("*.py")):
        parts = f.relative_to(SRC).with_suffix("").parts
        out[".".join(parts[:-1] if parts[-1] == "__init__" else parts)] = f.read_text(encoding="utf-8")
    return out


def _private(name: str) -> bool:
    return name.startswith("_") and not (name.startswith("__") and name.endswith("__"))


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
                    self.dynamic |= a.name.split(".")[0] in ("importlib", "runpy", "pkgutil") and a.name not in ("importlib.metadata", "importlib.resources")
            elif isinstance(n, ast.ImportFrom):
                base = n.module or ""
                if n.level:
                    up = self.package.split(".")[:len(self.package.split(".")) - n.level + 1]
                    base = ".".join(up + ([n.module] if n.module else []))
                self.dynamic |= base == "importlib" and any(a.name == "import_module" for a in n.names) or base in ("runpy", "pkgutil")
                for a in n.names:
                    if f"{base}.{a.name}" in all_names:
                        self._add(f"{base}.{a.name}")
                        self.modules[a.asname or a.name] = f"{base}.{a.name}"
                    elif base in all_names:
                        self._add(base)
                        self.members[a.asname or a.name] = (base, a.name)
            elif isinstance(n, ast.Name) and n.id == "__import__":
                self.dynamic = True
        if self.dynamic:  # a module that loads by name: every text in it that is a module counts as an import
            for n in ast.walk(self.tree):
                if isinstance(n, ast.Constant) and isinstance(n.value, str):
                    for t in (n.value, f"{self.package}.{n.value}"):
                        if self._known(t):
                            self._add(t)

    def _known(self, name: str) -> bool:
        return name in self.all

    def _add(self, name: str) -> None:
        if name != self.name:
            self.targets.add(name)

    def module_of(self, node) -> str | None:
        """The module that an expression such as `gate` or `adss.gate` stands for."""
        if isinstance(node, ast.Name):
            return self.modules.get(node.id)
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


def read(src: dict[str, str]) -> dict[str, Module]:
    return {name: Module(name, text, set(src)) for name, text in src.items()}


# ---------- 1. imports ----------

def imports(src: dict[str, str]) -> dict[str, set[str]]:
    return {name: m.targets for name, m in read(src).items()}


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

def private_uses(src: dict[str, str]) -> list[str]:
    """`from x import _y`, `x._y`, a method or attribute `_y` of an object or a parent class of another module, and getattr(x, "_y")."""
    mods = read(src)
    defines = {name: {d for d in m.defined() if _private(d)} for name, m in mods.items()}
    out = []
    for name, m in mods.items():
        for local, (owner, member) in m.members.items():
            if _private(member):
                out.append((name, 0, f"import {owner}.{member}"))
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
            owner = m.module_of(on)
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


def _texts(tree):
    """(line, text) of every string. An f-string is one text, and text that `+` joins is one text."""
    done = set()

    def flat(n):
        done.add(id(n))
        if isinstance(n, ast.Constant):
            return n.value if isinstance(n.value, str) else " ? "
        if isinstance(n, ast.JoinedStr):
            return "".join(flat(v) for v in n.values)
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            return flat(n.left) + flat(n.right)
        return " ? "
    for n in ast.walk(tree):  # parents come before children
        if id(n) in done:
            continue
        if isinstance(n, (ast.JoinedStr, ast.BinOp)) or isinstance(n, ast.Constant) and isinstance(n.value, str):
            text = flat(n)
            if text.strip(" ?"):
                yield n.lineno, text


def table_owners(src: dict[str, str]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for name, text in src.items():
        for _, t in _texts(ast.parse(text)):
            for table in CREATE.findall(t):
                out.setdefault(table.lower(), set()).add(name)
    return out


NAMED_LATER = re.compile(r"\b(?:FROM|JOIN|INTO|UPDATE|TABLE)\s+\?", re.I)  # the name of the table is put in when the code runs


def foreign_sql(src: dict[str, str]) -> list[str]:
    """SQL on a table of another module. In a function that puts the name of a table in later, a text that is such a name counts too."""
    owners, out = table_owners(src), []
    for name, text in src.items():
        tree = ast.parse(text)
        parts = [f for f in ast.walk(tree) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))] + [ast.Module([n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))], [])]
        for part in parts:
            texts = list(_texts(part))
            if any(SQL.match(t) and NAMED_LATER.search(t) for _, t in texts):
                out += [f"{name}:{line} names {t} of {', '.join(sorted(owners[t.lower()]))}" for line, t in texts if t.lower() in owners and name not in owners[t.lower()]]
        for line, t in _texts(tree):
            if not (SQL.match(t) or UPPER.search(t)):
                continue
            for verb, names in USE.findall(t):
                for part in names.split(","):
                    table = re.match(r"\W*(\w+)", part)[1].lower()
                    if table in owners and name not in owners[table]:
                        out.append(f"{name}:{line} {re.sub(r'\s+', ' ', verb.upper())} {table} of {', '.join(sorted(owners[table]))}")
    return out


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
        for owner, member in m.members.values():
            if member in holds.get(owner, ()):
                out.append(f"{name} imports {owner}.{member}")
        for n in ast.walk(m.tree):
            if isinstance(n, ast.Attribute) and (owner := m.module_of(n.value)) and owner != name and n.attr in holds.get(owner, ()):
                out.append(f"{name}:{n.lineno} uses {owner}.{n.attr}")
    return out

"""Which functions of the product change the shared state, and whether they ask who is there. Read from the text with code_map.py, nothing runs.

State is written in two ways only: rows through state_store.db(), files through state_files.py. A statement is a write unless its text shows that it reads: SQL from a
constant, a variable, an f-string or a parameter is followed to where it comes from, and what cannot be followed counts as a write. direct() finds the other ways:
a database that a module opens by itself, and a file that it writes without state_files.py.
Not seen: a program that is started and writes, see started_programs.py for those, and an extension in C."""
import ast
import re

import code_map

READS = {"SELECT", "PRAGMA", "EXPLAIN"}
RUNS_SQL = {"execute", "executemany", "executescript"}
ASKS = {"require", "require_here", "here", "two_people"}  # human_approval.reviewers: each of them wants a login in this process, a name is not enough
DIRECTORY = "human_approval.reviewers"
FILES = "inspection_runtime.state_files"
FILE_WRITERS = {(FILES, x) for x in ("write", "update", "move_in")}  # whoever calls one of these writes state
STORES = {"inspection_runtime.state_store", "inspection_runtime.local_keys", FILES}  # the only modules that open the state directory by themselves
Key = tuple[str, str]


def _functions(modules) -> dict[Key, ast.AST]:
    """Also what stands under an `if`, in a class in a class, and a lambda with a name."""
    out = {}

    def look(module, body, prefix):
        for n in body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out[(module, prefix + n.name)] = n
            elif isinstance(n, ast.ClassDef):
                look(module, n.body, f"{prefix}{n.name}.")
            elif isinstance(n, (ast.Assign, ast.AnnAssign)) and isinstance(n.value, ast.Lambda):
                out.update({(module, prefix + t.id): n.value for t in (n.targets if isinstance(n, ast.Assign) else [n.target]) if isinstance(t, ast.Name)})
            else:
                for part in ("body", "orelse", "finalbody", "handlers"):
                    look(module, getattr(n, part, []) if not isinstance(n, ast.Lambda) else [], prefix)
    for name, m in modules.items():
        look(name, m.tree.body, "")
    return out


def _calls(modules, known, key: Key, f) -> set[Key]:
    (name, q), m, out = key, modules[key[0]], set()
    own = {n.id for n in ast.walk(f) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)} | {a.arg for a in ast.walk(f) if isinstance(a, ast.arg)}
    for n in ast.walk(f):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id not in own:  # a variable with the name of a function is not a call of it
            out.add((name, n.id) if (name, n.id) in known else code_map.origin(modules, *m.members[n.id]) if n.id in m.members else None)
        elif isinstance(n, ast.Attribute):
            if o := m.module_of(n.value):
                out.add(code_map.origin(modules, o, n.attr))
            elif "." in q and ast.unparse(n.value) in ("self", "super()"):
                out.add((name, f"{q.split('.')[0]}.{n.attr}"))
    return {k for k in out if k in known and k != key}


def _first(modules, m, f, node, seen=frozenset()) -> set[str | None]:
    """The first words that this text can have. None: cannot be read. "()": comes from a parameter, so the caller decides."""
    if isinstance(node, ast.IfExp):
        return _first(modules, m, f, node.body, seen) | _first(modules, m, f, node.orelse, seen)
    if isinstance(node, ast.JoinedStr) and node.values:
        return _first(modules, m, f, node.values[0], seen)
    if isinstance(node, ast.FormattedValue):
        return _first(modules, m, f, node.value, seen)
    if isinstance(node, ast.BinOp):
        return _first(modules, m, f, node.left, seen)
    if isinstance(node, (ast.Name, ast.Attribute)):
        owner = m.module_of(node.value) if isinstance(node, ast.Attribute) else None
        local = code_map._bindings(m, f, node.id) if isinstance(node, ast.Name) else []
        if isinstance(node, ast.Name) and node.id in _parameters(f):
            return {"()"}
        if isinstance(node, ast.Attribute) and not owner:
            return {None}
        if not local:
            where, member = code_map.origin(modules, owner, node.attr) if owner else code_map.origin(modules, *m.members[node.id]) if node.id in m.members else (m.name, node.id)
            m, f, member = modules.get(where), None, member
            local = code_map._bindings(m, m.tree, member) if m else []
            key = (where, member)
        else:
            key = (m.name, id(f), node.id)
        if not local or key in seen:
            return {None} if key not in seen else set()  # `sql = f"{sql} AND …"` starts like the sql before it
        return set().union(*(_first(modules, m, f or m.tree, v, seen | {key}) for v in local)) or {None}
    if isinstance(node, (ast.Tuple, ast.List)):  # `sql, args = "SELECT …", [1]`, and what a loop goes over
        texts = [x for x in node.elts if not isinstance(x, (ast.List, ast.Dict, ast.Set)) and not (isinstance(x, ast.Constant) and not isinstance(x.value, str))]
        return set().union(*(_first(modules, m, f, x, seen) for x in texts)) if texts else {None}
    text = code_map._text(node, set()).lstrip(" \n\t(")
    word = re.match(r"[A-Za-z]+", text)
    if not word:
        return {None}
    word = word[0].upper()
    if word == "WITH":
        return {"SELECT" if code_map.LATER not in text and not re.search(r"\b(INSERT|UPDATE|DELETE|REPLACE)\b", text, re.I) else "WITH"}
    return {"SELECT" if word in READS and not (word == "PRAGMA" and "=" in text) else word}


def _parameters(f) -> set[str]:
    a = getattr(f, "args", None)
    return {x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg) if x} if isinstance(a, ast.arguments) else set()


def _named(n) -> str:
    """The member that this node takes: `c.execute` and getattr(c, "execute")."""
    if isinstance(n, ast.Attribute):
        return n.attr
    if isinstance(n, ast.Call) and ast.unparse(n.func).removeprefix("builtins.") == "getattr" and len(n.args) > 1 and isinstance(n.args[1], ast.Constant):
        return str(n.args[1].value)
    return ""


def _sql(modules, m, f) -> set[str | None]:
    """The first words of the statements that this function runs. `c.execute` without a call beside it can run anything."""
    out, calls = set(), {id(n.func): n for n in ast.walk(f) if isinstance(n, ast.Call)}
    for n in ast.walk(f):
        if _named(n) in RUNS_SQL:
            call = calls.get(id(n))
            text = next(iter([*call.args[:1], *(k.value for k in call.keywords if k.arg == "sql")]), None) if call else None
            out |= {None} if text is None or _named(n) == "executescript" else _first(modules, m, f, text)
    return out


def read(sources: dict[str, str]) -> dict[str, dict]:
    """{"tool.module.function": {"asks": bool, "callers": [...], "callers that do not ask": [...]}} for every public function that writes state, itself, through a private helper of its module, or
    through a function of any module that runs the SQL or writes the file that it is given. A private function that nothing public of its module uses counts as public."""
    modules = code_map.read(sources)
    known = _functions(modules)
    calls = {k: _calls(modules, known, k, f) for k, f in known.items()}
    private = lambda k: k[1].split(".")[-1].startswith("_") and not k[1].endswith("__")
    sql = {k: _sql(modules, modules[k[0]], f) for k, f in known.items()}
    tools = {k for k, words in sql.items() if "()" in words} | FILE_WRITERS

    def spread(found: set[Key]) -> set[Key]:
        while more := {k for k in known if k not in found and any(c in found and c[0] == k[0] and private(c) for c in calls[k])}:
            found |= more
        return found
    asks = spread({k for k, f in known.items() for n in ast.walk(f) if isinstance(n, ast.Call) and ast.unparse(n.func).rpartition(".")[2] in ASKS
                   and ast.unparse(n.func).rpartition(".")[0] == ("" if k[0] == DIRECTORY else "reviewers")})
    writes = spread({k for k in known if sql[k] - {"SELECT"} or calls[k] & tools})
    hidden = {k for k in writes if private(k) and not any(k in calls[c] for c in known)}
    return {".".join(k): {"asks": k in asks, "callers": sorted(".".join(c) for c in known if k in calls[c]), "callers that do not ask": sorted(".".join(c) for c in known if k in calls[c] and c not in asks)} for k in sorted(writes) if not private(k) or k in hidden}


# ---------- the other ways ----------

DATABASES = {"sqlite3.connect", "sqlite3.dbapi2", "apsw", "aiosqlite", "sqlalchemy", "dbm", "shelve", "peewee", "duckdb"}
ALWAYS = {"write_text", "write_bytes", "unlink", "rename", "touch", "symlink_to", "hardlink_to", "rmdir", "extractall"}  # of a Path or an archive, whatever its variable is called
OS = {f"os.{x}" for x in ("replace", "rename", "renames", "remove", "unlink", "link", "symlink", "truncate", "rmdir", "removedirs", "mkfifo")}
OPENS = {"open", "io.open", "os.fdopen", "codecs.open", "gzip.open", "bz2.open", "lzma.open", "zipfile.ZipFile", "tarfile.open"}


def _full_names(tree) -> dict[str, str]:
    """local name → what it stands for: `from os import replace as put` gives {"put": "os.replace"}."""
    out = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            out |= {a.asname or a.name.split(".")[0]: a.name if a.asname else a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom) and not n.level:
            out |= {a.asname or a.name: f"{n.module}.{a.name}" for a in n.names}
    return out


def _mode_writes(call, method: bool) -> bool:
    at = 0 if method else 1
    mode = next((k.value for k in call.keywords if k.arg == "mode"), call.args[at] if len(call.args) > at else None)
    if mode is None:
        return False
    return not (isinstance(mode, ast.Constant) and isinstance(mode.value, str) and re.match(r"r(?!.*\+)|[bt]*r(?!.*\+)", mode.value))


def _other_way(n, names, calls, reads) -> str:
    dotted = ast.unparse(n) if isinstance(n, (ast.Name, ast.Attribute)) else ""
    head, _, rest = dotted.partition(".")
    full = (names[head] + ("." + rest if rest else "")) if head in names else dotted.removeprefix("builtins.")
    call, member = calls.get(id(n)), _named(n)
    if full in DATABASES or full.split(".")[0] in DATABASES and head in names:
        return full
    if full in OS or full.startswith("shutil.") and full not in ("shutil.which", "shutil.ignore_patterns", "shutil.disk_usage", "shutil.get_terminal_size"):
        return full
    if full == "os.open":
        return "" if call and len(call.args) > 1 and set(re.findall(r"O_\w+", ast.unparse(call.args[1]))) <= reads and "O_" in ast.unparse(call.args[1]) else full
    if full in OPENS:
        return full if call is None or _mode_writes(call, False) else ""
    if member in ALWAYS and not (isinstance(n, ast.Attribute) and head in names and full.split(".")[0] not in ("pathlib",)):
        return member
    if member == "open" and call and (len(call.args) < 2 and _mode_writes(call, True) and not (call.args and isinstance(call.args[0], ast.Call))):  # Image.open(BytesIO(…)) has no mode
        return member
    if member == "replace" and call and len(call.args) == 1 and not call.keywords:  # of a Path: that of a text has two arguments
        return member
    return ""


def direct(sources: dict[str, str]) -> dict[str, set[str]]:
    """{"tool.module.function": {"write_text", "sqlite3.connect", …}} outside of the modules in STORES. A nested function counts for the one around it."""
    modules, out, reads = code_map.read(sources), {}, {"O_RDONLY", "O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC", "O_DIRECTORY"}
    for name, m in modules.items():
        if name in STORES:
            continue
        names, inside, calls = _full_names(m.tree), {}, {id(n.func): n for n in ast.walk(m.tree) if isinstance(n, ast.Call)}
        for (_, q), f in _functions({name: m}).items():
            inside |= {id(n): q for n in ast.walk(f)}
        for n in ast.walk(m.tree):
            if how := _other_way(n, names, calls, reads):
                out.setdefault(f"{name}.{inside.get(id(n), '')}".rstrip("."), set()).add(how)
    return out


def opens_state(sources: dict[str, str]) -> set[str]:
    """Functions that have a path in the state directory: from data_types.home(), its variable or state_files.path(), or from a function of their module that gives them one."""
    modules, out = code_map.read(sources), set()
    known = _functions(modules)
    for (name, q), f in _functions(modules).items():
        m = modules[name]
        if name in STORES | {"inspection_runtime.data_types"}:
            continue
        for n in ast.walk(f):
            to = code_map.origin(modules, *m.members[n.id]) if isinstance(n, ast.Name) and n.id in m.members else code_map.origin(modules, o, n.attr) if isinstance(n, ast.Attribute) and (o := m.module_of(n.value)) else None
            if to in (("inspection_runtime.data_types", "home"), (FILES, "path")) or isinstance(n, ast.Constant) and n.value == "ADSS_HOME":
                out.add((name, q))
    calls = {k: _calls(modules, known, k, f) for k, f in known.items()}
    gives = lambda k: (r := getattr(known[k], "returns", None)) is None or "Path" in ast.unparse(r)
    while more := {k for k in known if k not in out and k[0] not in STORES and any(c in out and c[0] == k[0] and gives(c) for c in calls[k])}:
        out |= more
    return {".".join(k) for k in out}

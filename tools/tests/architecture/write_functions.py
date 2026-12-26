"""Which functions of the product change rows of the shared state, and whether they ask who is there. Read from the text with code_map.py, nothing runs."""
import ast
import re

import code_map

WRITES = re.compile(r"\s*(INSERT|UPDATE|DELETE|REPLACE)\b", re.I)
ASKS = {"require", "require_here", "here", "two_people"}  # human_approval.reviewers: each of them wants a login in this process, a name is not enough
DIRECTORY = "human_approval.reviewers"
Key = tuple[str, str]


def _functions(modules) -> dict[Key, ast.AST]:
    out = {}
    for name, m in modules.items():
        for n in m.tree.body:
            for f in n.body if isinstance(n, ast.ClassDef) else [n]:
                if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    out[(name, f"{n.name}.{f.name}" if f is not n else f.name)] = f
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


def _writes(f) -> bool:
    return any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("execute", "executemany", "executescript") and n.args
               and any(WRITES.match(t) for _, t in code_map._texts(n.args[0])) for n in ast.walk(f))


def read(sources: dict[str, str]) -> dict[str, dict]:
    """{"tool.module.function": {"asks": bool, "callers": [...]}} for every public function that writes rows, itself or through a private helper of its module."""
    modules = code_map.read(sources)
    known = _functions(modules)
    calls = {k: _calls(modules, known, k, f) for k, f in known.items()}
    private = lambda k: k[1].split(".")[-1].startswith("_")

    def spread(found: set[Key]) -> set[Key]:
        while more := {k for k in known if k not in found and any(c in found and c[0] == k[0] and private(c) for c in calls[k])}:
            found |= more
        return found
    asks = spread({k for k, f in known.items() for n in ast.walk(f) if isinstance(n, ast.Call) and ast.unparse(n.func).rpartition(".")[2] in ASKS
                   and ast.unparse(n.func).rpartition(".")[0] == ("" if k[0] == DIRECTORY else "reviewers")})
    writes = spread({k for k, f in known.items() if _writes(f)})
    return {".".join(k): {"asks": k in asks, "callers": sorted(".".join(c) for c in known if k in calls[c])} for k in sorted(writes) if not private(k)}

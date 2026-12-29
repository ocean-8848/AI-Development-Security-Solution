"""Which functions of the product start a program. What a started program writes cannot be read from our text, so each place that starts one stands in the list of test_started_programs.py.

Every mention counts, and not only a call: `go = subprocess.run` and `getattr(os, name)` start something later. Read from the text, nothing runs.
Not seen: a program that a C extension or a library from outside starts, and what stands behind `__import__` or `importlib` (code_map.unreadable() finds those)."""
import ast
import re

import code_map
import write_functions

HARMLESS = {"PIPE", "STDOUT", "DEVNULL", "SubprocessError", "TimeoutExpired", "CalledProcessError", "CompletedProcess", "Process", "list2cmdline"}
MODULES = {"subprocess", "os", "posix", "nt", "pty", "asyncio"}
STARTS = re.compile(r"(?:^|\.)(?:(?:os|posix|nt)\.(?:system|popen|startfile|fork|forkpty|exec[lv]\w*|spawn[lv]\w*|posix_spawnp?)|pty\.(?:spawn|fork)|asyncio\.create_subprocess_\w+|_posixsubprocess\.\w+)$")
WHOLE = re.compile(r"(?:^|\.)(?:subprocess|os|posix|nt|pty)$")  # the module itself as a value: its member is taken somewhere else
OF_A_LOOP = {"subprocess_exec", "subprocess_shell"}


def sources() -> dict[str, str]:
    """The product, and the support for tests: it lies in frameworks/ too."""
    root = code_map.TOOLS / "frameworks/tool-testing/src"
    return code_map.sources() | {".".join(f.relative_to(root).with_suffix("").parts).removesuffix(".__init__"): f.read_text("utf-8") for f in sorted(root.rglob("*.py"))}


def _names(tree) -> dict[str, str]:
    """As write_functions, and a module that is taken from another module of ours: `from .helper import subprocess`."""
    return write_functions._full_names(tree) | {a.asname or a.name: a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names if a.name in MODULES and n.module != "asyncio"}


def _starts(n, names: dict[str, str], bases: set[int]) -> bool:
    if isinstance(n, ast.ImportFrom):
        return n.module in MODULES - {"asyncio"} and any(a.name == "*" for a in n.names)
    if not isinstance(n, (ast.Name, ast.Attribute)) or id(n) in bases or isinstance(n.ctx, ast.Store):
        return False
    head, _, rest = ast.unparse(n).partition(".")
    full = names.get(head, head) + ("." + rest if rest else "")
    if isinstance(n, ast.Name) and head not in names:
        return False
    member = re.search(r"(?:^|\.)subprocess\.(\w+)$", full)
    return bool(member and member[1] not in HARMLESS or STARTS.search(full) or WHOLE.search(full) or isinstance(n, ast.Attribute) and n.attr in OF_A_LOOP)


def read(sources: dict[str, str]) -> dict[str, int]:
    """{"tool.module.function": how many times it starts something}. A nested function counts for the one around it, and what stands outside of functions for the module."""
    out = {}
    for name, m in code_map.read(sources).items():
        inside, names = {}, _names(m.tree)
        for (_, q), f in write_functions._functions({name: m}).items():
            inside |= {id(n): q for n in ast.walk(f)}
        bases = {id(n.value) for n in ast.walk(m.tree) if isinstance(n, ast.Attribute)}
        bases |= {id(n.args[0]) for n in ast.walk(m.tree) if isinstance(n, ast.Call) and n.args and ast.unparse(n.func) == "hasattr"}  # a question, and not a start
        bases |= {id(n.args[0]) for n in ast.walk(m.tree) if isinstance(n, ast.Call) and ast.unparse(n.func) == "getattr" and len(n.args) > 1 and isinstance(n.args[1], ast.Constant) and str(n.args[1].value).startswith("O_")}  # a flag for os.open
        bases |= {id(x) for n in ast.walk(m.tree) for t in (getattr(n, "annotation", None), getattr(n, "returns", None)) if t and not any(isinstance(x, ast.Call) for x in ast.walk(t)) for x in ast.walk(t)}  # the type of a value
        for n in ast.walk(m.tree):
            if _starts(n, names, bases):
                key = f"{name}.{inside.get(id(n), '')}".rstrip(".")
                out[key] = out.get(key, 0) + 1
    return out

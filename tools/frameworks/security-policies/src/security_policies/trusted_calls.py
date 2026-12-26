"""Is there a call of the service of the company in this Python code, and does the name in the call really lead to its module? For the rules `needs` of the coding standard (coding_rules.py).

It reads the syntax tree of one file. A name counts only when an import of the module gives it and nothing else in the file gives the same name to something else. Code that cannot run does not count.
It does not show that the result of the call is used, or that every way through the function comes to it: a person reads that."""
from __future__ import annotations

import ast
import re
from collections.abc import Callable, Iterator

ENDS = (ast.Return, ast.Raise, ast.Continue, ast.Break)


def _constant(test: ast.expr) -> bool | None:
    """The value of a condition that is written down, or None. TYPE_CHECKING is false when the program runs."""
    if isinstance(test, ast.Constant):
        return bool(test.value)
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return None if (x := _constant(test.operand)) is None else not x
    if isinstance(test, ast.BoolOp):
        known = [_constant(x) for x in test.values]
        stop = isinstance(test.op, ast.Or)  # one true part of `or`, one false part of `and`
        return stop if stop in known else None if None in known else not stop
    return False if ast.unparse(test).rpartition(".")[2] == "TYPE_CHECKING" else None


def _block(body: list[ast.stmt], inner: bool) -> Iterator[ast.AST]:
    for s in body:
        yield from _live(s, inner)
        if isinstance(s, ENDS) or isinstance(s, ast.If) and _constant(s.test) is True and s.body and isinstance(s.body[-1], ENDS) or isinstance(s, ast.While) and _constant(s.test) is True and \
                not any(isinstance(x, ast.Break) for x in ast.walk(s)):
            return


def _live(n: ast.AST, inner: bool) -> Iterator[ast.AST]:
    """Every node that can run when this one runs. A function or lambda inside runs only when somebody calls it, so it counts only with `inner`."""
    yield n
    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        for x in [*getattr(n, "decorator_list", []), *n.args.defaults, *filter(None, n.args.kw_defaults)]:
            yield from _live(x, inner)
        if inner:
            yield from _live(n.body, inner) if isinstance(n, ast.Lambda) else _block(n.body, inner)
        return
    if isinstance(n, (ast.If, ast.While, ast.IfExp)) and (known := _constant(n.test)) is not None:
        yield from _live(n.test, inner)
        for part in [n.body] if known else [n.orelse]:
            yield from _block(part, inner) if isinstance(part, list) else _live(part, inner)
        return
    if isinstance(n, ast.BoolOp):
        stop = isinstance(n.op, ast.Or)
        for x in n.values:
            yield from _live(x, inner)
            if _constant(x) is stop:
                return
        return
    for _, value in ast.iter_fields(n):
        if isinstance(value, list) and value and isinstance(value[0], ast.stmt):
            yield from _block(value, inner)
        else:
            for x in value if isinstance(value, list) else [value]:
                if isinstance(x, ast.AST):
                    yield from _live(x, inner)


def _imports(nodes: Iterator[ast.AST], module: str) -> tuple[dict[str, str], set[int]]:
    """Names that lead to the module -> what they stand for, and the import statements that give them."""
    names, given = {}, set()
    ours = lambda x: x == module or x.startswith(f"{module}.")
    for n in nodes:
        if isinstance(n, ast.Import):
            for a in n.names:
                if ours(a.name):
                    names[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
                    given.add(id(a))
        elif isinstance(n, ast.ImportFrom) and not n.level:
            for a in n.names:
                full = f"{n.module}.{a.name}"
                if a.name != "*" and (ours(n.module or "") or ours(full)):
                    names[a.asname or a.name] = full
                    given.add(id(a))
    return names, given


def _dotted(n: ast.AST) -> list[str]:
    parts = []
    while isinstance(n, ast.Attribute):
        parts.append(n.attr)
        n = n.value
    return [n.id, *reversed(parts)] if isinstance(n, ast.Name) else []


def _given_again(tree: ast.Module, trusted: set[int]) -> set[str]:
    """Names that something else in the file defines, or whose attributes it changes. "*": an import of everything from another module can give any name."""
    out, in_class = set(), {id(x) for c in ast.walk(tree) if isinstance(c, ast.ClassDef) for x in c.body}  # a method does not hide a name of the module
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out |= set() if id(n) in in_class else {n.name}
        elif isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load):
            out.add(n.id)
        elif isinstance(n, ast.Attribute) and not isinstance(n.ctx, ast.Load):
            out |= set(_dotted(n)[:1])
        elif isinstance(n, ast.arg):
            out.add(n.arg)
        elif isinstance(n, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and n.name:
            out.add(n.name)
        elif isinstance(n, ast.MatchMapping) and n.rest:
            out.add(n.rest)
        elif isinstance(n, ast.alias) and id(n) not in trusted:
            out.add(n.asname or n.name.split(".")[0])
        elif isinstance(n, ast.Call) and _dotted(n.func)[-1:] in (["setattr"], ["delattr"]) and n.args:
            out |= set(_dotted(n.args[0])[:1])
    return out


def _in_this_repository(module: str, path: str, other: Callable[[str], str | None]) -> bool:
    """A file of the repository with the name of the module would be loaded in its place."""
    top, folders = module.split(".")[0], ["", "src"]
    parts = path.split("/")[:-1]
    folders += ["/".join(parts[:i]) for i in range(1, len(parts) + 1)]
    return any(other(f"{f}/{x}" if f else x) is not None for f in dict.fromkeys(folders) for x in (f"{top}.py", f"{top}/__init__.py"))


def calls(text: str, line: int | None, module: str, wanted: re.Pattern, path: str, other: Callable[[str], str | None]) -> bool:
    """Whether the function that starts at this line, or with None the whole file, has a call that is proven to go to the module and that matches. The pattern sees the full name, such as
    `corp_sign.verify(`, whatever the file calls it."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return False
    if line is None:
        nodes = list(_block(tree.body, True))
        sources = nodes
    else:
        f = next(n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.lineno == line)
        nodes = [x for d in f.decorator_list for x in _live(d, False)] + list(_block(f.body, False))
        sources = list(_block(tree.body, False)) + nodes
    names, given = _imports(iter(sources), module)
    names = {k: v for k, v in names.items() if not {k, "*"} & _given_again(tree, given)} if names else {}
    found = [f"{'.'.join([names[d[0]], *d[1:]])}(" for n in nodes if isinstance(n, ast.Call) and (d := _dotted(n.func)) and d[0] in names]
    return any(wanted.search(x) for x in found) and not _in_this_repository(module, path, other)

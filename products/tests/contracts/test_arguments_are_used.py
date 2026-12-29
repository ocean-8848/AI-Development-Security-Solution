"""An argument that a command offers changes what it does. One that nobody reads is a promise that is not kept: `--llm off` once left the model on.

The code of the function that runs the command is read, not started. Of `if a.action == "x"`, only the branch of this action counts."""
import ast
import functools
import importlib
import inspect
import sys

import command_shape as shape
import pytest

from inspection_runtime import cli_support
from tool_testing.commands import parser

LEAVES = [(" ".join(path), q) for path, q in shape.leaves()]


@functools.cache
def module_tree(file: str) -> ast.Module:
    with open(file, encoding="utf-8") as f:
        return ast.parse(f.read())


def node_of(fn):
    code = inspect.unwrap(fn).__code__
    kinds = (ast.Lambda,) if code.co_name == "<lambda>" else (ast.FunctionDef, ast.AsyncFunctionDef)
    found = [n for n in ast.walk(module_tree(code.co_filename)) if isinstance(n, kinds) and (n.lineno == code.co_firstlineno or code.co_firstlineno in [d.lineno for d in getattr(n, "decorator_list", [])])
             and [a.arg for a in n.args.args] == list(code.co_varnames[:code.co_argcount])]
    return found[0]


def outer(fn) -> dict:
    """What the names in the function stand for: globals, and the variables of the function around it."""
    cells = dict(zip(fn.__code__.co_freevars, (c.cell_contents for c in fn.__closure__ or ()), strict=True))
    return fn.__globals__ | cells


def value(node, names, args):
    """The object behind `f`, `module.f` or `TABLE[a.action]`, or None."""
    if isinstance(node, ast.Name):
        return names.get(node.id)
    if isinstance(node, ast.Attribute):
        return getattr(value(node.value, names, args), node.attr, None)
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Attribute):
        table = value(node.value, names, args)
        return table.get(args.get(node.slice.attr)) if isinstance(table, dict) else None
    return None


def chosen(test, me: str, args: dict):
    """True or False when the test asks only for the action, None otherwise."""
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.left, ast.Attribute) and isinstance(test.left.value, ast.Name) and test.left.value.id == me \
            and test.left.attr in ("action", "cmd", "op", "do", "what"):
        try:
            other = ast.literal_eval(test.comparators[0])
        except ValueError:
            return None
        have = args.get(test.left.attr)
        return {ast.Eq: lambda: have == other, ast.NotEq: lambda: have != other, ast.In: lambda: have in other, ast.NotIn: lambda: have not in other}.get(type(test.ops[0]), lambda: None)()
    if isinstance(test, ast.BoolOp):
        parts = [chosen(v, me, args) for v in test.values]
        stop = isinstance(test.op, ast.Or)
        return stop if stop in parts else None if None in parts else not stop
    return None


def reads(fn, me_at: int, args: dict, seen: set) -> set[str]:
    fn = inspect.unwrap(fn)
    if (fn.__code__, me_at) in seen:
        return set()
    seen.add((fn.__code__, me_at))
    node, names, out = node_of(fn), outer(fn), set()
    me = node.args.args[me_at].arg

    def expression(x) -> None:
        if isinstance(x, ast.IfExp) and (c := chosen(x.test, me, args)) is not None:
            return visit(x.test), visit(x.body if c else x.orelse)
        if isinstance(x, ast.Attribute) and isinstance(x.value, ast.Name) and x.value.id == me:
            out.add(x.attr)
        if isinstance(x, ast.Call):
            if isinstance(x.func, ast.Name) and x.func.id in ("getattr", "vars") and x.args and isinstance(x.args[0], ast.Name) and x.args[0].id == me:
                out.update([x.args[1].value] if x.func.id == "getattr" and isinstance(x.args[1], ast.Constant) else args)
            for i, v in enumerate(x.args):
                target = value(x.func, local, args)
                if isinstance(v, ast.Name) and v.id == me and inspect.isfunction(target):
                    out.update(reads(target, i, args, seen))
        for y in ast.iter_child_nodes(x):
            visit(y)

    def block(body) -> bool:
        """Whether the block always leaves the function."""
        for s in body:
            if isinstance(s, ast.If):
                c = chosen(s.test, me, args)
                visit(s.test)
                left = [block(b) for b, on in ((s.body, c is not False), (s.orelse, c is not True)) if on]
                if all(left):
                    return True
            else:
                visit(s)
                if isinstance(s, (ast.Return, ast.Raise)):
                    return True
        return False

    def visit(x) -> None:
        if isinstance(x, (ast.For, ast.While, ast.With, ast.Try, ast.AsyncWith, ast.AsyncFor)):
            for field, v in ast.iter_fields(x):
                if field in ("body", "orelse", "finalbody"):
                    block(v)
                elif field == "handlers":
                    for h in v:
                        block(h.body)
                else:
                    for y in v if isinstance(v, list) else [v]:
                        if isinstance(y, ast.AST):
                            visit(y)
        elif isinstance(x, ast.If):
            block([x])
        elif isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if me not in [a.arg for a in x.args.args]:
                block(x.body)
        else:
            expression(x)

    local = {**names}
    for x in ast.walk(node):  # names that are imported inside the function
        if isinstance(x, (ast.Import, ast.ImportFrom)) and x is not node:
            for n in x.names:
                base = "." * getattr(x, "level", 0) + (getattr(x, "module", None) or "")
                try:
                    if isinstance(x, ast.Import):
                        local[n.asname or n.name.partition(".")[0]] = sys.modules.get(n.name)
                    else:
                        m = importlib.import_module(base, fn.__globals__["__package__"])
                        local[n.asname or n.name] = getattr(m, n.name, None) or sys.modules.get(f"{m.__name__}.{n.name}")
                except ImportError:
                    pass
    visit(node.body) if isinstance(node, ast.Lambda) else block(node.body)
    return out


def unread(words: str, p) -> set[str]:
    program, *path = words.split(" ")
    args = vars(parser(program).parse_args([*path, *shape.smallest(p)]))
    offered = {a.dest for a in p._actions if a.dest != "help"}
    return offered - reads(args["fn"], 0, args, set())


@pytest.mark.parametrize("words,p", LEAVES, ids=[w for w, _ in LEAVES])
def test_every_argument_is_read(words, p):
    assert unread(words, p) == set()


def test_an_unread_argument_is_found():
    """The two ways in which it happened: nobody reads it, or only another action does."""
    p = cli_support.Parser(prog="x")
    s = p.add_subparsers(dest="action", required=True)
    for n in ("one", "two"):
        s.add_parser(n).add_argument("--llm")

    def run(a):
        if a.action == "one":
            return a.llm
        return 0
    args = {"action": "one", "llm": None}
    assert "llm" in reads(run, 0, args, set()) and "llm" not in reads(run, 0, args | {"action": "two"}, set())

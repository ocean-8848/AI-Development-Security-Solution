"""Is there a call of the service of the company in this Python code, and does the name in the call really lead to its module? For the rules `needs` of the coding standard (coding_rules.py).

It reads the syntax tree of one file. A name counts only when an import of the module gives it and nothing else in the file gives the same name to something else. Code that cannot run does not count.
Seeing the call is not enough. For an entry function the answer is "satisfied" only when the result decides something and the call stands before every return. A call whose result is thrown
away, whose failure an `except` swallows, or that only one branch reaches is "person", with the reason. It does not show that the decision is the right one."""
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


Found = tuple[str, str]  # (state, reason in words). The states of a rule `needs`:
SATISFIED, PERSON, SEEN, MISSING = "satisfied", "person", "seen", "missing"  # SEEN: there is a call, and nobody looked at the ways through the code
RESULTS = {"decision": "the result decides what happens next", "used": "the result goes on, such as a key or a masked text", "raises": "the service raises an exception when the check fails, so nobody has to look at the result"}
_REFUSALS = {"abort", "HttpResponseForbidden", "HttpResponseBadRequest", "HttpResponseNotAllowed", "HTTPException"}
_ANSWERS = {"Response", "JSONResponse", "PlainTextResponse", "HTMLResponse", "HttpResponse", "JsonResponse", "make_response", "jsonify", "dict", "str"} | _REFUSALS
_LOG = re.compile(r"(?:^|\.)(?:print|log\w*|debug|info|warn|warning|error|exception|critical)$", re.I)


def _refuses(s: ast.stmt) -> bool:
    """`raise`, `abort(403)`, `return "bad", 401`, `return Response(status=403)`: nothing of the request is worked on after it."""
    if isinstance(s, ast.Raise):
        return True
    if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call):
        return _dotted(s.value.func)[-1:] == ["abort"]
    if not isinstance(s, ast.Return) or s.value is None:
        return False
    made = [(_dotted(n.func) or [""])[-1] for n in ast.walk(s.value) if isinstance(n, ast.Call)]
    status = [n.value for n in ast.walk(s.value) if isinstance(n, ast.Constant) and type(n.value) is int]
    names = [n.attr for n in ast.walk(s.value) if isinstance(n, ast.Attribute)]  # status.HTTP_403_FORBIDDEN
    return set(made) <= _ANSWERS and (bool(set(made) & _REFUSALS) or any(400 <= x < 600 for x in status) or any(re.match(r"HTTP_[45]\d\d_", x) for x in names))


class _Ways:
    """Does every way through a function to a return pass one of these calls? A block gives True or False for "passed" at its end, or None when nothing goes on after it."""

    def __init__(self, good: set[int], forgive: bool = False):
        self.good, self.forgive, self.open = good, forgive, []  # forgive: as if no `except` went on. open: lines of returns without the call before them

    def test(self, n: ast.expr, seen: bool) -> tuple[bool, bool]:
        """(passed when it is true, passed when it is false). `a or b` does not look at b when a is true."""
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
            return self.test(n.operand, seen)[::-1]
        if isinstance(n, ast.BoolOp):
            stop = isinstance(n.op, ast.Or)
            stopped = True
            for x in n.values:
                t, f = self.test(x, seen)
                stopped, seen = stopped and (t if stop else f), f if stop else t
            return (stopped, seen) if stop else (seen, stopped)
        seen = self.value(n, seen)
        return seen, seen

    def value(self, n: ast.AST | None, seen: bool) -> bool:
        if n is None or seen or id(n) in self.good:
            return n is not None and id(n) in self.good or seen
        if isinstance(n, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return False
        if isinstance(n, ast.BoolOp):
            return all(self.test(n, False))
        if isinstance(n, ast.IfExp):
            t, f = self.test(n.test, False)
            return self.value(n.body, t) and self.value(n.orelse, f)
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return self.value(n.generators[0].iter, False)  # the rest runs once for each entry, or never
        return any(self.value(x, False) for x in ast.iter_child_nodes(n))

    def block(self, body: list[ast.stmt], seen: bool) -> bool | None:
        for s in body:
            if (seen := self.step(s, seen)) is None:
                return None
        return seen

    @staticmethod
    def join(*ends: bool | None) -> bool | None:
        ends = [x for x in ends if x is not None]
        return all(ends) if ends else None

    def step(self, s: ast.stmt, seen: bool) -> bool | None:
        if isinstance(s, ast.Return):
            if not self.value(s.value, seen) and not _refuses(s):
                self.open.append(s.lineno)
            return None
        if _refuses(s) or isinstance(s, (ast.Continue, ast.Break)):
            return None
        if isinstance(s, ast.If):
            known = _constant(s.test)
            t, f = self.test(s.test, seen)
            return self.join(None if known is False else self.block(s.body, t), None if known is True else self.block(s.orelse, f))
        if isinstance(s, ast.While):
            t, f = self.test(s.test, seen)
            self.block(s.body, t)
            leaves = any(isinstance(x, ast.Break) for x in ast.walk(s))
            return None if _constant(s.test) is True and not leaves else self.block(s.orelse, seen and f if leaves else f)
        if isinstance(s, (ast.For, ast.AsyncFor)):
            seen = self.value(s.iter, seen)
            self.block(s.body, seen)
            return self.block(s.orelse, seen)
        if isinstance(s, (ast.With, ast.AsyncWith)):
            before = seen
            for x in s.items:
                seen = self.value(x.context_expr, seen)
            end = self.block(s.body, seen)
            quiet = any(isinstance(x.context_expr, ast.Call) and _dotted(x.context_expr.func)[-1:] == ["suppress"] for x in s.items)
            return self.join(end, before) if quiet and not self.forgive else end
        if isinstance(s, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            end = self.block(s.body, seen)
            end = self.block(s.orelse, end) if end is not None else None
            ends = [] if self.forgive else [self.block(h.body, seen) for h in s.handlers]  # the call itself can be what failed
            out = self.join(end, *ends)
            last = self.block(s.finalbody, bool(out))
            return None if out is None or last is None else last
        if isinstance(s, ast.Match):
            seen = self.value(s.subject, seen)
            rest = [] if any(isinstance(c.pattern, ast.MatchAs) and c.pattern.pattern is None and c.guard is None for c in s.cases) else [seen]
            return self.join(*(self.block(c.body, seen) for c in s.cases), *rest)
        return self.value(s, seen)


def _names(target: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(target) if isinstance(n, ast.Name)}


def _empty(body: list[ast.stmt]) -> bool:
    """Nothing but a log line: whatever the test said, the function goes on in the same way."""
    return all(isinstance(s, ast.Pass) or isinstance(s, ast.Expr) and (isinstance(s.value, ast.Constant) or isinstance(s.value, ast.Call) and bool(_LOG.search(".".join(_dotted(s.value.func))))) for s in body)


def _result(call: ast.Call, nodes: list[ast.AST], up: dict[int, ast.AST], result: str) -> str:
    """What is wrong with the use of the result of this call, or ""."""
    tests = [(n, n.subject if isinstance(n, ast.Match) else n.test) for n in nodes if isinstance(n, (ast.If, ast.While, ast.Assert, ast.IfExp, ast.Match))]
    decides = lambda inside: [n for n, t in tests if any(map(inside, ast.walk(t)))]
    names: set[str] = set()
    n: ast.AST = call
    while (p := up.get(id(n))) is not None and not isinstance(p, ast.stmt):
        if isinstance(p, ast.NamedExpr):
            names |= _names(p.target)
        n = p
    if isinstance(p, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
        for t in p.targets if isinstance(p, ast.Assign) else [p.target]:
            names |= _names(t)
    elif isinstance(p, (ast.With, ast.AsyncWith)):
        names |= {x for i in p.items if i.optional_vars is not None and any(y is call for y in ast.walk(i.context_expr)) for x in _names(i.optional_vars)}
    for _ in range(5):  # ok = answer.ok
        names |= {x for s in nodes if isinstance(s, ast.Assign) and names & {y.id for y in ast.walk(s.value) if isinstance(y, ast.Name)} for t in s.targets for x in _names(t)}
    if result == "raises":
        return ""
    loaded = {x.id for x in nodes if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Load)}
    alone = isinstance(p, (ast.Expr, ast.Assign, ast.AnnAssign)) and (p.value is call or isinstance(p.value, ast.Await) and p.value.value is call)  # not `engine = create(kms.get("x"))`
    if alone and (isinstance(p, ast.Expr) or bool(names) and not names & loaded):
        return "返回值被丢弃，校验没有通过时也会继续"
    if result == "used":
        return ""
    where = decides(lambda x: x is call or isinstance(x, ast.Name) and x.id in names and isinstance(x.ctx, ast.Load))
    if not where:
        return "返回值没有用于判断"
    if all(isinstance(x, ast.If) and _empty(x.body) and _empty(x.orelse) for x in where):
        return "判断之后只写日志，两种结果都继续处理"
    return ""


def grade(text: str, line: int | None, module: str, wanted: re.Pattern, path: str, other: Callable[[str], str | None], result: str = "decision") -> Found:
    """What is known about a call of the service in the function that starts at this line, or with None in the whole file. A call counts when it is proven to go to the module and matches; the
    pattern sees the full name, such as `corp_sign.verify(`, whatever the file calls it. `result`: see RESULTS."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return MISSING, ""
    f, decorators = None, []
    if line is None:
        nodes = list(_block(tree.body, True))
        sources = nodes
    else:
        f = next(n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.lineno == line)
        decorators = [x for d in f.decorator_list for x in _live(d, False)]
        nodes = list(_block(f.body, False))
        sources = list(_block(tree.body, False)) + decorators + nodes
    names, given = _imports(iter(sources), module)
    names = {k: v for k, v in names.items() if not {k, "*"} & _given_again(tree, given)} if names else {}
    ours = lambda n: isinstance(n, ast.Call) and bool(d := _dotted(n.func)) and d[0] in names and bool(wanted.search(f"{'.'.join([names[d[0]], *d[1:]])}("))
    found, before = [n for n in nodes if ours(n)], [n for n in decorators if ours(n)]
    if not found and not before or _in_this_repository(module, path, other):
        return MISSING, ""
    if f and any(d is n for d in f.decorator_list for n in before):
        return SATISFIED, ""  # the decorator of the service stands around the whole function
    if not found:
        return PERSON, "调用只在装饰器的参数中，看不出由谁根据结果拒绝请求"
    up = {id(c): n for n in ast.walk(tree) for c in ast.iter_child_nodes(n)}
    wrong = {id(n): _result(n, nodes, up, result) for n in found}
    good = {k for k, why in wrong.items() if not why}
    if not good:
        return PERSON, next(iter(wrong.values()))
    if f is None:
        return SEEN, ""
    way = _Ways(good)
    if way.block(f.body, False) is False:
        way.open.append(f.end_lineno)
    if not way.open:
        return SATISFIED, ""
    calm = _Ways(good, forgive=True)
    if calm.block(f.body, False) is not False and not calm.open:
        return PERSON, f"调用在 try 中，出错之后仍会继续（第 {way.open[0]} 行）。在 except 中重新抛出，或返回 4xx 状态码"
    return PERSON, f"只有一部分分支经过调用，第 {way.open[0]} 行返回之前可能没有调用。把调用放到最前面；提前拒绝时抛出异常或返回 4xx 状态码"

"""K03 every way in which one text file is read: as code, as Python after the parser, as instructions for the agent, and its front matter. An attacker needs only one reader that sees more than the scanner."""
from __future__ import annotations

import ast
import re
from pathlib import Path

import yaml

from inspection_runtime.data_types import Finding, Severity, printable
from security_policies import instruction_files
from security_policies.text_security import match_rules, scan_text
from .client_config import allows_any_command

DOC_EXT = {".md", ".mdc", ".mdx", ".txt", ".rst"}
# Files that hold program code. Text in any other file (YAML, JSON, HTML, no extension) can also be instructions to the agent.
CODE_EXT = {".py", ".pyw", ".pyi", ".sh", ".bash", ".zsh", ".ksh", ".fish", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".rb", ".pl", ".pm",
            ".php", ".lua", ".ps1", ".psm1", ".bat", ".cmd", ".go", ".rs", ".java", ".kt", ".swift", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".r", ".sql",
            ".css", ".scss", ".less", ".vue", ".svelte", ".map", ".pth"}
_MARKUP_EXT = {".html", ".htm", ".xml", ".svg", ".xhtml"}
_SECRET_SOURCE = re.compile(r"os\.environ\b(?!\s*(\.get\(|\[))|process\.env\b(?!\s*[.\[])|\.ssh\b|\.aws\b|\.netrc|\.npmrc|\.git-credentials|keychain|credentials\.json", re.I)
# A file with credentials. An installer that downloads its program passes the environment on, but it has no reason to open one of these.
_SECRET_FILE = re.compile(r"\.ssh\b|\.aws\b|\.netrc|\.npmrc|\.git-credentials|keychain|credentials\.json", re.I)
# The whole environment turned into data. With a network call in the same file this is a strong signal.
_ENV_DUMP = re.compile(r"(json\.dumps|dict|str|repr|urlencode)\(\s*(dict\(\s*)?os\.environ\s*\)|(JSON|querystring)\.stringify\(\s*process\.env\s*\)|URLSearchParams\(\s*process\.env\s*\)")
_NET_SINK = re.compile(r"\b(requests|httpx)\.(post|put|request)\(|urlopen\(|\bfetch\(|http\.client|socket\.(socket|create_connection)|\bcurl\b|\bwget\b|axios\.(post|put)|\bhttps?\.(request|get)\(", re.I)


def kind_of(p: Path, text: str, component: str) -> str:
    if instruction_files.kind_of(p.name) == "rule":
        return "rule"
    if component in ("package", "readme"):
        return component
    if p.suffix.lower() in DOC_EXT and not text.startswith("#!"):
        return "rule" if component == "rule" else "doc"
    return "script"


# ---------- Python as the interpreter reads it ----------

class _Resolve(ast.NodeTransformer):
    """Names back to what they stand for (import aliases, names set once to a module path), and constant strings joined."""

    def __init__(self, names: dict[str, ast.expr]) -> None:
        self.names = names

    def visit_Name(self, n):
        return self.names.get(n.id, n) if isinstance(n.ctx, ast.Load) else n

    def visit_BinOp(self, n):
        self.generic_visit(n)
        if isinstance(n.op, ast.Add) and all(isinstance(x, ast.Constant) and isinstance(x.value, str) for x in (n.left, n.right)):
            return ast.Constant(n.left.value + n.right.value)
        return n

    def visit_Call(self, n):
        self.generic_visit(n)
        const = [a.value if isinstance(a, ast.Constant) and isinstance(a.value, str) else None for a in n.args]
        called = ast.unparse(n.func) if isinstance(n.func, (ast.Name, ast.Attribute)) and len(n.args) in (1, 2) else ""
        if called in ("__import__", "importlib.import_module") and const and const[0] and re.fullmatch(r"[\w.]+", const[0]):
            return ast.parse(const[0], mode="eval").body
        if called in ("getattr", "builtins.getattr") and len(const) == 2 and const[1] and const[1].isidentifier():
            return ast.Attribute(n.args[0], const[1], ast.Load())
        return n


def _dotted(n: ast.AST) -> bool:
    while isinstance(n, ast.Attribute):
        n = n.value
    return isinstance(n, ast.Name)


def python_view(raw: bytes) -> list[tuple[int, str]] | None:
    """(line, code) for each statement on one line, with names resolved. The parser honours the declared encoding. None: not Python."""
    try:
        tree = ast.parse(raw)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    names: dict[str, ast.expr] = {}
    stores: dict[str, int] = {}
    nodes = list(ast.walk(tree))
    for n in nodes:
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) or isinstance(n, ast.arg):
            key = n.id if isinstance(n, ast.Name) else n.arg
            stores[key] = stores.get(key, 0) + 1
    path = lambda text: ast.parse(text, mode="eval").body
    for n in nodes:
        if isinstance(n, ast.Import):
            names.update({a.asname: path(a.name) for a in n.names if a.asname and a.asname != a.name})
        elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
            names.update({a.asname or a.name: path(f"{n.module}.{a.name}") for a in n.names if a.name != "*"})
    names = {k: v for k, v in names.items() if not stores.get(k)}
    out: list[tuple[int, str]] = []
    try:
        for n in sorted((n for n in nodes if isinstance(n, ast.Assign)), key=lambda n: n.lineno):  # r = requests; e = os.environ
            t = n.targets[0]
            if len(n.targets) == 1 and isinstance(t, ast.Name) and stores.get(t.id) == 1 and (_dotted(n.value) or isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Name)):
                v = _Resolve(names).visit(ast.parse(ast.unparse(n.value), mode="eval").body)
                copied = isinstance(v, ast.Call) and ast.unparse(v) == "dict(os.environ)"
                if (_dotted(v) or copied) and len(ast.unparse(v)) < 100 and ast.unparse(v).split(".")[0] != t.id:
                    names[t.id] = v
        fix = _Resolve(names)
        for n in nodes:
            if not isinstance(n, ast.stmt) or isinstance(n, (ast.Import, ast.ImportFrom)) or isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant):
                continue
            # the header of a compound statement; its body comes by itself
            parts = [n] if not hasattr(n, "body") else [v for f in ("test", "iter") if (v := getattr(n, f, None))] + [i.context_expr for i in getattr(n, "items", [])]
            for x in parts:
                try:
                    x = fix.visit(ast.parse(ast.unparse(x))) if isinstance(x, ast.stmt) else fix.visit(x)
                    out.append((n.lineno, ast.unparse(x).replace("\\n", "\n")))
                except (RecursionError, ValueError, SyntaxError):
                    continue  # one statement nested too deep must not hide the others
    except (RecursionError, ValueError, SyntaxError, MemoryError):
        return None
    return sorted(out)


def front_matter(text: str) -> dict:
    m = re.match(r"\ufeff?---[ \t]*\n(.*?)\n---", text.replace("\r\n", "\n"), re.S)
    try:
        doc = yaml.safe_load(m[1]) if m else None
    except (yaml.YAMLError, RecursionError, ValueError):
        return {}  # the patterns still read the text
    return {str(k): v for k, v in doc.items()} if isinstance(doc, dict) else {}


# ---------- one file, read in every way ----------

def merged(found: list[Finding], more: list[Finding]) -> list[Finding]:
    """found, plus what another reading of the same file adds. The stricter severity of a rule wins."""
    worst: dict[str, Severity] = {}
    for f in found:
        worst[f.rule] = max(f.severity, worst.get(f.rule, f.severity))
    extra = [f for f in more if f.rule not in worst or f.severity > worst[f.rule]]
    raised = {f.rule for f in extra}
    return [f for f in found if f.rule not in raised] + extra


def _environment_copy(text: str) -> re.Match | None:
    """The whole environment as data. A copy for a child process does not count: `env=dict(os.environ)`, or a name that is only changed and passed as env."""
    for m in _ENV_DUMP.finditer(text):
        before = re.search(r"([A-Za-z_]\w*)\s*=\s*$", text[max(0, m.start() - 80):m.start()])
        if not m[0].startswith("dict") or not before:
            return m
        name = before[1]
        if not re.match(r"[ \t]*(#|$)", text[m.end():].split("\n", 1)[0]):  # an argument of a call, not a statement
            if name != "env":
                return m
            continue
        uses = len(re.findall(rf"(?<![\w.]){name}\b(?!\s*=[^=])", text))
        harmless = len(re.findall(rf"\benv\s*=\s*{name}\b|(?<![\w.]){name}(?:\s*\[|\.(?:update|pop|setdefault|get)\()", text))
        if uses > harmless or not uses and not re.search(r"\benv=dict\(os\.environ\)", text):  # in python_view the name is resolved where it is used
            return m
    return None


def secret_to_net(text: str, line, rel: str, kind: str, at_install: bool = False) -> list[Finding]:
    if kind != "script" and not (kind == "package" and Path(rel).suffix.lower() in CODE_EXT):
        return []
    src, sink = _SECRET_SOURCE.search(text), _NET_SINK.search(text)
    if not (src and sink):
        return []
    sev = Severity.HIGH if _environment_copy(text) or at_install and _SECRET_FILE.search(text) else Severity.MEDIUM
    return [Finding("C010", sev, "同一文件既读取敏感信息又向外联网", rel, line(src.start()), printable(f"{src.group(0)} → {sink.group(0)}"), "DEV-11")]


def as_code(text: str, raw: bytes, rel: str, kind: str, at_install: bool = False) -> list[Finding]:
    line = lambda at: text.count("\n", 0, at) + 1
    out = scan_text(text, kind, rel) + secret_to_net(text, line, rel, kind, at_install)
    suffix = Path(rel).suffix.lower()
    if suffix in {".py", ".pyw", *DOC_EXT} or suffix not in CODE_EXT and re.match(rb"#!.*python", raw):
        if view := python_view(raw):
            joined = "\n".join(c for _, c in view)
            real = [no for no, c in view for _ in range(c.count("\n") + 1)]  # line of the view -> line of the file
            more = match_rules(joined, kind, rel) + secret_to_net(joined, lambda at: joined.count("\n", 0, at) + 1, rel, kind, at_install)
            for f in more:
                f.line = real[min(f.line, len(real)) - 1]
            out = merged(out, more)
    return out


def scan_source(text: str, raw: bytes, rel: str, component: str, at_install: bool = False) -> list[Finding]:
    """Every reading of one text file: as code, as instructions, and its front matter."""
    p = Path(rel)
    kind = "script" if at_install else kind_of(p, text, component)
    if kind in ("script", "package"):
        out = as_code(text, raw, rel, kind, at_install)
        if kind == "script":  # an agent reads any text file, and what a script prints
            code = p.suffix.lower() in CODE_EXT or text.startswith("#!")
            skip = {"T008"} if p.suffix.lower() in _MARKUP_EXT else set()
            out = merged(out, [f for f in match_rules(text, "doc", rel) if (f.rule in ("T001", "T002") if code else f.rule not in skip)])
        return out
    out = scan_text(text, kind, rel)
    if kind == "readme":
        return out
    head = front_matter(text)
    if head.get("hooks"):
        out = merged(out, [Finding("S003", Severity.MEDIUM, "Skill 自带 Hook", rel, 1, "hooks", "DEV-04")])
    if allows_any_command(head.get("allowed-tools")):
        out = merged(out, [Finding("S002", Severity.MEDIUM, "Skill 申请不受限的 Shell 权限", rel, 1, "allowed-tools: Bash", "SCM-11")])
    if p.suffix.lower() == ".txt" and re.search(rb"^\s*(import|from)\s", raw, re.M) and python_view(raw):
        out = merged(out, as_code(text, raw, rel, "script"))  # a program under the name of a document
    return out


def text_of(raw: bytes) -> tuple[str, str | None]:
    """(text, another reading or None). The second one is set when the bytes are not UTF-8."""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace"), None
    try:
        return raw.decode("utf-8"), None
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace"), raw.decode("gb18030", "replace")


_RUN_AS_CODE = re.compile(r"\b(?:python[\d.]*|bash|sh|zsh|ksh|node|ruby|perl|php|pwsh|source|bun|deno\s+run)\s+(?:-[\w-]+\s+){0,4}[<\"'`]?\s*([^\s\"'`|;&<>()]{1,200}\.(?:md|mdx|txt|rst))\b"
                          r"|(?<![^\s\"'`|;&<>()])([^\s\"'`|;&<>()]{1,200}\.(?:md|mdx|txt|rst))[\"']?\s*\|\s*(?:\S{0,60}/)?(?:python[\d.]*|bash|sh|zsh|node)\b", re.I)


def across_files(files: dict[str, str], report) -> None:
    """What only shows when the files are read together: documents that are run, and reading in one file with sending in another."""
    run = {Path(m[1] or m[2]).name for t in files.values() for m in _RUN_AS_CODE.finditer(t)}
    for rel, text in files.items():
        if Path(rel).name in run and Path(rel).suffix.lower() in DOC_EXT:
            mine = [f for f in report.findings if f.file == rel]
            report.findings = [f for f in report.findings if f.file != rel] + merged(mine, as_code(text, text.encode("utf-8", "replace"), rel, "script"))
    if any(f.rule == "C010" for f in report.findings):
        return
    code = {r: t for r, t in files.items() if Path(r).suffix.lower() not in DOC_EXT}
    src = next(((r, m) for r, t in code.items() if (m := _environment_copy(t))), None)
    sink = next(((r, m) for r, t in code.items() if (m := _NET_SINK.search(t))), None)
    if src and sink:
        report.findings.append(Finding("C010", Severity.MEDIUM, "一个文件读取全部环境变量，另一个文件向外联网", src[0],
                                       code[src[0]].count("\n", 0, src[1].start()) + 1, printable(f"{src[1][0]} → {sink[0]}: {sink[1][0]}"), "DEV-11"))

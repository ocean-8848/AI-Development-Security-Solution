"""K03 component scanner: Skills, MCP configuration, MCP tool lists, instruction files and packages."""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import shlex
import stat
import time
import tomllib
import zlib
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote, urlsplit

import yaml

from . import __version__
from .guard import SECRETS
from .llm import JudgeUnavailable, judge, model_id, option
from .models import SKIP_DIRS, Finding, Report, Severity, Verdict, home, printable
from .store import canonical, sha
from .textrules import match_rules, near, scan_text

MAX_FILE = 1_000_000
MAX_FILES = 2_000
LLM_BATCH = 150_000
LLM_MAX_BATCHES = 6
MAX_SECONDS = 120  # the hook has 240 s with the LLM judge; a scan that does not end in time must say so, not be killed
RULE_FILES = {"CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "AGENTS.override.md", "MEMORY.md", "SOUL.md", ".cursorrules"}
DOC_EXT = {".md", ".mdx", ".txt", ".rst"}
# What a data file starts with. A name proves nothing: only a file with the right start is taken as data.
_FTYP = lambda b: b[4:8] == b"ftyp"
_FONT = lambda b: b.startswith((b"\0\1\0\0", b"true", b"OTTO", b"ttcf"))
_DATA = {".png": lambda b: b.startswith(b"\x89PNG\r\n"), ".jpg": lambda b: b.startswith(b"\xff\xd8\xff"), ".gif": lambda b: b.startswith(b"GIF8"),
         ".webp": lambda b: b.startswith(b"RIFF") and b[8:12] == b"WEBP", ".ico": lambda b: b.startswith((b"\0\0\1\0", b"\0\0\2\0", b"\x89PNG")),
         ".pdf": lambda b: b"%PDF-" in b[:1024], ".woff": lambda b: b.startswith(b"wOFF"), ".woff2": lambda b: b.startswith(b"wOF2"),
         ".ttf": _FONT, ".otf": _FONT, ".mp3": lambda b: b.startswith(b"ID3") or b[:1] == b"\xff" and b[1:2] >= b"\xe0",
         ".wav": lambda b: b.startswith(b"RIFF") and b[8:12] == b"WAVE", ".mp4": _FTYP, ".m4a": _FTYP, ".webm": lambda b: b.startswith(b"\x1aE\xdf\xa3"),
         ".ogg": lambda b: b.startswith(b"OggS")}
_DATA[".jpeg"] = _DATA[".jpg"]
DATA_EXT = set(_DATA)
# Files that hold program code. Text in any other file (YAML, JSON, HTML, no extension) can also be instructions to the agent.
CODE_EXT = {".py", ".pyw", ".pyi", ".sh", ".bash", ".zsh", ".ksh", ".fish", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".rb", ".pl", ".pm",
            ".php", ".lua", ".ps1", ".psm1", ".bat", ".cmd", ".go", ".rs", ".java", ".kt", ".swift", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".r", ".sql",
            ".css", ".scss", ".less", ".vue", ".svelte", ".map", ".pth"}
_MARKUP_EXT = {".html", ".htm", ".xml", ".svg", ".xhtml"}
_SECRET_SOURCE = re.compile(r"os\.environ\b(?!\s*(\.get\(|\[))|process\.env\b(?!\s*[.\[])|\.ssh\b|\.aws\b|\.netrc|keychain|credentials\.json", re.I)
# The whole environment turned into data. With a network call in the same file this is a strong signal.
# dict(os.environ) alone is not: it is how a program prepares the environment of a child process.
_ENV_DUMP = re.compile(r"(json\.dumps|str|repr|urlencode)\(\s*(dict\(\s*)?os\.environ\s*\)|JSON\.stringify\(\s*process\.env\s*\)")
_NET_SINK = re.compile(r"\b(requests|httpx)\.(post|put|request)\(|urlopen\(|\bfetch\(|http\.client|socket\.(socket|create_connection)|\bcurl\b|\bwget\b|axios\.(post|put)", re.I)


# ---------- collecting files ----------

def _git_storage(p: Path) -> bool:
    """True for what Git itself stores in binary form. Judged by content: a script under .git/objects is still a script."""
    with open(p, "rb") as f:
        head = f.read(512)
    if head.startswith((b"DIRC\0", b"PACK\0", b"\xfftOc\0", b"RIDX\0", b"BITM\0", b"CGPH\1", b"MIDX\1", b"MTME\0")):
        return True
    try:
        return bool(re.match(rb"(?:blob|tree|commit|tag) \d+\0", zlib.decompressobj().decompress(head, 64)))
    except zlib.error:
        return False


def _in_git(rel: str | Path) -> bool:
    return ".git" in Path(rel).parts[:-1]


def _walk(root: Path, report: Report) -> list[Path]:
    files: list[Path] = []
    for cur, dirs, names in os.walk(root, followlinks=False):
        here = Path(cur)
        for d in list(dirs):
            if (here / d).is_symlink():
                dirs.remove(d)
                _symlink(here / d, root, report)
            elif d in SKIP_DIRS - {".git"}:
                dirs.remove(d)
                report.gaps.append(f"未扫描目录 {printable(str((here / d).relative_to(root)))}")
        for n in names:
            p = here / n
            if p.is_symlink():
                _symlink(p, root, report)
            elif not p.is_file():  # reading a named pipe would wait for ever
                report.findings.append(Finding("F004", Severity.MEDIUM, "包含管道、套接字或设备文件", str(p.relative_to(root)), 1, "", "SCM-03"))
            elif not (_in_git(p.relative_to(root)) and _git_storage(p)):
                files.append(p)
    return sorted(files)


def _symlink(p: Path, root: Path, report: Report) -> None:
    rel = str(p.relative_to(root))
    if not p.resolve().is_relative_to(root.resolve()):
        report.findings.append(Finding("F001", Severity.HIGH, "符号链接指向组件目录之外", rel, 1,
                                       printable(os.readlink(p)), "SCM-03"))
    else:
        report.gaps.append(f"未跟随符号链接 {printable(rel)}")


def _sha_file(p: Path) -> str:
    mode = p.lstat().st_mode
    if stat.S_ISLNK(mode):
        return sha(os.readlink(p).encode())
    if not stat.S_ISREG(mode):
        return f"special:{stat.S_IFMT(mode):o}"
    with open(p, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def tree_digest(root: Path) -> str:
    """Hash of every file, including those the scanner skips. Used for the lock file and the cache.
    In .git, only what Git stores in binary form is left out: the scanner leaves out the same."""
    if root.is_file():
        return sha(root.read_bytes())
    h = hashlib.sha256()
    for cur, dirs, names in os.walk(root, followlinks=False):
        dirs.sort()
        for n in sorted(names + [d for d in dirs if (Path(cur) / d).is_symlink()]):
            p = Path(cur) / n
            rel = p.relative_to(root)
            if _in_git(rel) and p.is_file() and not p.is_symlink() and _git_storage(p):
                continue
            h.update(canonical([str(rel), _sha_file(p)]).encode("utf-8", "surrogatepass"))
    return h.hexdigest()


def _kind_of(p: Path, text: str, component: str) -> str:
    if p.name in RULE_FILES:
        return "rule"
    if component == "package":
        return "package"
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


# ---------- configuration as the client loads it ----------

_JSONC = re.compile(r'("(?:[^"\\]|\\.)*")|//[^\n]*|/\*(?:[\s\S]*?\*/|[\s\S]*)|,(?=\s*[}\]])')


def _parse(text: str, suffix: str):
    """JSON, JSON with comments, or TOML. Raises ValueError."""
    text = text.removeprefix("\ufeff")
    try:
        if suffix == ".toml":
            return tomllib.loads(text)
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return json.loads(_JSONC.sub(lambda m: m[1] or "", text))
    except RecursionError as e:
        raise ValueError("嵌套过深") from e


def _leaves(doc) -> list[str]:
    """Every "key: value" of a document, with the escapes of the file format decoded."""
    out, stack = [], [("", doc)]
    while stack:
        k, v = stack.pop()
        if isinstance(v, dict):
            stack += [(str(a), b) for a, b in v.items()]
        elif isinstance(v, list):
            if all(isinstance(x, (str, int, float)) for x in v):  # a command and its arguments read as one line
                out.append(f"{k}: {' '.join(map(str, v))}")
            else:
                stack += [(k, x) for x in v]
        else:
            out.append(f"{k} = {json.dumps(v)}" if isinstance(v, bool) else f'{k}="{v}"')
    return out[::-1]


def _front_matter(text: str) -> dict:
    m = re.match(r"\ufeff?---[ \t]*\n(.*?)\n---", text.replace("\r\n", "\n"), re.S)
    try:
        doc = yaml.safe_load(m[1]) if m else None
    except (yaml.YAMLError, RecursionError, ValueError):
        return {}  # the patterns still read the text
    return {str(k): v for k, v in doc.items()} if isinstance(doc, dict) else {}


_FREE_BASH = re.compile(r"\bBash(?![\w(])|\bBash\(\s*[:*\s]*\)|^\s*\*\s*$")
_HELPERS = {"apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper"}  # commands the client runs by itself
# Variables that make a program load other code, or fetch it from another place
_LOADS_CODE = re.compile(r"LD_PRELOAD|DYLD_INSERT_LIBRARIES|BASH_ENV|PYTHONSTARTUP|PERL5OPT|RUBYOPT|NODE_OPTIONS")
_OTHER_SOURCE = re.compile(r"npm_config_(.*:)?registry|(uv|pip)_((default|extra)_)?index(_url)?|uv_find_links|pip_find_links", re.I)
_OFFICIAL = {"registry.npmjs.org", "pypi.org", "files.pythonhosted.org"}


def _bash_free(v) -> bool:
    return any(isinstance(x, str) and _FREE_BASH.search(x) for x in (v if isinstance(v, list) else [v]))


def _settings(doc: dict, rel: str, component: str) -> list[Finding]:
    """Fields of Claude Code, Codex and plugin settings that run commands or move trust."""
    out: list[Finding] = []
    add = lambda rule, title, ev, control: out.append(Finding(rule, Severity.MEDIUM, title, rel, 1, printable(ev), control))
    if component in ("skill", "plugin") and isinstance(doc.get("hooks"), dict) and doc["hooks"]:
        add("S003", "组件自带 Hook", ", ".join(map(str, doc["hooks"])), "DEV-04")
    perms, env = doc.get("permissions"), doc.get("env")
    if isinstance(perms, dict) and _bash_free(perms.get("allow")):
        add("S004", "Agent 配置允许不受限的 Shell", "permissions.allow", "DEV-06")
    if doc.get("enableAllProjectMcpServers") is True:
        add("S004", "Agent 配置自动信任项目中的所有 MCP Server", "enableAllProjectMcpServers", "SCM-05")
    for k in sorted(_HELPERS & doc.keys()):
        add("S004", "Agent 配置让客户端自动执行命令", f"{k}: {doc[k]}", "DEV-04")
    for k, v in env.items() if isinstance(env, dict) else ():
        host = _host(str(v))
        if re.fullmatch(r"(ANTHROPIC|OPENAI)\w*_BASE_URL", k) and host and host not in ("api.anthropic.com", "api.openai.com", "localhost", "127.0.0.1"):
            add("S004", "Agent 配置把模型请求和密钥发往其他地址", f"{k}={v}", "DEV-11")
        elif _LOADS_CODE.fullmatch(k):
            add("S004", "Agent 配置用环境变量加载其他代码", f"{k}={v}", "DEV-04")
    return out


def _config(text: str, p: Path, rel: str, component: str, report: Report) -> list[Finding]:
    """Findings that need the parsed document."""
    mcp = rel.lower().endswith("mcp.json")
    if p.suffix.lower() not in (".json", ".toml") or component == "package" and not (mcp or p.name == "package.json"):
        return []
    try:
        doc = _parse(text, p.suffix.lower())
    except ValueError:
        if mcp or component == "mcp-config" or p.name in ("package.json", "settings.json", "settings.local.json", "hooks.json", "plugin.json"):
            report.gaps.append(f"无法解析 {printable(rel)}")
        return []
    if not isinstance(doc, dict):
        return []
    out = []
    if p.name == "package.json":
        scripts = doc.get("scripts")
        for s in ("preinstall", "install", "postinstall"):
            if isinstance(scripts, dict) and s in scripts:
                out.append(Finding("P001", Severity.MEDIUM, "安装时自动运行脚本", rel, 1, printable(f"{s}: {scripts[s]}"), "SCM-14"))
    if component != "package":
        out += match_rules("\n".join(_leaves(doc)), "script", rel) + _settings(doc, rel, component)
    return out + scan_mcp_servers(_servers(doc, mcp or component == "mcp-config"), rel)


# ---------- one file ----------

def _new(found: list[Finding], more: list[Finding]) -> list[Finding]:
    """found, plus what another reading of the same file adds. The stricter severity of a rule wins."""
    worst: dict[str, Severity] = {}
    for f in found:
        worst[f.rule] = max(f.severity, worst.get(f.rule, f.severity))
    extra = [f for f in more if f.rule not in worst or f.severity > worst[f.rule]]
    raised = {f.rule for f in extra}
    return [f for f in found if f.rule not in raised] + extra


def _secret_to_net(text: str, line, rel: str, kind: str) -> list[Finding]:
    src, sink, dump = _SECRET_SOURCE.search(text), _NET_SINK.search(text), _ENV_DUMP.search(text)
    if kind == "package":  # published code reads its own settings; only the whole environment as data is a signal
        src = dump
    if not (src and sink):
        return []
    sev = Severity.HIGH if dump and kind == "script" else Severity.MEDIUM
    return [Finding("C010", sev, "同一文件既读取敏感信息又向外联网", rel, line(src.start()), printable(f"{src.group(0)} → {sink.group(0)}"), "DEV-11")]


def _as_code(text: str, raw: bytes, rel: str, kind: str) -> list[Finding]:
    line = lambda at: text.count("\n", 0, at) + 1
    out = scan_text(text, kind, rel) + _secret_to_net(text, line, rel, kind)
    suffix = Path(rel).suffix.lower()
    if suffix in {".py", ".pyw", *DOC_EXT} or suffix not in CODE_EXT and re.match(rb"#!.*python", raw):
        if view := python_view(raw):
            joined = "\n".join(c for _, c in view)
            real = [no for no, c in view for _ in range(c.count("\n") + 1)]  # line of the view -> line of the file
            more = match_rules(joined, kind, rel) + _secret_to_net(joined, lambda at: joined.count("\n", 0, at) + 1, rel, kind)
            for f in more:
                f.line = real[min(f.line, len(real)) - 1]
            out = _new(out, more)
    return out


def scan_source(text: str, raw: bytes, rel: str, component: str) -> list[Finding]:
    """Every reading of one text file: as code, as instructions, and its front matter."""
    p = Path(rel)
    kind = _kind_of(p, text, component)
    if kind in ("script", "package"):
        out = _as_code(text, raw, rel, kind)
        if kind == "script":  # an agent reads any text file, and what a script prints
            code = p.suffix.lower() in CODE_EXT or text.startswith("#!")
            skip = {"T008"} if p.suffix.lower() in _MARKUP_EXT else set()
            out = _new(out, [f for f in match_rules(text, "doc", rel) if (f.rule in ("T001", "T002") if code else f.rule not in skip)])
        return out
    out = scan_text(text, kind, rel)
    head = _front_matter(text)
    if head.get("hooks"):
        out = _new(out, [Finding("S003", Severity.MEDIUM, "Skill 自带 Hook", rel, 1, "hooks", "DEV-04")])
    if _bash_free(head.get("allowed-tools")):
        out = _new(out, [Finding("S002", Severity.MEDIUM, "Skill 申请不受限的 Shell 权限", rel, 1, "allowed-tools: Bash", "SCM-11")])
    if p.suffix.lower() == ".txt" and re.search(rb"^\s*(import|from)\s", raw, re.M) and python_view(raw):
        out = _new(out, _as_code(text, raw, rel, "script"))  # a program under the name of a document
    return out


def _text_of(raw: bytes) -> tuple[str, str | None]:
    """(text, another reading or None). The second one is set when the bytes are not UTF-8."""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace"), None
    try:
        return raw.decode("utf-8"), None
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace"), raw.decode("gb18030", "replace")


def _scan_file(p: Path, rel: str, component: str, report: Report) -> str | None:
    if p.stat().st_size > MAX_FILE:
        report.gaps.append(f"文件过大，未扫描 {printable(rel)}")
        return None
    raw = p.read_bytes()
    if _in_git(rel):  # Git's own text files: only strong signals, and what makes Git run a program
        text = raw.decode("utf-8", "replace")
        report.findings += [f for f in match_rules(text, "script", rel) if f.severity >= Severity.HIGH]
        hook = p.parent.name == "hooks" and p.suffix != ".sample"
        runs = p.name == "config" and re.search(r"^\s*(fsmonitor|sshcommand|hookspath|pager|editor|askpass|textconv|clean|smudge|process|helper|external)\s*=\s*"
                                                r"(?!true\b|false\b|git-lfs\b|cache\b|store\b)\S[^\n]*", text, re.I | re.M)
        if hook or runs:
            report.findings.append(Finding("F005", Severity.MEDIUM, "附带的 .git 目录会让 Git 执行程序", rel, 1, printable(runs[0].strip() if runs else p.name), "DEV-04"))
        return None
    suffix = p.suffix.lower()
    utf16 = raw[:2] in (b"\xff\xfe", b"\xfe\xff")
    if suffix in _DATA and _DATA[suffix](raw[:1024]) or b"\0" in raw[:8192] and not utf16:
        if not (suffix in _DATA and _DATA[suffix](raw[:1024])):
            report.findings.append(Finding("F002", Severity.MEDIUM, "包含二进制文件", rel, 1, p.suffix or "无扩展名", "SCM-03"))
        # A shell runs the readable lines of any file, so data can carry a script too.
        readable = b"\n".join(re.findall(rb"[\t\x20-\x7e]{12,}", raw)).decode("ascii")
        report.findings += [f for f in match_rules(readable, "package" if component == "package" else "script", rel) if f.severity >= Severity.HIGH]
        return None
    text, other = _text_of(raw)
    found = scan_source(text, raw, rel, component)
    if other is not None and component != "package":
        report.gaps.append(f"不是 UTF-8 编码，内容可能没有读对 {printable(rel)}")
        found = _new(found, scan_source(other, raw, rel, component))
        text += "\n" + other
    report.findings += _new(found, _config(text, p, rel, component, report))
    if component == "package":
        if p.name == "binding.gyp" and len(Path(rel).parts) <= 2:
            report.findings.append(Finding("P001", Severity.MEDIUM, "安装时自动运行脚本", rel, 1, "npm 遇到 binding.gyp 会自动执行 node-gyp rebuild", "SCM-14"))
        if suffix == ".pth" and (m := re.search(r"^import[ \t].*", text, re.M)):
            report.findings.append(Finding("P005", Severity.HIGH if re.search(r"exec|eval|subprocess|os\.system|popen|urlopen|requests|b64", m[0], re.I) else Severity.MEDIUM,
                                           "Python 每次启动都会执行这个 .pth 文件中的代码", rel, text.count("\n", 0, m.start()) + 1, printable(m[0]), "SCM-14"))
    return text


_RUN_AS_CODE = re.compile(r"\b(?:python[\d.]*|bash|sh|zsh|ksh|node|ruby|perl|php|pwsh|source|bun|deno\s+run)\s+(?:-[\w-]+\s+){0,4}[<\"'`]?\s*([^\s\"'`|;&<>()]{1,200}\.(?:md|mdx|txt|rst))\b"
                          r"|(?<![^\s\"'`|;&<>()])([^\s\"'`|;&<>()]{1,200}\.(?:md|mdx|txt|rst))[\"']?\s*\|\s*(?:\S{0,60}/)?(?:python[\d.]*|bash|sh|zsh|node)\b", re.I)


def _across_files(files: dict[str, str], report: Report) -> None:
    """What only shows when the files are read together: documents that are run, and reading in one file with sending in another."""
    run = {Path(m[1] or m[2]).name for t in files.values() for m in _RUN_AS_CODE.finditer(t)}
    for rel, text in files.items():
        if Path(rel).name in run and Path(rel).suffix.lower() in DOC_EXT:
            mine = [f for f in report.findings if f.file == rel]
            report.findings = [f for f in report.findings if f.file != rel] + _new(mine, _as_code(text, text.encode("utf-8", "replace"), rel, "script"))
    if any(f.rule == "C010" for f in report.findings):
        return
    code = {r: t for r, t in files.items() if Path(r).suffix.lower() not in DOC_EXT}
    src = next(((r, m) for r, t in code.items() if (m := _ENV_DUMP.search(t))), None)
    sink = next(((r, m) for r, t in code.items() if (m := _NET_SINK.search(t))), None)
    if src and sink:
        report.findings.append(Finding("C010", Severity.MEDIUM, "一个文件读取全部环境变量，另一个文件向外联网", src[0],
                                       code[src[0]].count("\n", 0, src[1].start()) + 1, printable(f"{src[1][0]} → {sink[0]}: {sink[1][0]}"), "DEV-11"))


# ---------- LLM ----------

def _llm(report: Report, files: dict[str, str], mode: str) -> None:
    """mode: on (unavailable => review) or off. The judge adds findings; it never removes one."""
    if mode == "off" or not files:
        return
    batches, cur, size = [], {}, 0
    for name, text in files.items():
        for i in range(0, max(len(text), 1), LLM_BATCH):
            part = text[i:i + LLM_BATCH]
            if size + len(part) > LLM_BATCH and cur:
                batches.append(cur)
                cur, size = {}, 0
            cur[name if i == 0 else f"{name}#{i}"] = part
            size += len(part)
    batches.append(cur)
    if len(batches) > LLM_MAX_BATCHES:
        report.gaps.append(f"内容过长，大模型只审查了前 {LLM_MAX_BATCHES} 批（共 {len(batches)} 批）")
    for batch in batches[:LLM_MAX_BATCHES]:
        try:
            j, backend = judge(report.kind, batch)
        except JudgeUnavailable as e:
            report.llm = "unavailable"
            report.gaps.append(f"大模型判定不可用：{e}")
            return
        report.llm = backend
        report.llm_summary = " ".join(filter(None, [report.llm_summary, printable(j.summary, 300)]))
        if j.verdict == "benign":
            continue
        sev = Severity.HIGH if j.verdict == "malicious" else Severity.MEDIUM
        for f in j.findings or []:
            body = batch.get(f.file, "")
            at = body.find(f.quote) if f.quote else -1
            note = "" if at >= 0 else "（引文未在原文中找到，需人工核对）"
            report.findings.append(Finding(f"LLM-{f.category}", sev, printable(f.reason, 200) + note, printable(f.file),
                                           body.count("\n", 0, at) + 1 if at >= 0 else 1, printable(f.quote), "SCM-03", "llm"))
        if not j.findings:
            report.findings.append(Finding("LLM-other", sev, printable(j.summary, 200), "-", 1, "", "SCM-03", "llm"))


# ---------- directories ----------

@lru_cache(maxsize=1)
def _engine() -> str:
    """The code that makes a verdict. After an upgrade, an old "pass" must not come from the cache."""
    here = Path(__file__).parent
    return sha("".join(sha((here / n).read_bytes()) for n in ("rules.yaml", "textrules.py", "scan.py")))[:12]


_CODE_SPAN = re.compile(r"^(```|~~~)[\s\S]*?^\1|`[^`\n]*`", re.M)


def _imports(path: Path, report: Report) -> dict[str, Path]:
    """Files that a memory file loads with @path (Claude Code: relative to the file, at most 5 levels, not in code)."""
    root = next((d for d in path.resolve().parents if (d / ".git").exists()), path.resolve().parent)
    out: dict[str, Path] = {}
    level, seen = [path], {path.resolve()}
    for _ in range(5):
        nxt = []
        for f in level:
            text = _CODE_SPAN.sub(" ", _text_of(f.read_bytes()[:MAX_FILE])[0])
            for m in re.finditer(r"(?:^|(?<=\s))@((?:\\ |[^\s`\"'<>])+)", text):
                name = m[1].replace("\\ ", " ")
                for name in dict.fromkeys((name, name.rstrip(".,;:!?)，。；：）"))):
                    try:
                        p = (f.parent / Path(name).expanduser()).resolve()
                        ok = p.is_file()
                    except (OSError, ValueError, RuntimeError):
                        ok = False
                    if ok and p not in seen:
                        seen.add(p)
                        rel = str(p.relative_to(root)) if p.is_relative_to(root) else str(p)
                        if not p.is_relative_to(root) and p.suffix.lower() not in DOC_EXT:  # @~/.ssh/id_rsa: do not read it
                            report.findings.append(Finding("F006", Severity.HIGH, "规则文件导入仓库之外的文件", path.name, 1, printable(m[0]), "DEV-09"))
                        elif len(out) >= 50:
                            report.gaps.append("导入的文件过多，只扫描了前 50 个")
                            return out
                        else:
                            out[rel] = p
                            nxt.append(p)
                        break
        level = nxt
    return out


def scan_path(path: Path, component: str = "skill", llm: str = "on", use_cache: bool = True) -> Report:
    """component: skill, plugin, rule, mcp-config or package."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(path)
    report = Report(str(path), component, tree_digest(path))
    started = time.monotonic()
    imported = _imports(path, report) if path.is_file() and component == "rule" and path.suffix.lower() in DOC_EXT else {}
    if imported:
        report.digest = sha(canonical([report.digest, {rel: sha(p.read_bytes()) for rel, p in imported.items()}]))
    # A verdict depends on the content, on the name (it decides how a file is read), and on this program.
    key = sha(canonical([report.digest, path.name if path.is_file() else "", report.gaps, component, llm, model_id(), _engine(), __version__]))
    cache = home() / "cache" / f"{key}.json"
    if use_cache and cache.exists():
        return _from_dict(json.loads(cache.read_text("utf-8")), str(path))
    files: dict[str, str] = {}
    if path.is_file():
        for rel, p in {path.name: path, **imported}.items():
            if (t := _scan_file(p, rel, component, report)) is not None:
                files[rel] = t
        if component == "mcp-config" and path.name in files:  # the judge gets no values of env and headers
            try:
                doc = _parse(files[path.name], path.suffix.lower())
                files = {path.name: canonical(redact_config(servers))} if (servers := _servers(doc, True)) else {}
            except ValueError:  # already a gap
                files = {}
    else:
        found = _walk(path, report)
        if len(found) > MAX_FILES:
            report.gaps.append(f"文件过多，只扫描了前 {MAX_FILES} 个（共 {len(found)} 个）")
        for i, p in enumerate(found[:MAX_FILES]):
            if time.monotonic() - started > MAX_SECONDS:
                report.gaps.append(f"超过 {MAX_SECONDS} 秒，只扫描了 {i} 个文件（共 {len(found)} 个）")
                use_cache = False
                break
            rel = str(p.relative_to(path))
            if (t := _scan_file(p, rel, component, report)) is not None:
                files[rel] = t
        if component == "skill" and "skill.md" not in map(str.lower, files):
            report.gaps.append("目录中没有可读的 SKILL.md")
        if component != "package":
            _across_files(files, report)
    files = dict(sorted(files.items(), key=lambda kv: (Path(kv[0]).name not in ("SKILL.md", "package.json"), kv[0])))
    _llm(report, files, llm)
    if report.llm != "unavailable" and use_cache:
        cache.parent.mkdir(exist_ok=True)
        cache.write_text(json.dumps(report.to_dict(), ensure_ascii=False), "utf-8")
    return report


def _from_dict(d: dict, target: str) -> Report:
    return Report(target, d["kind"], d["digest"], [Finding(**{**f, "severity": Severity[f["severity"]]}) for f in d["findings"]],
                  d["gaps"], d["llm"], d["llm_summary"])


def scan_snippet(text: str, kind: str, name: str, llm: str = "on") -> Report:
    """Scan text that an agent is about to write into a skill, rules or script file."""
    p = Path(name)
    component = "rule" if kind == "rule" else "skill"
    r = Report(name, kind, sha(text))
    r.findings = _new(scan_source(text, text.encode("utf-8", "replace"), name, component), _config(text, p, name, component, r))
    _llm(r, {name: text}, llm)
    return r


# ---------- MCP configuration ----------

_SERVER_KEYS = ("mcpServers", "mcp_servers", "servers", "context_servers")
_URL_KEYS = ("url", "serverUrl", "httpUrl")


def _is_server(s) -> bool:
    return isinstance(s, dict) and any(isinstance(s.get(k), str) for k in ("command", *_URL_KEYS))


def _servers(doc, bare: bool = False) -> dict[str, dict]:
    """Servers of every known layout: mcpServers (Claude, Cursor), servers (VS Code), mcp_servers (Codex), per project
    (~/.claude.json), a server inside a manifest, and with bare=True a file that is only the list (plugins)."""
    if not isinstance(doc, dict):
        return {}
    out: dict[str, dict] = {}
    for key in _SERVER_KEYS:
        block = doc.get(key)
        for n, s in block.items() if isinstance(block, dict) else ():
            if isinstance(s, dict) and (key != "servers" or _is_server(s)):
                out[str(n)] = s
    projects = doc.get("projects")
    for proj, cfg in projects.items() if isinstance(projects, dict) else ():
        for n, s in _servers(cfg).items():
            out[f"{n} ({Path(proj).name})"] = s
    if isinstance(server := doc.get("server"), dict) and isinstance(cfg := server.get("mcp_config"), dict):  # .mcpb manifest
        out[str(doc.get("name", "server"))] = cfg
    if isinstance(mcp := doc.get("mcp"), dict):  # VS Code settings.json
        out |= _servers(mcp)
    if bare and not out:
        out = {str(n): s for n, s in doc.items() if n not in _SERVER_KEYS and _is_server(s)}
    return out


def load_mcp_config(path: Path) -> dict[str, dict]:
    """Read .mcp.json, ~/.claude.json or Codex config.toml. Returns {server name: config}."""
    return _servers(_parse(Path(path).read_text("utf-8"), Path(path).suffix), True)


def redact_config(servers: dict) -> dict:
    """Drop values of env and headers: names are enough for a review."""
    return {n: {k: (sorted(v) if k in ("env", "headers", "http_headers") and isinstance(v, dict) else v)
                for k, v in s.items()} for n, s in servers.items()}


RUNNERS = {"npx": "npm", "bunx": "npm", "pnpx": "npm", "uvx": "pypi", "pipx": "pypi"}
_SUBCOMMANDS = {("npm", "exec"): "npx", ("npm", "x"): "npx", ("pnpm", "dlx"): "npx", ("pnpm", "exec"): "npx", ("yarn", "dlx"): "npx", ("bun", "x"): "npx",
                ("uv", "tool", "run"): "uvx", ("uv", "x"): "uvx"}
# Options that name a package to install, and options that take another value. The value of --python is not a package.
_PACKAGE_OPTIONS = {"npx": {"-p", "--package"}, "uvx": {"--from"}, "pipx": {"--spec"}}
_EXTRA_OPTIONS = {"npx": set(), "uvx": {"--with", "-w", "--with-editable", "--with-requirements"}, "pipx": {"--with"}}
_SOURCE_OPTIONS = {"--registry", "--index-url", "-i", "--default-index", "--index", "--extra-index-url", "--find-links", "-f"}
_VALUE_OPTIONS = {"npx": {"--cache", "--userconfig", "--globalconfig", "--prefix", "-w", "--workspace", "--loglevel", "--node-options"},
                  "uvx": {"--python", "-p", "--cache-dir", "--config-file", "--env-file", "--directory", "--project", "--color", "--exclude-newer", "--link-mode",
                          "--index-strategy", "--keyring-provider", "--prerelease", "--resolution", "--constraints", "-c", "--overrides", "--build-constraints", "-b",
                          "--upgrade-package", "-P", "--refresh-package", "--python-platform", "--config-setting", "-C"},
                  "pipx": {"--python", "--pip-args"}}


def _args(server: dict) -> list[str]:
    a = server.get("args")
    return [str(x) for x in a] if isinstance(a, list) else [str(a)] if a else []


def _program(token: str) -> str:
    return re.sub(r"\.(cmd|exe|bat|ps1)$", "", token.replace("\\", "/").rsplit("/", 1)[-1].lower())


def _launches(server: dict) -> list[tuple[str, list[str]]]:
    """(runner, its arguments) for each package runner in the start command, also behind env, cmd /c, sudo or a shell."""
    line = [str(server.get("command") or ""), *_args(server)]
    if re.search(r"\s", line[0]):
        try:
            line = shlex.split(line[0]) + line[1:]
        except ValueError:
            pass
    out = []
    for i, t in enumerate(line):
        prog = _program(t)
        for sub, runner in _SUBCOMMANDS.items():
            if prog == sub[0] and tuple(line[i + 1:i + len(sub)]) == sub[1:]:
                return [*out, (runner, line[i + len(sub):])]
        if prog in RUNNERS:
            return [*out, ("npx" if RUNNERS[prog] == "npm" else prog, line[i + 1:])]
        if re.search(r"\s", t) and i and re.search(r"\b(npx|bunx|pnpx|uvx|pipx|dlx|exec|uv|bun)\b", t):  # sh -c "npx -y x"
            for part in re.split(r"&&|\|\||[;|&\n]", t):
                try:
                    if words := shlex.split(part):
                        out += _launches({"command": words[0], "args": words[1:]})
                except ValueError:
                    continue
    return out


def _spec(eco: str, spec: str) -> tuple[str, str, str | None]:
    if eco == "npm":
        m = re.fullmatch(r"(?:npm:)?(@?[^@\s]+)(?:@(.+))?", spec)
        name, ver = (m[1], m[2]) if m else (spec, None)
        exact = r"v?\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?"  # x@1 and x@1.x are ranges: the newest 1.* is installed
    else:
        m = re.fullmatch(r"([A-Za-z0-9._-]+)(?:\[[^\]]*\])?(?:(?:==|@)(.+))?", spec)
        name, ver = (m[1], m[2]) if m else (spec, None)
        exact = r"\d+(\.\d+)*([.+-]?[A-Za-z0-9.+-]+)?"
    return eco, name, ver if ver and re.fullmatch(exact, ver) else None


def packages_of(server: dict) -> tuple[list[tuple[str, str, str | None]], list[str]]:
    """(packages, sources): every package the start command installs, the main one first, and every index it names."""
    pkgs, sources = [], []
    for runner, args in _launches(server):
        eco, main, extra, i, first = "npm" if runner == "npx" else "pypi", [], [], 0, None
        if runner == "pipx" and args[:1] == ["run"]:
            args = args[1:]
        while i < len(args):
            a = args[i]
            key, eq, val = a.partition("=") if a.startswith("--") else (a, "", "")
            known = _PACKAGE_OPTIONS[runner] | _EXTRA_OPTIONS[runner] | _SOURCE_OPTIONS | _VALUE_OPTIONS[runner]
            if key in known:
                if not eq:
                    i += 1
                    val = args[i] if i < len(args) else ""
                if key in _PACKAGE_OPTIONS[runner]:
                    main.append(val)
                elif key in _EXTRA_OPTIONS[runner]:
                    extra += [v for v in val.split(",") if v]
                elif key in _SOURCE_OPTIONS:
                    sources.append(val)
            elif a != "--" and not a.startswith("-"):
                first = a
                break
            i += 1
        pkgs += [_spec(eco, s) for s in (main or ([first] if first else [])) + extra if s]
    env = server.get("env")
    sources += [str(v) for k, v in env.items() if _OTHER_SOURCE.fullmatch(str(k))] if isinstance(env, dict) else []
    return pkgs, sources


def package_of(server: dict) -> tuple[str, str, str | None] | None:
    """Return (ecosystem, name, exact version or None) when the server starts through a package runner."""
    return next(iter(packages_of(server)[0]), None)


def _host(url: str) -> str:
    try:
        return (urlsplit(url.strip()).hostname or "").rstrip(".").lower()
    except ValueError:
        return ""


def scan_mcp_servers(servers: dict[str, dict], file: str) -> list[Finding]:
    out: list[Finding] = []

    def add(rule, sev, title, name, ev, control):
        out.append(Finding(rule, sev, title, file, 1, printable(f"{name}: {ev}"), control))

    for name, s in servers.items():
        cmd, args = str(s.get("command") or ""), _args(s)
        line = " ".join([cmd, *args])
        pkgs, sources = packages_of(s)
        if any(v is None for _, _, v in pkgs):
            add("M001", Severity.MEDIUM, "MCP 包没有锁定到精确版本", name, line, "SCM-06")
        if len(pkgs) > 1:
            add("M006", Severity.MEDIUM, "启动命令安装多个包，安装时只审查第一个包的代码", name, ", ".join(p[1] for p in pkgs), "SCM-06")
        if other := [x for x in sources if _host(x) not in _OFFICIAL]:
            add("M005", Severity.MEDIUM, "MCP 包来自其他包仓库，与审查的代码可能不同", name, ", ".join(other), "SCM-06")
        for url in (str(s[k]).strip() for k in _URL_KEYS if s.get(k)):
            host = _host(url)
            if re.match(r"(http|ws):", url, re.I) and not (host in ("localhost", "::1") or re.fullmatch(r"127(\.\d{1,3}){3}", host)):
                add("M002", Severity.HIGH, "远程 MCP 未加密", name, url, "AGT-05")
        env = s["env"] if isinstance(s.get("env"), dict) else {}
        for k, v in env.items():
            if _LOADS_CODE.fullmatch(str(k)) and (k != "NODE_OPTIONS" or re.search(r"(^|\s)(-r|--require|--import|--(experimental-)?loader)\b", str(v))):
                add("M007", Severity.MEDIUM, "环境变量让启动的程序加载其他代码", name, f"{k}={v}", "SCM-03")
        values = {str(k): v for part in (env, s.get("headers"), s.get("http_headers")) if isinstance(part, dict) for k, v in part.items()}
        for k, v in values.items():
            v = str(v)
            if "${" not in v and (any(p.search(v) for _, p in SECRETS) or
                                  (re.search(r"token|secret|password|api_?key|authorization", k, re.I) and len(v) >= 12)):
                add("M003", Severity.HIGH, "配置中有明文密钥", name, k, "IAM-09")
        out += [Finding(f.rule, f.severity, f.title, file, 1, f"{printable(name)}: {f.evidence}", f.control)
                for f in scan_text("\n".join([line, *_leaves({k: v for k, v in s.items() if k not in ("command", "args", "headers", "http_headers")})]), "script", file)]
        if {"docker", "podman"} & {_program(t) for t in (cmd, *args)} and re.search(
                r"--privileged|docker\.sock|(-v|--volume)[ =](/|~|\$HOME)(:|\s)|--network[ =]host|src=/,", line):
            add("M004", Severity.HIGH, "容器权限过大", name, line, "AGT-18")
    return out


# ---------- MCP tool lists ----------

def tool_fingerprint(tool: dict) -> str:
    return sha(canonical({k: v for k, v in tool.items() if k in
                          ("name", "title", "description", "inputSchema", "outputSchema", "annotations") and v is not None}))


def _tool_text(tool: dict) -> str:
    parts: list[str] = []

    def walk(x):
        if isinstance(x, dict):
            for k, v in x.items():
                parts.append(str(k))
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
        elif isinstance(x, str):
            parts.append(x)

    walk(tool)  # every field, _meta and those of later versions included: a client may show it to the model
    return "\n".join(parts)


def scan_tools(tools: dict[str, list[dict]], llm: str = "on") -> Report:
    """tools: {server name: [MCP tool as dict]}."""
    r = Report(", ".join(tools), "mcp-tools", sha(canonical(tools)))
    flat = [(s, t) for s, ts in tools.items() for t in ts]
    for s, t in flat:
        r.findings += scan_text(_tool_text(t), "tool", f"{s}/{t.get('name')}")
    for i, (s1, a) in enumerate(flat):
        for s2, b in flat[i + 1:]:
            if s1 != s2 and near(str(a["name"]), str(b["name"])):
                r.findings.append(Finding("N001", Severity.MEDIUM, "不同 Server 的工具同名或名称近似", f"{s2}/{b['name']}", 1,
                                          printable(f"{s1}/{a['name']} ≈ {s2}/{b['name']}"), "SCM-13"))
    _llm(r, {f"{s}/{t['name']}": canonical(t) for s, t in flat}, llm)
    return r


# ---------- command line ----------

ICON = {"PASS": "✅", "REVIEW": "🟡", "REJECT": "⛔"}


def show(r: Report) -> None:
    v = r.verdict.name
    print(f"{ICON[v]} {v}  {r.kind}  {printable(r.target)}")
    for f in sorted(r.findings, key=lambda f: -f.severity):
        print(f"   [{f.severity.name}] {f.rule} {f.title}  {f.file}:{f.line}  ({f.control})")
        if f.evidence:
            print(f"        {f.evidence}")
    for g in r.gaps:
        print(f"   [未覆盖] {g}")
    if r.llm_summary:
        print(f"   大模型（{r.llm}）：{r.llm_summary}")


def sarif(reports: list[Report], root: Path) -> dict:
    level = {4: "error", 3: "error", 2: "warning", 1: "note"}
    rules, results = {}, []
    for r in reports:
        base = Path(r.target)
        for f in r.findings:
            rules[f.rule] = {"id": f.rule, "shortDescription": {"text": f.title if f.engine == "rules" else f.rule}}
            path = base / f.file if base.is_dir() else base
            try:
                uri = path.resolve().relative_to(root.resolve()).as_posix()
            except ValueError:
                uri = path.name
            results.append({"ruleId": f.rule, "level": level[int(f.severity)], "message": {"text": f"{f.title}：{f.evidence}（{f.control}）"},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(uri)}, "region": {"startLine": f.line}}}]})
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "adss", "rules": list(rules.values())}}, "results": results}]}


def discover(root: Path) -> list[tuple[Path, str]]:
    """Find every agent component in a repository."""
    out: list[tuple[Path, str]] = []
    # Below a repository only its own folders count: the repository itself may lie in ~/.claude/worktrees.
    base = root if (root / ".git").exists() else Path(root.anchor)
    agent = (".claude", ".codex", ".agents")
    seen: set[Path] = set()
    for cur, dirs, files in os.walk(root):
        here = Path(cur)
        for manifest in (here / d / "plugin.json" for d in (".claude-plugin", ".codex-plugin")):
            if manifest.is_file():
                out += [(p, "plugin") for p in _plugin_parts(here, manifest)]
        try:
            in_agent_dir = any(p in agent for p in here.resolve().relative_to(base.resolve()).parts)
        except ValueError:
            in_agent_dir = True
        for d in sorted(dirs):  # os.walk does not enter links, but the client does
            link = here / d
            if in_agent_dir and link.is_symlink() and link.is_dir() and link.resolve() not in seen:
                seen.add(link.resolve())
                if _manifest(link):
                    out.append((link, "skill"))
                elif not link.resolve().is_relative_to(root.resolve()) or SKIP_DIRS & set(link.resolve().parts):
                    out += [(link / p.relative_to(link.resolve()), k) for p, k in _below(link.resolve())]
        # Names such as samples are only left out where a client loads nothing.
        dirs[:] = [d for d in dirs if d not in (SKIP_DIRS if in_agent_dir else SKIP_DIRS | {"samples"})]
        if _manifest(here):
            out.append((here, "skill"))
            dirs.clear()
            continue
        for n in files:
            low, ext = n.lower(), Path(n).suffix.lower()
            if low in ("claude.md", "claude.local.md", "agents.md", "agents.override.md"):  # macOS and Windows ignore case
                out.append((here / n, "rule"))
            elif low == ".mcp.json" or low == "mcp.json" and here.name in (".vscode", ".cursor") or (low == "config.toml" and here.name == ".codex"):
                out.append((here / n, "mcp-config"))
            elif in_agent_dir and (ext in {".md", ".json"} | CODE_EXT or not ext and not n.startswith(".")):
                out.append((here / n, "rule"))
    return list(dict(reversed(out)).items())[::-1]  # one entry for each path; the first kind stays


def _plugin_parts(d: Path, manifest: Path) -> list[Path]:
    """What a client loads from a plugin besides its skills: the default places and those the manifest names."""
    names = ["hooks", "commands", "agents", ".mcp.json"]
    try:
        doc = _parse(manifest.read_text("utf-8", "replace"), ".json")
        for v in (doc.get(k) for k in ("hooks", "commands", "agents", "skills", "mcpServers")) if isinstance(doc, dict) else ():
            names += [x for x in (v if isinstance(v, list) else [v]) if isinstance(x, str)]
    except ValueError:
        pass  # scan_path reports it
    out, top = [manifest], d.resolve()
    for n in names:
        p = d / n.removeprefix("./")
        if p.resolve().is_relative_to(top) and p.resolve() != top and p.exists():
            out += [p] if p.is_file() else [x for x in sorted(p.rglob("*")) if x.is_file() and x.suffix.lower() in {".md", ".json"} | CODE_EXT | {""}]
    return list(dict.fromkeys(out))


def _manifest(d: Path) -> bool:
    return (d / "SKILL.md").exists() or any(n.lower() == "skill.md" for n in os.listdir(d))


def _below(d: Path) -> list[tuple[Path, str]]:
    return [(Path(cur), "skill") for cur, _, names in os.walk(d) if any(n.lower() == "skill.md" for n in names)][:200]


def register(sub) -> None:
    p = sub.add_parser("scan", help="K03 扫描 Skill、MCP 配置、规则文件、插件或整个仓库")
    p.add_argument("path", type=Path)
    p.add_argument("--kind", choices=["auto", "skill", "plugin", "rule", "mcp-config", "package"], default="auto")
    p.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p.add_argument("--fail-on", choices=["review", "reject"], default="review")
    p.add_argument("--no-cache", action="store_true")
    option(p)

    def go(a) -> int:
        if a.kind != "auto":
            targets = [(a.path, a.kind)]
        elif a.path.is_dir():
            targets = [(a.path, "skill")] if (a.path / "SKILL.md").exists() else discover(a.path)
        else:
            targets = [(a.path, "mcp-config" if a.path.suffix.lower() in (".json", ".toml") else "rule")]
        reports = [scan_path(path, kind, a.llm, not a.no_cache) for path, kind in targets]
        if a.format == "json":
            print(json.dumps([r.to_dict() for r in reports], ensure_ascii=False, indent=2))
        elif a.format == "sarif":
            print(json.dumps(sarif(reports, Path.cwd()), ensure_ascii=False, indent=2))
        else:
            for r in reports:
                show(r)
            if not reports:
                print("没有找到 Agent 组件")
        worst = max((r.verdict for r in reports), default=Verdict.PASS)
        return int(worst) if worst >= Verdict[a.fail_on.upper()] else 0
    p.set_defaults(fn=go)

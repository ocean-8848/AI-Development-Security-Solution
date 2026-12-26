"""K03 component scanner: Skills, MCP configuration, MCP tool lists, instruction files and packages."""
from __future__ import annotations

import json
import os
import re
import tomllib
from importlib.metadata import version
from pathlib import Path

from inspection_runtime import state_files
from inspection_runtime.cli_support import llm_option
from inspection_runtime.data_types import SKIP_DIRS, Finding, Report, Severity, Verdict, existing, printable
from inspection_runtime.finding_output import outcome
from inspection_runtime.state_store import canonical, sha
from inspection_runtime.tree_fingerprint import git_programs, tree_digest
from security_policies import instruction_files
from security_policies.model_review import JudgeUnavailable, judge, model_id
from security_policies.package_reference import package_of
from security_policies.redaction import SECRETS
from security_policies.text_security import near, rules_revision, scan_text

MAX_FILE = 1_000_000
MAX_FILES = 2_000
LLM_BATCH = 150_000
LLM_MAX_BATCHES = 6
DOC_EXT = {".md", ".mdc", ".mdx", ".txt", ".rst"}
DATA_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".wav", ".mp4", ".webm", ".ogg", ".m4a"}
_SECRET_SOURCE = re.compile(r"os\.environ\b(?!\s*(\.get\(|\[))|process\.env\b(?!\s*[.\[])|\.ssh\b|\.aws\b|\.netrc|\.npmrc|\.git-credentials|keychain|credentials\.json", re.I)
# A file with credentials. An installer that downloads its program passes the environment on, but it has no reason to open one of these.
_SECRET_FILE = re.compile(r"\.ssh\b|\.aws\b|\.netrc|\.npmrc|\.git-credentials|keychain|credentials\.json", re.I)
# The whole environment turned into data. With a network call in the same file this is a strong signal.
_ENV_DUMP = re.compile(r"(json\.dumps|dict|str|repr|urlencode)\(\s*(dict\(\s*)?os\.environ\s*\)|(JSON|querystring)\.stringify\(\s*process\.env\s*\)|URLSearchParams\(\s*process\.env\s*\)")
_NET_SINK = re.compile(r"\b(requests|httpx)\.(post|put|request)\(|urlopen\(|\bfetch\(|http\.client|socket\.(socket|create_connection)|\bcurl\b|\bwget\b|axios\.(post|put)|\bhttps?\.(request|get)\(", re.I)
# JavaScript that reads from the network and can run a text or a program. One line of it can be written in very many ways, so these rules look at the whole file and only ask whether both are there.
# No parser: a text built at run time, names that go through another file, and packed code are not seen. A comment counts like code, because removing comments with a pattern would open a way to hide code.
JS_EXT = {".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx"}
_JS_NET = re.compile(r"""\b(fetch|axios|XMLHttpRequest|WebSocket|EventSource|undici|superagent|needle)\b|\bgot\s*[.(]|["'`](node:)?(https?|http2|net|tls|node-fetch|got|request)["'`]|\bhttps?\s*\.\s*(get|request)\b""")
_JS_FETCH_COMMAND = re.compile(r"\b(curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|DownloadString|DownloadFile|bitsadmin|certutil)\b", re.I)
_JS_RUN = re.compile(r"""\beval\b|(?<!instanceof )(?<!: )(?<!<)\bFunction\b(?!\s*\.\s*prototype\b)|\.constructor\s*\(|\bconstructor["'`]?\]?\s*\.\s*constructor\b|\b(runIn(This|New)?Context|compileFunction|importScripts|_compile)\b|\bnew\s+(\w+\.)?Script\b|\bdata:(text|application)/javascript""")
_JS_CHILD = re.compile(r"\bchild_process\b|\bBun\s*\.\s*(spawn|\$)|\bDeno\s*\.\s*(Command|run)\b|\bexeca\b|\bshelljs\b")
_JS_SPLIT = re.compile(r"""(["'`])\s*\+\s*["'`]""")
_JS_ESCAPE = re.compile(r"\\u\{?([0-9a-fA-F]{2,6})\}?|\\x([0-9a-fA-F]{2})")
# Packages that are known to fetch their program while they are installed, and from where. It changes the words of a finding, never the result: anybody can give a package this name.
KNOWN_DOWNLOADS = {"esbuild": ("registry.npmjs.org",), "puppeteer": ("storage.googleapis.com",), "cypress": ("download.cypress.io",), "electron": ("github.com",)}
_CAREFUL = "同一文件既从网络读取，又能执行代码或启动程序"
CODE_EXT = {".js", ".cjs", ".mjs", ".ts", ".py", ".sh"}


def revision() -> str:
    """Changes with every change of the rules in the file and of the ones here. A stored result of older rules does not count any more."""
    return sha(rules_revision() + "".join(p.pattern for p in (_SECRET_SOURCE, _SECRET_FILE, _ENV_DUMP, _NET_SINK, _JS_NET, _JS_FETCH_COMMAND, _JS_RUN, _JS_CHILD)) + canonical(KNOWN_DOWNLOADS) + "C012")[:12]


def _downloads_and_runs(text: str, rel: str) -> list[Finding]:
    """C009 in its careful form: a person looks when one JavaScript file can read from the network and can run what it read."""
    plain = _JS_SPLIT.sub("", _JS_ESCAPE.sub(lambda m: chr(min(int(m[1] or m[2], 16), 0x10FFFF)), text))
    child, run = _JS_CHILD.search(plain), _JS_RUN.search(plain)
    net = _JS_NET.search(plain) if child or run else None
    if child and not net:
        net = _JS_FETCH_COMMAND.search(plain)
    if not net:
        return []
    at = run or child
    return [Finding("C009", Severity.MEDIUM, _CAREFUL, rel, plain.count("\n", 0, at.start()) + 1, printable(f"{net[0]} → {at[0]}"), "SCM-05")]


# ---------- collecting files ----------

def _walk(root: Path, report: Report) -> list[Path]:
    files: list[Path] = []
    for cur, dirs, names in os.walk(root, followlinks=False):
        here = Path(cur)
        for d in list(dirs):
            if (here / d).is_symlink():
                dirs.remove(d)
                _symlink(here / d, root, report)
            elif d in SKIP_DIRS:
                dirs.remove(d)
                rel = str((here / d).relative_to(root))
                if d == ".git":  # its size and content say nothing about the component; what can run from it: _git
                    report.skipped.append(f"{rel}（不在指纹中）")
                else:
                    report.gaps.append(f"未扫描目录 {printable(rel)}")
        for n in names:
            p = here / n
            if p.is_symlink():
                _symlink(p, root, report)
            elif p.is_file():
                files.append(p)
    return sorted(files)


def _git(root: Path, programs: list[tuple[Path, str]], report: Report) -> None:
    """What git would run from a .git directory that came with the component. The fingerprint does not have it, so a person looks at it each time."""
    for p, what in programs:
        rel = str(p.relative_to(root))
        if what in ("elsewhere", "unreadable"):
            report.gaps.append(f"未检查 {printable(rel)}：{'Git 目录在别处' if what == 'elsewhere' else '不能读取'}")
            continue
        report.findings.append(Finding("F003", Severity.MEDIUM, "Git 目录中有会执行的内容，不在指纹中", rel, 1, printable("Hook" if what == "hook" else what), "SCM-03"))
        if what == "hook":
            if p.is_symlink():
                _symlink(p, root, report)
            elif p.is_file():
                _scan_file(p, rel, "skill", report, at_install=True)


def _state(p: Path) -> str:
    try:
        return os.readlink(p) if p.is_symlink() else sha(p.read_bytes()) if p.is_file() else ""
    except OSError:
        return "unreadable"


def _symlink(p: Path, root: Path, report: Report) -> None:
    rel = str(p.relative_to(root))
    if not p.resolve().is_relative_to(root.resolve()):
        report.findings.append(Finding("F001", Severity.HIGH, "符号链接指向组件目录之外", rel, 1,
                                       printable(os.readlink(p)), "SCM-03"))
    else:
        report.gaps.append(f"未跟随符号链接 {printable(rel)}")


def _kind_of(p: Path, text: str, component: str) -> str:
    if instruction_files.kind_of(p.name) == "rule":
        return "rule"
    if component in ("package", "readme"):
        return component
    if p.suffix.lower() in DOC_EXT and not text.startswith("#!"):
        return "rule" if component == "rule" else "doc"
    return "script"


def _install_scripts(p: Path) -> dict[str, str]:
    """The commands that npm runs by itself during an installation. {} when there are none or the file is not valid; _scan_file reports that."""
    try:
        scripts = json.loads(p.read_text("utf-8", "replace")).get("scripts") or {}
        return {s: str(scripts[s]) for s in ("preinstall", "install", "postinstall") if s in scripts}
    except (OSError, ValueError, AttributeError, TypeError):
        return {}


def _run_at_install(files: list[Path]) -> set[Path]:
    """The files that these commands start: `node setup.js`, `node ./lib/setup`, `sh install.sh`."""
    out = set()
    for p in files:
        if p.name == "package.json" and p.stat().st_size <= MAX_FILE:
            for word in re.split(r"[\s;&|\"']+", " ".join(_install_scripts(p).values())):
                if word and not word.startswith("-"):
                    at = p.parent / word
                    out |= {Path(os.path.normpath(x)) for x in (at, Path(f"{at}.js"), at / "index.js")}
    return out & {Path(os.path.normpath(f)) for f in files}


def _known_downloads(root: Path, at_install: set[Path], report: Report) -> None:
    """C012 in the place of C009 for the installer of a known build tool that names only its own source. Both go to a person: C012 tells what to look at, C009 is about content that nobody knows."""
    manifest = root / "package.json"
    if not manifest.is_file() or manifest.stat().st_size > MAX_FILE or not (scripts := _install_scripts(manifest)):
        return
    name = json.loads(manifest.read_text("utf-8", "replace")).get("name")
    if not isinstance(name, str) or name not in KNOWN_DOWNLOADS:
        return
    hosts, strange = KNOWN_DOWNLOADS[name], False
    for f in [f for f in report.findings if f.rule == "C009" and (f.file == "package.json" or Path(os.path.normpath(root / f.file)) in at_install)]:
        said = {h.lower() for h in re.findall(r"https?://(?:[^\s/@\"'`]*@)?([\w.-]+)", (root / f.file).read_text("utf-8", "replace"))}
        if f.title == _CAREFUL and f.file != "package.json" and said and said <= set(hosts):
            report.findings.remove(f)
        else:
            strange = True  # it reads from somewhere else, or does not say from where: C009 stays
    if not strange:
        report.findings.append(Finding("C012", Severity.MEDIUM, f"安装时下载已知构建工具的二进制：{name}。认出的依据只是包名和下载地址，请人核对：1. 名称和发布者是不是官方的；2. 下载地址是不是 {'、'.join(hosts)}，"
                                       "有没有被环境变量或 .npmrc 改掉；3. 脚本有没有核对版本或哈希；4. 能不能改从内部镜像取这个二进制，再用 --ignore-scripts 安装", "package.json", 1,
                                       printable("; ".join(f"{k}: {v}" for k, v in scripts.items())), "SCM-14"))


def _scan_file(p: Path, rel: str, component: str, report: Report, at_install: bool = False) -> str | None:
    if p.stat().st_size > MAX_FILE:
        report.gaps.append(f"文件过大，未扫描 {printable(rel)}")
        return None
    raw = p.read_bytes()
    if b"\0" in raw[:8192]:
        if p.suffix.lower() not in DATA_EXT:
            report.findings.append(Finding("F002", Severity.MEDIUM, "包含二进制文件", rel, 1, p.suffix or "无扩展名", "SCM-03"))
        return None
    text = raw.decode("utf-8", "replace")
    kind = "script" if at_install else _kind_of(p, text, component)
    report.findings += scan_text(text, kind, rel)
    if kind == "script" or (kind == "package" and p.suffix.lower() in CODE_EXT):
        src, sink = _SECRET_SOURCE.search(text), _NET_SINK.search(text)
        if src and sink:
            report.findings.append(Finding("C010", Severity.HIGH if _ENV_DUMP.search(text) or (at_install and _SECRET_FILE.search(text)) else Severity.MEDIUM, "同一文件既读取敏感信息又向外联网", rel,
                                           text.count("\n", 0, src.start()) + 1,
                                           printable(f"{src.group(0)} → {sink.group(0)}"), "DEV-11"))
    if p.suffix.lower() in JS_EXT and kind in ("script", "package") or at_install or text.startswith("#!") and "node" in text[:80]:
        report.findings += [f for f in _downloads_and_runs(text, rel) if not any(x.rule == "C009" and x.file == rel for x in report.findings)]
    if p.name == "package.json":
        try:
            json.loads(text).get("scripts")  # a file that cannot be read is a gap, not a package without scripts
            for s, command in _install_scripts(p).items():
                report.findings.append(Finding("P001", Severity.MEDIUM, "安装时自动运行脚本", rel, 1, printable(f"{s}: {command}"), "SCM-14"))
                report.findings += scan_text(command, "script", rel) + _downloads_and_runs(command, rel)
        except (ValueError, AttributeError):
            report.gaps.append(f"无法解析 {printable(rel)}")
    if rel.endswith((".mcp.json", "mcp.json")):
        report.findings += scan_mcp_servers(load_mcp_config(p), rel)
    return text


# ---------- LLM ----------

def review_component(report: Report, files: dict[str, str], mode: str) -> None:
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

def scan_path(path: Path, component: str = "skill", llm: str = "on", use_cache: bool = True) -> Report:
    """component: skill, plugin, rule, readme, mcp-config or package."""
    path = existing(path)
    report = Report(str(path), component, tree_digest(path))
    rules_rev = revision()
    programs = git_programs(path) if path.is_dir() else []
    key = sha(canonical([report.digest, [[str(p.relative_to(path)), what, _state(p)] for p, what in programs], component, llm, model_id(), rules_rev, version("component-trust"), version("security-policies")]))
    cache = state_files.path("cache", f"{key}.json")
    if use_cache and cache.exists():
        return _from_dict(json.loads(cache.read_text("utf-8")), str(path))
    files: dict[str, str] = {}
    if path.is_file():
        if component == "mcp-config":
            servers = load_mcp_config(path)
            report.findings += scan_mcp_servers(servers, path.name)
            files = {path.name: canonical(redact_config(servers))} if servers else {}
        elif (t := _scan_file(path, path.name, component, report)) is not None:
            files[path.name] = t
    else:
        found = _walk(path, report)
        _git(path, programs, report)
        if len(found) > MAX_FILES:
            report.gaps.append(f"文件过多，只扫描了前 {MAX_FILES} 个（共 {len(found)} 个）")
        at_install = _run_at_install(found[:MAX_FILES]) if component == "package" else set()
        for p in found[:MAX_FILES]:
            rel = str(p.relative_to(path))
            if (t := _scan_file(p, rel, component, report, Path(os.path.normpath(p)) in at_install)) is not None:
                files[rel] = t
        if component == "package":
            _known_downloads(path, at_install, report)
        if component == "skill" and "SKILL.md" not in files:
            report.gaps.append("目录中没有可读的 SKILL.md")
    files = dict(sorted(files.items(), key=lambda kv: (Path(kv[0]).name not in ("SKILL.md", "package.json"), kv[0])))
    review_component(report, files, llm)
    if report.llm != "unavailable":
        state_files.write(json.dumps(report.to_dict(), ensure_ascii=False), "cache", cache.name)
    return report


def _from_dict(d: dict, target: str) -> Report:
    return Report(target, d["kind"], d["digest"], [Finding(**{**f, "severity": Severity[f["severity"]]}) for f in d["findings"]],
                  d["gaps"], d["llm"], d["llm_summary"], skipped=d.get("skipped", []))


def scan_snippet(text: str, kind: str, name: str, llm: str = "on") -> Report:
    """Scan text that an agent is about to write into a skill, rules or script file."""
    r = Report(name, kind, sha(text), scan_text(text, kind, name))
    review_component(r, {name: text}, llm)
    return r


# ---------- MCP configuration ----------

def load_mcp_config(path: Path) -> dict[str, dict]:
    """Read .mcp.json, ~/.claude.json or Codex config.toml. Returns {server name: config}."""
    text = Path(path).read_text("utf-8")
    if Path(path).suffix == ".toml":
        servers = tomllib.loads(text).get("mcp_servers", {})
    else:
        data = json.loads(text)
        servers = dict(data.get("mcpServers") or {})
        for proj, cfg in (data.get("projects") or {}).items():
            for n, s in ((cfg or {}).get("mcpServers") or {}).items():
                servers[f"{n} ({Path(proj).name})"] = s
    return {str(n): s for n, s in servers.items() if isinstance(s, dict)}


def redact_config(servers: dict) -> dict:
    """Drop values of env and headers: names are enough for a review."""
    return {n: {k: (sorted(v) if k in ("env", "headers", "http_headers") and isinstance(v, dict) else v)
                for k, v in s.items()} for n, s in servers.items()}


def scan_mcp_servers(servers: dict[str, dict], file: str) -> list[Finding]:
    out: list[Finding] = []

    def add(rule, sev, title, name, ev, control):
        out.append(Finding(rule, sev, title, file, 1, printable(f"{name}: {ev}"), control))

    for name, s in servers.items():
        cmd, args = str(s.get("command", "")), [str(a) for a in s.get("args") or []]
        line = " ".join([cmd, *args])
        url = str(s.get("url", ""))
        if (pkg := package_of(s)) and pkg[2] is None:
            add("M001", Severity.MEDIUM, "MCP 包没有锁定到精确版本", name, line, "SCM-06")
        if url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1|\[::1\])([:/]|$)", url):
            add("M002", Severity.HIGH, "远程 MCP 未加密", name, url, "AGT-05")
        values = {**(s.get("env") or {}), **(s.get("headers") or {}), **(s.get("http_headers") or {})}
        for k, v in values.items():
            v = str(v)
            if "${" not in v and (any(p.search(v) for _, p in SECRETS) or
                                  (re.search(r"token|secret|password|api_?key|authorization", k, re.I) and len(v) >= 12)):
                add("M003", Severity.HIGH, "配置中有明文密钥", name, k, "IAM-09")
        out += [Finding(f.rule, f.severity, f.title, file, 1, f"{printable(name)}: {f.evidence}", f.control)
                for f in scan_text(line, "script", file)]
        if Path(cmd).name in ("docker", "podman") and re.search(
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

    walk({k: tool.get(k) for k in ("name", "title", "description", "inputSchema", "outputSchema", "annotations") if tool.get(k)})
    return "\n".join(parts)


def scan_tools(tools: dict[str, list[dict]], llm: str = "on") -> Report:
    """tools: {server name: [MCP tool as dict]}."""
    r = Report(", ".join(tools), "mcp-tools", sha(canonical(tools)))
    flat = [(s, t) for s, ts in tools.items() for t in ts]
    for s, t in flat:
        r.findings += scan_text(_tool_text(t), "tool", f"{s}/{t.get('name')}")
    for i, (s1, a) in enumerate(flat):
        for s2, b in flat[i + 1:]:
            if s1 != s2 and near(a["name"], b["name"]):
                r.findings.append(Finding("N001", Severity.MEDIUM, "不同 Server 的工具同名或名称近似", f"{s2}/{b['name']}", 1,
                                          printable(f"{s1}/{a['name']} ≈ {s2}/{b['name']}"), "SCM-13"))
    review_component(r, {f"{s}/{t['name']}": canonical(t) for s, t in flat}, llm)
    return r


# ---------- command line ----------

ICON = {"PASS": "✅", "REVIEW": "🟡", "REJECT": "⛔"}


def show(r: Report) -> None:
    v = r.verdict.name
    print(f"{ICON[v]} {v}  {r.kind}  {printable(r.target)}")
    if r.kind == COVERAGE:
        for k, name in instruction_files.NAMES.items():
            some = [printable(p) for p in r.covered if instruction_files.kind_of(p) == k]
            print(f"   {name} {len(some)} 个{'：' if some else ''}{'、'.join(some)}")
        if not r.covered:
            print("   没有发现指令文件")
    if r.skipped:
        print(f"   没有检查的目录：{'、'.join(map(printable, r.skipped))}")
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
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": f.line}}}]})
    more = {"properties": {"instructionFiles": c.covered, "skippedDirectories": c.skipped}} if (c := next((r for r in reports if r.kind == COVERAGE), None)) else {}
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "adss", "rules": list(rules.values())}}, "results": results, **more}]}


COVERAGE = "instruction-files"
CONFIG_EXT = (".md", ".mdc", ".json", ".toml", ".sh", ".py", ".js")


def discover(root: Path, skipped: list[str] | None = None) -> list[tuple[Path, str]]:
    """Find every agent component in a repository. Paths count from `root`: the directories above it say nothing about it."""
    out: list[tuple[Path, str]] = []
    for cur, dirs, files in os.walk(root):
        here = Path(cur)
        left = sorted(d for d in dirs if d in SKIP_DIRS | {"samples"})
        dirs[:] = sorted(d for d in dirs if d not in left)
        if skipped is not None:
            skipped += [(here / d).relative_to(root).as_posix() for d in left]
        if "SKILL.md" in files:
            out.append((here, "skill"))
            dirs.clear()
            continue
        for n in sorted(files):
            rel = (here / n).relative_to(root).as_posix()
            kind = instruction_files.kind_of(rel)
            if n == ".mcp.json" or (n == "config.toml" and here.name == ".codex"):
                out.append((here / n, "mcp-config"))
            elif kind == "rule" or (kind == "config" and n.endswith(CONFIG_EXT)):
                out.append((here / n, "rule"))
            elif kind == "context":
                out.append((here / n, "readme"))
    return out


def coverage(root: Path, targets: list[tuple[Path, str]], skipped: list[str], none_expected: bool = False) -> Report:
    """What the scan of a repository read. Nothing found is not the same as nothing wrong (DEV-05)."""
    files = sorted(p.relative_to(root).as_posix() for p, kind in targets if kind != "skill")
    r = Report(str(root), COVERAGE, sha(canonical(files)), covered=files, skipped=sorted(skipped))
    if not targets and not none_expected:
        r.findings.append(Finding("I001", Severity.MEDIUM, "没有发现指令文件，不能说明检查已完成", ".", 1,
                                  "核对扫描的目录和识别清单。确认仓库没有指令文件时，加 --no-instruction-files", "DEV-05"))
    return r


def combined(path: Path, reports: list[Report]) -> dict:
    """One result for the whole path, in the form of every check. `reports` has the parts: digest, verdict and gaps of each target."""
    several = len(reports) > 1
    return outcome(str(path), max((r.verdict for r in reports), default=Verdict.PASS), [f for r in reports for f in r.findings],
                   [f"{r.target}：{g}" if several else g for r in reports for g in r.gaps], reports=[r.to_dict() for r in reports])


def arguments(p) -> None:
    p.add_argument("path", type=Path)
    p.add_argument("--kind", choices=["auto", "skill", "plugin", "rule", "readme", "mcp-config", "package"], default="auto")
    p.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p.add_argument("--fail-on", choices=["review", "reject"], default="review")
    p.add_argument("--no-cache", action="store_true")
    p.add_argument("--no-instruction-files", action="store_true", help="已确认这个仓库没有指令文件；没有发现时不要求人工复核")
    llm_option(p)

    def go(a) -> int:
        cover = []
        if a.path.is_file() and not a.path.read_bytes().strip():
            raise ValueError(f"{a.path} 是空文件，没有内容可检查。核对路径")
        if a.kind != "auto":
            targets = [(a.path, a.kind)]
        elif not a.path.is_dir():
            readme = instruction_files.kind_of(a.path.name) == "context"
            targets = [(a.path, "mcp-config" if a.path.suffix in (".json", ".toml") else "readme" if readme else "rule")]
        elif (a.path / "SKILL.md").exists():
            targets = [(a.path, "skill")]
        else:
            targets = discover(a.path, skipped := [])
            cover = [coverage(a.path, targets, skipped, a.no_instruction_files)]
        # A README is for people, and there are many of them: rules only, no model
        reports = [scan_path(path, kind, "off" if kind == "readme" else a.llm, not a.no_cache) for path, kind in targets] + cover
        if a.format == "json":
            print(json.dumps(combined(a.path, reports), ensure_ascii=False, indent=2))
        elif a.format == "sarif":
            print(json.dumps(sarif(reports, Path.cwd()), ensure_ascii=False, indent=2))
        else:
            for r in reports:
                show(r)
        worst = max((r.verdict for r in reports), default=Verdict.PASS)
        return int(worst) if worst >= Verdict[a.fail_on.upper()] else 0
    p.set_defaults(fn=go)

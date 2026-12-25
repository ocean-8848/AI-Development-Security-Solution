"""K03 component scanner: Skills, MCP configuration, MCP tool lists, instruction files and packages."""
from __future__ import annotations

import hashlib
import json
import os
import re
import tomllib
from importlib.metadata import version
from pathlib import Path

from inspection_runtime.cli_support import llm_option
from inspection_runtime.data_types import SKIP_DIRS, Finding, Report, Severity, Verdict, existing, home, printable
from inspection_runtime.finding_output import outcome
from inspection_runtime.state_store import canonical, sha
from security_policies import instruction_files
from security_policies.model_review import JudgeUnavailable, judge, model_id
from security_policies.redaction import SECRETS
from security_policies.text_security import near, rules_revision, scan_text

MAX_FILE = 1_000_000
MAX_FILES = 2_000
LLM_BATCH = 150_000
LLM_MAX_BATCHES = 6
DOC_EXT = {".md", ".mdc", ".mdx", ".txt", ".rst"}
DATA_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".wav", ".mp4", ".webm", ".ogg", ".m4a"}
_SECRET_SOURCE = re.compile(r"os\.environ\b(?!\s*(\.get\(|\[))|process\.env\b(?!\s*[.\[])|\.ssh\b|\.aws\b|\.netrc|keychain|credentials\.json", re.I)
# The whole environment turned into data. With a network call in the same file this is a strong signal.
_ENV_DUMP = re.compile(r"(json\.dumps|dict|str|repr|urlencode)\(\s*(dict\(\s*)?os\.environ\s*\)|JSON\.stringify\(\s*process\.env\s*\)")
_NET_SINK = re.compile(r"\b(requests|httpx)\.(post|put|request)\(|urlopen\(|\bfetch\(|http\.client|socket\.(socket|create_connection)|\bcurl\b|\bwget\b|axios\.(post|put)", re.I)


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
                if d != ".git":
                    report.gaps.append(f"未扫描目录 {printable(str((here / d).relative_to(root)))}")
        for n in names:
            p = here / n
            if p.is_symlink():
                _symlink(p, root, report)
            elif p.is_file():
                files.append(p)
    return sorted(files)


def _symlink(p: Path, root: Path, report: Report) -> None:
    rel = str(p.relative_to(root))
    if not p.resolve().is_relative_to(root.resolve()):
        report.findings.append(Finding("F001", Severity.HIGH, "符号链接指向组件目录之外", rel, 1,
                                       printable(os.readlink(p)), "SCM-03"))
    else:
        report.gaps.append(f"未跟随符号链接 {printable(rel)}")


def tree_digest(root: Path) -> str:
    """Hash of every file, including those the scanner skips. Used for the lock file and the cache."""
    if root.is_file():
        return sha(root.read_bytes())
    h = hashlib.sha256()
    for cur, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for n in sorted(names + [d for d in dirs if (Path(cur) / d).is_symlink()]):
            p = Path(cur) / n
            body = os.readlink(p).encode() if p.is_symlink() else p.read_bytes()
            h.update(canonical([str(p.relative_to(root)), sha(body)]).encode("utf-8", "surrogatepass"))
    return h.hexdigest()


def _kind_of(p: Path, text: str, component: str) -> str:
    if instruction_files.kind_of(p.name) == "rule":
        return "rule"
    if component in ("package", "readme"):
        return component
    if p.suffix.lower() in DOC_EXT and not text.startswith("#!"):
        return "rule" if component == "rule" else "doc"
    return "script"


def _scan_file(p: Path, rel: str, component: str, report: Report) -> str | None:
    if p.stat().st_size > MAX_FILE:
        report.gaps.append(f"文件过大，未扫描 {printable(rel)}")
        return None
    raw = p.read_bytes()
    if b"\0" in raw[:8192]:
        if p.suffix.lower() not in DATA_EXT:
            report.findings.append(Finding("F002", Severity.MEDIUM, "包含二进制文件", rel, 1, p.suffix or "无扩展名", "SCM-03"))
        return None
    text = raw.decode("utf-8", "replace")
    kind = _kind_of(p, text, component)
    report.findings += scan_text(text, kind, rel)
    if kind == "script":
        src, sink = _SECRET_SOURCE.search(text), _NET_SINK.search(text)
        if src and sink:
            report.findings.append(Finding("C010", Severity.HIGH if _ENV_DUMP.search(text) else Severity.MEDIUM, "同一文件既读取敏感信息又向外联网", rel,
                                           text.count("\n", 0, src.start()) + 1,
                                           printable(f"{src.group(0)} → {sink.group(0)}"), "DEV-11"))
    if p.name == "package.json":
        try:
            scripts = json.loads(text).get("scripts") or {}
            for s in ("preinstall", "install", "postinstall"):
                if s in scripts:
                    report.findings.append(Finding("P001", Severity.MEDIUM, "安装时自动运行脚本", rel, 1,
                                                   printable(f"{s}: {scripts[s]}"), "SCM-14"))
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
    rules_rev = rules_revision()
    key = sha(canonical([report.digest, component, llm, model_id(), rules_rev, version("component-trust"), version("security-policies")]))
    cache = home() / "cache" / f"{key}.json"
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
        if len(found) > MAX_FILES:
            report.gaps.append(f"文件过多，只扫描了前 {MAX_FILES} 个（共 {len(found)} 个）")
        for p in found[:MAX_FILES]:
            rel = str(p.relative_to(path))
            if (t := _scan_file(p, rel, component, report)) is not None:
                files[rel] = t
        if component == "skill" and "SKILL.md" not in files:
            report.gaps.append("目录中没有可读的 SKILL.md")
    files = dict(sorted(files.items(), key=lambda kv: (Path(kv[0]).name not in ("SKILL.md", "package.json"), kv[0])))
    review_component(report, files, llm)
    if report.llm != "unavailable":
        cache.parent.mkdir(exist_ok=True)
        cache.write_text(json.dumps(report.to_dict(), ensure_ascii=False), "utf-8")
    return report


def _from_dict(d: dict, target: str) -> Report:
    return Report(target, d["kind"], d["digest"], [Finding(**{**f, "severity": Severity[f["severity"]]}) for f in d["findings"]],
                  d["gaps"], d["llm"], d["llm_summary"])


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


RUNNERS = {"npx": "npm", "bunx": "npm", "pnpx": "npm", "uvx": "pypi", "pipx": "pypi"}


def package_of(server: dict) -> tuple[str, str, str | None] | None:
    """Return (ecosystem, name, exact version or None) when the server starts through a package runner."""
    runner = Path(str(server.get("command", ""))).name
    args = [str(a) for a in server.get("args") or []]
    if runner in ("pnpm", "yarn", "npm") and args and args[0] in ("dlx", "exec"):
        runner, args = "npx", args[1:]
    eco = RUNNERS.get(runner)
    if not eco:
        return None
    if runner == "pipx" and args[:1] == ["run"]:
        args = args[1:]
    spec, take = None, False
    for a in args:
        if take:
            spec = a
            break
        if a in ("-p", "--package", "--from", "--spec"):
            take = True
        elif a.startswith(("--package=", "--from=", "--spec=")):
            spec = a.split("=", 1)[1]
            break
        elif not a.startswith("-"):
            spec = a
            break
    if not spec:
        return None
    if eco == "npm":
        m = re.fullmatch(r"(@?[^@\s]+)(?:@(.+))?", spec)
        name, ver = (m[1], m[2]) if m else (spec, None)
    else:
        m = re.fullmatch(r"([A-Za-z0-9._-]+)(?:\[[^\]]*\])?(?:(?:==|@)(.+))?", spec)
        name, ver = (m[1], m[2]) if m else (spec, None)
    return eco, name, ver if ver and re.fullmatch(r"\d+(\.\d+)*([.+-]?[A-Za-z0-9.+-]+)?", ver) else None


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
            skipped += [(here / d).relative_to(root).as_posix() for d in left if d != ".git"]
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

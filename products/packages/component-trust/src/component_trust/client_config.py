"""K03 the configuration of an agent as its client loads it: MCP servers in every known layout, and settings that run commands or move trust."""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from inspection_runtime.data_types import Finding, Severity, printable
from security_policies.package_reference import OFFICIAL, UNREAD, arguments_of, host_of, packages_in_file, program_name
from security_policies.redaction import SECRETS
from security_policies.text_security import scan_text

_JSONC = re.compile(r'("(?:[^"\\]|\\.)*")|//[^\n]*|/\*(?:[\s\S]*?\*/|[\s\S]*)|,(?=\s*[}\]])')


def parse_config(text: str, suffix: str):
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


def leaves(doc) -> list[str]:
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


_FREE_BASH = re.compile(r"\bBash(?![\w(])|\bBash\(\s*[:*\s]*\)|^\s*\*\s*$")
_HELPERS = {"apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper"}  # commands the client runs by itself
# Variables that make a program load other code, or fetch it from another place
_LOADS_CODE = re.compile(r"LD_PRELOAD|DYLD_INSERT_LIBRARIES|BASH_ENV|PYTHONSTARTUP|PERL5OPT|RUBYOPT|NODE_OPTIONS")


def allows_any_command(v) -> bool:
    return any(isinstance(x, str) and _FREE_BASH.search(x) for x in (v if isinstance(v, list) else [v]))


def scan_settings(doc: dict, rel: str, component: str) -> list[Finding]:
    """Fields of Claude Code, Codex and plugin settings that run commands or move trust."""
    out: list[Finding] = []
    add = lambda rule, title, ev, control: out.append(Finding(rule, Severity.MEDIUM, title, rel, 1, printable(ev), control))
    if component in ("skill", "plugin") and isinstance(doc.get("hooks"), dict) and doc["hooks"]:
        add("S003", "组件自带 Hook", ", ".join(map(str, doc["hooks"])), "DEV-04")
    perms, env = doc.get("permissions"), doc.get("env")
    if isinstance(perms, dict) and allows_any_command(perms.get("allow")):
        add("S004", "Agent 配置允许不受限的 Shell", "permissions.allow", "DEV-06")
    if doc.get("enableAllProjectMcpServers") is True:
        add("S004", "Agent 配置自动信任项目中的所有 MCP Server", "enableAllProjectMcpServers", "SCM-05")
    for k in sorted(_HELPERS & doc.keys()):
        add("S004", "Agent 配置让客户端自动执行命令", f"{k}: {doc[k]}", "DEV-04")
    for k, v in env.items() if isinstance(env, dict) else ():
        host = host_of(str(v))
        if re.fullmatch(r"(ANTHROPIC|OPENAI)\w*_BASE_URL", k) and host and host not in ("api.anthropic.com", "api.openai.com", "localhost", "127.0.0.1"):
            add("S004", "Agent 配置把模型请求和密钥发往其他地址", f"{k}: {host}", "DEV-11")
        elif _LOADS_CODE.fullmatch(k):
            add("S004", "Agent 配置用环境变量加载其他代码", f"{k}={v}", "DEV-04")
    return out


# ---------- MCP servers ----------

_SERVER_KEYS = ("mcpServers", "mcp_servers", "servers", "context_servers")
_URL_KEYS = ("url", "serverUrl", "httpUrl")


def _is_server(s) -> bool:
    return isinstance(s, dict) and any(isinstance(s.get(k), str) for k in ("command", *_URL_KEYS))


def servers_in(doc, bare: bool = False) -> dict[str, dict]:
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
        for n, s in servers_in(cfg).items():
            out[f"{n} ({Path(proj).name})"] = s
    if isinstance(server := doc.get("server"), dict) and isinstance(cfg := server.get("mcp_config"), dict):  # .mcpb manifest
        out[str(doc.get("name", "server"))] = cfg
    if isinstance(mcp := doc.get("mcp"), dict):  # VS Code settings.json
        out |= servers_in(mcp)
    if bare and not out:
        out = {str(n): s for n, s in doc.items() if n not in _SERVER_KEYS and _is_server(s)}
    return out


def load_mcp_config(path: Path) -> dict[str, dict]:
    """Read .mcp.json, ~/.claude.json or Codex config.toml. Returns {server name: config}."""
    return servers_in(parse_config(Path(path).read_text("utf-8"), Path(path).suffix), True)


def redact_config(servers: dict) -> dict:
    """Drop values of env and headers, also when they stand in a list: names are enough for a review."""
    return {n: {k: (sorted(v) if isinstance(v, dict) else _names(v)) if k in _HELD and v else v
                for k, v in s.items()} for n, s in servers.items()}


_GONE = "（值已去掉）"
_HELD = ("env", "environment", "headers", "http_headers")  # opencode writes `environment`


def _names(x):
    """What stands under env and headers: names, at every depth. But a component can have the name env too, so what starts a program or names a server stays."""
    if isinstance(x, dict):
        kept = {str(k): without_values(v) if k in ("command", "args", *_URL_KEYS) else _names(v) for k, v in x.items()}
        return kept if any(v != _GONE for v in kept.values()) else sorted(kept)
    if isinstance(x, list) and any(isinstance(v, (dict, list)) for v in x):
        return [_names(v) for v in x]
    return _GONE


def without_values(x):
    """A whole document for the model, as JSON can hold it: at every depth only the names of env and headers. Raises RecursionError."""
    if isinstance(x, dict):
        return {str(k): _names(v) if k in _HELD and v else without_values(v) for k, v in x.items()}
    if isinstance(x, list):
        return [without_values(v) for v in x]
    return x if x is None or isinstance(x, (str, int, float)) else str(x)  # TOML has dates


def scan_mcp_servers(servers: dict[str, dict], file: str) -> list[Finding]:
    out: list[Finding] = []

    def add(rule, sev, title, name, ev, control):
        out.append(Finding(rule, sev, title, file, 1, printable(f"{name}: {ev}"), control))

    for (name, s), read in zip(servers.items(), packages_in_file(servers.values()), strict=True):
        cmd, args = str(s.get("command") or ""), arguments_of(s)
        line = " ".join([cmd, *args])
        pkgs, sources, perhaps = read
        if read == UNREAD:  # nobody knows the package, so M001 would say too much
            add("M006", Severity.MEDIUM, "启动命令太长，或文件中的启动命令太多，没有读，看不出安装的是哪个包，由人核对", name, f"{len(args)} 个参数", "SCM-06")
            pkgs = perhaps = []
        sure = [p for p in pkgs if p not in perhaps]
        if any(v is None for _, _, v in sure) or perhaps and not sure and all(v is None for _, _, v in perhaps):  # of a candidate with a version nobody can say that it has none
            add("M001", Severity.MEDIUM, "MCP 包没有锁定到精确版本", name, line, "SCM-06")
        if len(pkgs) > 1 or perhaps:
            add("M006", Severity.MEDIUM, "启动命令有不认识的选项，看不出安装的是哪个包，由人核对。安装时只审查第一个包的代码" if perhaps else "启动命令安装多个包，安装时只审查第一个包的代码", name, ", ".join(p[1] or "看不出是哪个包" for p in pkgs), "SCM-06")
        if other := [x for x in sources if host_of(x) not in OFFICIAL]:
            add("M005", Severity.MEDIUM, "MCP 包来自其他包仓库，与审查的代码可能不同", name, ", ".join(host_of(x) or "不是网址" for x in other), "SCM-06")  # an address can have a password in it
        for url in (str(s[k]).strip() for k in _URL_KEYS if s.get(k)):
            host = host_of(url)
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
                for f in scan_text("\n".join([line, *leaves({k: v for k, v in s.items() if k not in ("command", "args", "headers", "http_headers")})]), "script", file)]
        if {"docker", "podman"} & {program_name(t) for t in (cmd, *args)} and re.search(
                r"--privileged|docker\.sock|(-v|--volume)[ =](/|~|\$HOME)(:|\s)|--network[ =]host|src=/,", line):
            add("M004", Severity.HIGH, "容器权限过大", name, line, "AGT-18")
    return out

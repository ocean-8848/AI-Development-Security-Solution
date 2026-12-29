"""K29 the MCP servers behind a LiteLLM gateway: how they start, how they are reached, and who may use them."""
from __future__ import annotations

import re
import shlex

from inspection_runtime.finding_output import HIGH, MED, Found, line_of
from inspection_runtime.tool_links import MissingTool
from security_policies.redaction import redact_sensitive
from configuration_checks.deployment.deployment_boundary import ODD
from configuration_checks.model_upstreams import FAKE
from configuration_checks.other_tools import components

# The names were read in litellm 1.113.0 (proxy/mcp_server/mcp_server_manager.py, load_servers_from_config).
KEYS = ("auth_value", "authentication_token", "client_secret", "aws_secret_access_key", "aws_session_token", "client_private_key", "id_jag_resource_client_secret")
SECRET_NAME = r"(?:key|token|secret|pass|pwd|auth|header|credential|cookie|(?<![a-z])pat(?![a-z]))"
SECRET_WORD = re.compile(rf"(?i){SECRET_NAME}")
FLAG = re.compile(r"--?[\w-]+")
# API_KEY=value, --token=value, X-Api-Key: value, "token":"value". Any name, and only then its words: one pattern for both takes cubic time for a long argument.
NAMED = re.compile(r"(?<![\w.-])([\w.-]+)(?:=(?!=)|:\s|\\*[\"']\s*:)")


def _reference(v):
    """os.environ/NAME is the way of LiteLLM to write ${NAME}, which the check of the servers knows as a reference."""
    return re.sub(r"os\.environ/(\w+)", r"${\1}", v) if isinstance(v, str) else [_reference(x) for x in v] if isinstance(v, list) else {k: _reference(x) for k, x in v.items()} if isinstance(v, dict) else v


def _common(s: dict) -> dict:
    """One server in the form that every MCP client uses. The check of the servers knows api_key and not api-key, so the names of headers are written in that way."""
    headers = {str(k).replace("-", "_"): v for k, v in (s.get("static_headers") or {}).items()}
    return {k: s[k] for k in ("command", "args", "env", "url", "description", "instructions") if s.get(k)} | ({"headers": headers} if headers else {})


def _values(words: list[str]):
    """What stands in a command as the value of a name that sounds like a secret, also inside the text for a shell."""
    for before, w in zip(["", *words], words):
        if FLAG.fullmatch(before) and SECRET_WORD.search(before):
            yield w
        if m := next((m for m in NAMED.finditer(w) if SECRET_WORD.search(m[1])), None):
            yield w[m.end():].lstrip()
        if re.search(r"\s", w):
            yield from _values(shlex.split(w))


def _hidden(s: dict, known: list[str]) -> dict:
    """The same server without the values that can be a secret, so that a finding about it can quote it. It happens before the scan, because the scan cuts long evidence and half a secret is no longer recognised.
    Hidden are the values of env and headers, the values of flags, variables and headers whose name sounds like a secret, the path and the query of every address, and every known form of a secret.
    `known`: the credentials of LiteLLM itself for this server. A secret that stands alone in a command, without such a name and form, that follows its name as a word of its own (--env API_KEY value), or that has fewer than 4 characters, stays visible."""
    named = [(str(k), str(v)) for part in (s.get("env"), s.get("headers")) if isinstance(part, dict) for k, v in part.items()]
    values = {*known, *(v for k, v in named if len(v) > 7 or re.search(SECRET_NAME, k, re.I))}  # a short setting such as http is a word of the command too
    args = [str(x) for x in s["args"]] if isinstance(s.get("args"), list) else [str(s.get("args") or "")]
    whole = "\n".join([str(s.get("command") or ""), *args])
    try:
        given = {*_values([*shlex.split(str(s.get("command") or "")), *(args if isinstance(s.get("args"), list) else shlex.split(args[0]))])}
        unclear = any(v not in whole for v in given)  # written with quotes or backslashes inside
    except ValueError:  # a quote without its partner: nobody can tell where a value ends
        given, unclear = set(), True
    values = sorted({v for v in values | given if len(v) > 3 and not re.fullmatch(r"\$\{?\w+\}?", v)}, key=len, reverse=True)

    def text(x: str, command: bool = False) -> str:
        if command and unclear:
            return "…"
        for v in values:
            x = x.replace(v, "…")
        return redact_sensitive(re.sub(r"(//[^/\s?#\"']+)[/?#][^\s\"']*", r"\1/…", re.sub(r"//[^/\s]*@", "//", x)), "L4")[0]
    out = {k: text(str(s[k])) for k in ("url", "description", "instructions") if s.get(k)} | {k: {n: "…" for n in s[k]} for k in ("env", "headers") if isinstance(s.get(k), dict)}
    if s.get("command"):
        out["command"] = text(str(s["command"]), True)
    if s.get("args"):
        out["args"] = [text(x, True) for x in args]
    return out


def _scan(scan, name: str, s: dict, file: str) -> Found:
    """The findings are those of the server as it is. Their evidence comes from the server without its secrets."""
    common = _common(s)
    found, safe = scan({name: common}, file), scan({name: _hidden(common, [str(s[k]) for k in KEYS if s.get(k)])}, file)
    kind = lambda x: (x.rule, x.title)
    quotes = {k: [x.evidence for x in safe if kind(x) == k] for k in map(kind, found)}
    for k, texts in quotes.items():
        same = [x for x in found if kind(x) == k]
        if k[0] != "M003":  # it quotes only the name of the setting
            for i, x in enumerate(same):
                x.evidence = texts[i] if len(texts) == len(same) else f"{name}: 内容可能有密钥，没有显示"
    return Found(found)


def _access(f: Found, name: str, s: dict, file: str, line: int, settings: dict) -> None:
    # litellm 1.115.1, user_api_key_auth_mcp.py: a request without a LiteLLM key is accepted when all its servers are true_passthrough, and also with the older delegate_auth_to_upstream.
    kind = s.get("auth_type")
    if kind == "true_passthrough" or kind == "oauth2" and s.get("delegate_auth_to_upstream") and s.get("oauth2_flow") != "client_credentials":
        evidence = f"{name}: " + ("auth_type: true_passthrough" if kind == "true_passthrough" else "delegate_auth_to_upstream: true")
        if not (s.get("command") or s.get("transport") == "stdio"):
            f.add("G038", MED, "网关不认证调用方，并把调用方的令牌转给上游：只有上游在检查", file, evidence, "AGT-05", line)
        # Nothing behind a local server asks for a credential: GHSA-4gmp-6c2c-jx7g. The repaired versions ask for a key unless this setting is false (mcp_server_manager.py, has_upstream_auth_boundary).
        elif settings.get("mcp_stdio_true_passthrough_key_sign_in") is False:
            f.add("G038", HIGH, "网关不认证调用方，本地 MCP Server 也不认证：能连到端口的人都能调用工具", file, f"{evidence}，mcp_stdio_true_passthrough_key_sign_in: false", "AGT-05", line)
        else:
            f.add("G038", MED, "本地 MCP Server 不认证调用方，由 LiteLLM 的版本决定网关是否认证", file, f"{evidence}。1.108.32、1.112.8、1.113.6 和 1.114.0 以前的版本不认证，修复后的版本默认要求密钥", "AGT-05", line)
    # litellm 1.115.1, mcp_server_manager.py, get_allowed_mcp_servers: with this setting, a key that has a list of servers gets only those
    if s.get("allow_all_keys") and settings.get("mcp_allow_all_keys_respects_mcp_scope") is not True:
        f.add("G039", MED, "每个密钥都能使用这个 MCP Server，密钥和团队的限制不起作用", file, f"{name}: allow_all_keys: true", "AGT-02", line)
    for k in KEYS:  # always a credential, so also a short one counts
        if (v := str(s.get(k) or "")) and "${" not in v and not FAKE.match(v):
            f.add("M003", HIGH, "配置中有明文密钥", file, f"{name}: {k}", "IAM-09", line)


def mcp_servers(d: dict, text: str, file: str, settings: dict) -> Found:
    """`settings`: general_settings of the gateway, which can be in another file."""
    f, servers = Found(), d.get("mcp_servers") or {}
    start = text[:m.start()].count("\n") if (m := re.search(r"(?m)^[\"']?mcp_servers\b", text)) else 0
    line = lambda name: start + line_of("\n".join(text.split("\n")[start:]), f"{name}:")  # a model can have the same name
    odd = lambda what, n: f.add("G036", MED, "MCP Server 的结构和预期不同，没有检查", file, what, "AGT-04", n)
    if not isinstance(servers, dict):
        odd("mcp_servers", start + 1)
        return f
    try:
        scan = components().scan_mcp_servers if servers else None
    except MissingTool as e:
        scan = None
        f.add("G037", MED, "没有检查 MCP Server 的启动命令和地址", file, f"{'、'.join(map(str, servers))}。{e}", "AGT-04", start + 1)
    for name, s in servers.items():
        try:  # one odd server must not hide what is wrong in the others
            s = _reference(s)
            _access(f, name, s, file, line(name), settings)
            for x in _scan(scan, str(name), s, file) if scan else ():
                x.line = line(name)
                f.append(x)
        except ODD:
            odd(name, line(name))
    return f

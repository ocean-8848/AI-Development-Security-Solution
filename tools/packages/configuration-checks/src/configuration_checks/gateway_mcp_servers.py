"""K29 the MCP servers behind a LiteLLM gateway: how they start, how they are reached, and who may use them."""
from __future__ import annotations

import re

from inspection_runtime.finding_output import HIGH, MED, Found, line_of
from inspection_runtime.tool_links import MissingTool
from security_policies.redaction import redact_sensitive
from .other_tools import components

# The names were read in litellm 1.113.0 (proxy/mcp_server/mcp_server_manager.py, load_servers_from_config).
KEYS = ("auth_value", "authentication_token", "client_secret", "aws_secret_access_key", "aws_session_token", "client_private_key", "id_jag_resource_client_secret")
SECRET_FLAG = re.compile(r"(?i)^--?[\w-]*(key|token|secret|password|passwd|auth|header|credential)[\w-]*$")


def _reference(v):
    """os.environ/NAME is the way of LiteLLM to write ${NAME}, which the check of the servers knows as a reference."""
    return re.sub(r"os\.environ/(\w+)", r"${\1}", v) if isinstance(v, str) else [_reference(x) for x in v] if isinstance(v, list) else {k: _reference(x) for k, x in v.items()} if isinstance(v, dict) else v


def _common(s: dict) -> dict:
    """One server in the form that every MCP client uses. A value that LiteLLM sends as a credential stands beside the headers.
    The check of the servers knows api_key and not api-key, so the names of headers are written in that way."""
    s = _reference(s)
    headers = {**{str(k).replace("-", "_"): v for k, v in (s.get("static_headers") or {}).items()}, **{f"authorization ({k})": s[k] for k in KEYS if s.get(k)}}
    return {k: s[k] for k in ("command", "args", "env", "url", "description", "instructions") if s.get(k)} | ({"headers": headers} if headers else {})


def _hide(evidence: str, s: dict) -> str:
    """The evidence can quote the start command and the address. Every value that can be a secret is taken out of it."""
    args = [str(x) for x in s["args"]] if isinstance(s.get("args"), list) else str(s.get("args") or "").split()
    values = [str(v) for k in ("env", "headers") if isinstance(s.get(k), dict) for v in s[k].values()]
    values += [b for a, b in zip(args, args[1:]) if SECRET_FLAG.match(a)] + [v for a in args for flag, eq, v in [a.partition("=")] if eq and SECRET_FLAG.match(flag)]
    for v in sorted({v for v in values if len(v) > 3 and not v.startswith("$")}, key=len, reverse=True):
        evidence = evidence.replace(v, "…")
    return redact_sensitive(re.sub(r"(//[^\s?#]*)[?#]\S*", r"\1", re.sub(r"//[^/@\s]*@", "//", evidence)), "L4")[0]


def mcp_servers(d: dict, text: str, file: str) -> Found:
    f, servers = Found(), d.get("mcp_servers") or {}
    start = text[:m.start()].count("\n") if (m := re.search(r"(?m)^[\"']?mcp_servers\b", text)) else 0
    line = lambda name: start + line_of("\n".join(text.split("\n")[start:]), f"{name}:")  # a model can have the same name
    for name, s in servers.items():
        # litellm 1.113.0, user_api_key_auth_mcp.py: a request without a LiteLLM key is accepted when all its servers are true_passthrough, and also with the older delegate_auth_to_upstream.
        kind = s.get("auth_type")
        if kind == "true_passthrough" or kind == "oauth2" and s.get("delegate_auth_to_upstream") and s.get("oauth2_flow") != "client_credentials":
            local = bool(s.get("command")) or s.get("transport") == "stdio"  # nothing behind it asks for a credential: GHSA-4gmp-6c2c-jx7g
            f.add("G038", HIGH if local else MED, "网关不认证调用方" + ("，本地 MCP Server 也不认证：能连到端口的人都能调用工具" if local else "，并把调用方的令牌转给上游：只有上游在检查"), file,
                  f"{name}: " + ("auth_type: true_passthrough" if kind == "true_passthrough" else "delegate_auth_to_upstream: true"), "AGT-05", line(name))
        if s.get("allow_all_keys"):
            f.add("G039", MED, "每个密钥都能使用这个 MCP Server，密钥和团队的限制不起作用", file, f"{name}: allow_all_keys: true", "AGT-02", line(name))
    if servers:
        try:
            scan = components().scan_mcp_servers
        except MissingTool as e:
            f.add("G037", MED, "没有检查 MCP Server 的启动命令、地址和密钥", file, f"{'、'.join(map(str, servers))}。{e}", "AGT-04", start + 1)
            return f
        for name, s in servers.items():
            common = _common(s)
            for x in scan({str(name): common}, file):
                x.line, x.evidence = line(name), _hide(x.evidence, common)
                f.append(x)
    return f

"""K29 the configuration of agentgateway: is a credential required, and is a key written in the file?"""
from __future__ import annotations

from inspection_runtime.finding_output import HIGH, MED, Found, line_of


def walk(node, path: str = ""):
    """(path, mapping) for each mapping. The documents are bounded, see config_files.documents."""
    if isinstance(node, dict):
        yield path, node
        for k, v in node.items():
            yield from walk(v, f"{path}.{k}".strip("."))
    elif isinstance(node, list):
        for x in node:
            yield from walk(x, path)


# From agentgateway.dev/docs/standalone (2026-12): llm.models[].params.apiKey, gateways/binds/routes, and an authentication policy with `mode`.
# "optional" lets a request without credentials pass, "permissive" never refuses. The pages disagree about the default, so a missing mode is not reported.
AGENT_AUTH = {"jwtAuth", "apiKey", "basicAuth", "mcpAuthentication", "extAuthz", "oidc"}


def is_agentgateway(d: dict) -> bool:
    if "apiVersion" in d or "services" in d:
        return False
    listeners = [x for k in ("binds", "gateways") for x in (d[k] if isinstance(d.get(k), list) else d[k].values() if isinstance(d.get(k), dict) else ())]
    models = d["llm"].get("models") if isinstance(d.get("llm"), dict) else None
    return any(isinstance(x, dict) and "port" in x for x in listeners) or isinstance(models, list) and any(isinstance(m, dict) and isinstance(m.get("params"), dict) and "provider" in m for m in models)


def agentgateway(d: dict, text: str, file: str) -> Found:
    f, auth = Found(), False
    for path, node in walk(d):
        for k, v in node.items():
            policy = isinstance(v, dict) and k in AGENT_AUTH
            auth = auth or policy
            if policy and str(v.get("mode", "")).lower() in ("optional", "permissive"):
                f.add("G034", HIGH, "没有凭证的请求也会放行", file, f"{path}.{k} mode: {v['mode']}", "CLD-35", line_of(text, f"mode: {v['mode']}"))
            if isinstance(v, str) and v and not v.startswith("$") and (k == "apiKey" and path.endswith("params") or k == "key" and path.endswith(("backendAuth", "apiKey.keys"))):
                f.add("G003", HIGH, "密钥写在配置文件中", file, f"{path}.{k}", "CLD-36", line_of(text, v))
    if not auth:
        f.add("G035", MED, "没有找到认证策略：能连到端口的人都能使用", file, "没有 " + "、".join(sorted(AGENT_AUTH)), "CLD-35")
    return f

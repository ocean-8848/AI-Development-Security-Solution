"""K26 is authentication on in an AI service? What its image, variables and command say, against the defaults of the software."""
from __future__ import annotations

import re

from inspection_runtime.finding_output import HIGH, MED
from configuration_checks.vulnerabilities.component_versions import expand

# Settings that switch authentication off: (image, name for people, variable, True when the value means "off").
# Each was read in the software or its documents, 2026-12.
_yes, _no = (lambda v: v in ("true", "1", "yes", "on")), (lambda v: v in ("false", "0", "no", "off"))
AUTH_OFF = [(re.compile(p), *x) for p, *x in (
    (r"open-webui", "Open WebUI", "WEBUI_AUTH", _no),  # open-webui 0.14.3, env.py
    (r"weaviate", "Weaviate", "AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED", _yes),  # docs.weaviate.io/deploy/configuration/env-vars
    (r"langflow", "Langflow", "LANGFLOW_AUTO_LOGIN", _yes),  # lfx 1.14.1, services/settings/auth.py: "This bypasses authentication"
    (r"arizephoenix/phoenix", "Phoenix", "PHOENIX_ENABLE_AUTH", _no),  # arize-phoenix 23.3.0, config.py auth_enabled_for_host
    (r"mcp-context-forge|mcpgateway/mcpgateway", "ContextForge", "AUTH_REQUIRED", _no),  # mcp-contextforge-gateway 1.1.4, config.py
    (r"mcp-context-forge|mcpgateway/mcpgateway", "ContextForge", "MCP_REQUIRE_AUTH", _no),  # the same file: MCP endpoints allow unauthenticated access
    (r"", "MCP Inspector", "DANGEROUSLY_OMIT_AUTH", _yes))]  # @modelcontextprotocol/inspector 2.21.0, clients/web
# Jupyter: "Setting to an empty string disables authentication altogether" (jupyter-server 2.21.3, auth/identity.py).
JUPYTER_OPEN = re.compile(r"--(?:NotebookApp|ServerApp|IdentityProvider)\.token(?:=|\s+)(?:''|\"\"|\\\"\\\")?(?=[\s\"',\]]|$)")
JUPYTER_PASSWORD = re.compile(r"(?:password|hashed_password)(?:=|\s+)['\"]?[^\s'\"]")
# Services that accept everybody until a key is configured: (image, name, variable, flag, the command must contain this).
AUTH_MISSING = [(re.compile(p), n, var, flag, re.compile(cmd)) for p, n, var, flag, cmd in (
    (r"(^|/)qdrant/qdrant", "Qdrant", "QDRANT__SERVICE__API_KEY", "", r""),  # qdrant.tech/documentation/guides/security
    (r"semitechnologies/weaviate", "Weaviate", "AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED", "", r""),  # the default is true, same page as above
    (r"vllm/vllm-openai", "vLLM", "VLLM_API_KEY", "--api-key", r""),  # vllm 0.36.0, docs/usage/security.md
    (r"", "vLLM", "VLLM_API_KEY", "--api-key", r"\bvllm serve\b|vllm\.entrypoints\.openai\.api_server"),
    (r"", "SGLang", "", "--api-key", r"sglang\.launch_server|\bsglang serve\b"),  # sglang 1.0.1, srt/arg_groups/fields/serving.py
    (r"", "MLflow", "", "--app-name", r"\bmlflow (server|ui)\b"))]  # mlflow 3.19.0, server/auth: basic-auth is an app that has to be named
# Passwords that the software itself ships with: (image, name, variable, value).
SHIPPED = [(re.compile(p), n, var, value) for p, n, var, value in (
    (r"langflow", "Langflow", "LANGFLOW_SUPERUSER_PASSWORD", "langflow"),  # lfx 1.14.1, LEGACY_DEFAULT_SUPERUSER_PASSWORD
    (r"arizephoenix/phoenix", "Phoenix", "PHOENIX_DEFAULT_ADMIN_INITIAL_PASSWORD", "admin"),  # arize-phoenix 23.3.0, auth.py DEFAULT_ADMIN_PASSWORD
    *((r"mcp-context-forge|mcpgateway/mcpgateway", "ContextForge", v, "changeme")  # mcp-contextforge-gateway 1.1.4, config.py
      for v in ("BASIC_AUTH_PASSWORD", "PLATFORM_ADMIN_PASSWORD", "DEFAULT_USER_PASSWORD")))]


def authentication(add, image: str, env: dict[str, str], cmd: str, complete: bool = True, mounts: str = "") -> set[str]:
    """Is authentication on? Returns the variables it reported. `complete`: no variable comes from a place that is not in the file."""
    image, seen, off = image.lower(), set(), set()
    env = {k: expand(v, {}).strip().strip("\"'") for k, v in env.items()}
    for rx, name, var, means_off in AUTH_OFF:
        if rx.search(image) and means_off(env.get(var, "").lower()):
            add("B025", HIGH, f"{name} 关闭了鉴权", f"{var}={env[var]}", "CLD-09")
            off.add(name)
    if JUPYTER_OPEN.search(cmd) and not JUPYTER_PASSWORD.search(cmd):
        add("B025", HIGH, "Jupyter 关闭了鉴权", "token 为空", "CLD-09")
    for rx, name, var, flag, needs in AUTH_MISSING:
        if complete and name not in off and rx.search(image) and needs.search(cmd) and not env.get(var) and not (name == "Weaviate" and any(k.endswith("_ENABLED") and _yes(v.lower()) for k, v in env.items() if k.startswith("AUTHENTICATION_"))) and not (flag and flag in cmd) and not (name == "Qdrant" and "/qdrant/config" in mounts):
            add("B026", MED, f"没有看到 {name} 的鉴权设置，它默认不鉴权", f"没有 {' 或 '.join(x for x in (var, flag) if x)}", "CLD-09")
            off.add(name)
    for rx, name, var, value in SHIPPED:
        if rx.search(image) and env.get(var) == value:
            add("B027", HIGH, f"使用 {name} 自带的默认口令", var, "CLD-09")
            seen.add(var)
    return seen

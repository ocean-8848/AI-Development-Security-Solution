"""K13 and K30: one policy file, compiled for each client. K13 covers coding agents, K30 covers accounts, browsers and the cloud model platform.

The tool writes files and compares them. It does not install anything: an administrator does that with MDM.
"""
from __future__ import annotations

import json
import plistlib
import re
import sys
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

from inspection_runtime import config_files
from inspection_runtime.data_types import existing
from inspection_runtime.finding_output import HIGH, LOW, MED, Found, conclude
from inspection_runtime.state_store import emit
from security_policies import client_settings, coding_rules
from security_policies.service_catalog import catalogue, service
from security_policies.tool_call_intent import Norms
from . import policy_entry_points

UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
LIVE = {"claude": {"darwin": "/Library/Application Support/ClaudeCode/managed-settings.json", "linux": "/etc/claude-code/managed-settings.json"},
        "codex": {"darwin": "/etc/codex/requirements.toml", "linux": "/etc/codex/requirements.toml"}}
CODEX_DEFAULTS = "/etc/codex/managed_config.toml"  # the same place on macOS and Linux
# Every field here changes a file, and a test changes each of them. One that is only accepted looks like a setting that works
FIELDS = {"deny_read", "deny_commands", "ask_commands", "network_allow", "mcp_urls", "marketplaces", "login", "browser", "coding_standard", "plugins", "packages", "hook_on_fault", "result_outlet", "tool_call_norms"}
# The same for the fields inside them
INSIDE = {"login": {"claude_org", "chatgpt_workspace", "bedrock", "gateway", "codex_gateway", "codex_token_env", "google_domains", "microsoft"},
          "login.bedrock": {"region", "model_arns", "organization", "guardrail_arn", "vpc_endpoints", "admin_role_arn", "allow_mantle"}, "login.microsoft": {"tenant", "policy"},
          "browser": {"extensions", "sensitive_hosts", "block_ai_services", "allowed_services", "blocked_urls", "allow_gemini", "allow_copilot"}}
USED_TO_PASS = {"extra": "extra 以前被接受，但是没有写进任何文件。删除它，把其中的设置另外下发", "bedrock": "bedrock 要写在 login 中，写在最外层没有作用"}
NORMS_FILE = "tool-call-norms.yaml"  # the name in the output. deploy/install-standard.sh puts it where tool_call_norms.path says
PACKAGE_URLS = {"npm_registry", "pypi_index", "brew_bottles", "brew_api"}


@config_files.named
def load(path: Path) -> dict:
    d = config_files.mapping(path)
    if bad := set(d) - FIELDS:
        raise ValueError("。".join([f"未知的基线字段：{'、'.join(sorted(map(str, bad)))}", *(USED_TO_PASS[k] for k in sorted(bad & set(USED_TO_PASS), key=str))]) + f"。可以写的字段：{'、'.join(sorted(FIELDS))}")
    for where, known in INSIDE.items():
        part = d
        for k in where.split("."):
            part = part.get(k) or {}
        if not isinstance(part, dict):
            raise ValueError(f"{where} 下面要写字段：{'、'.join(sorted(known))}")
        if bad := set(part) - known:
            raise ValueError(f"{where} 中有未知的字段：{'、'.join(sorted(map(str, bad)))}。可以写的字段：{'、'.join(sorted(known))}")
    login = d.get("login") or {}
    if (bad := [k for k in ("codex_gateway", "codex_token_env") if login.get(k)]) and not login.get("gateway"):
        raise ValueError(f"login.{bad[0]} 只和 login.gateway 一起使用，单独写没有作用")
    for k in ("claude_org", "chatgpt_workspace"):
        for u in login.get(k) or []:
            if not UUID.match(str(u)):
                raise ValueError(f"login.{k} 需要 UUID：{u}")
    if not any(login.get(k) for k in ("claude_org", "chatgpt_workspace", "bedrock", "gateway")):
        raise ValueError("login 至少写一种公司采购的方式：claude_org、chatgpt_workspace、bedrock 或 gateway（USE-06）")
    if bad := sorted(set((d.get("browser") or {}).get("allowed_services") or []) - {s["app"] for s in catalogue()}):
        raise ValueError(f"browser.allowed_services 中有目录里没有的服务：{'、'.join(bad)}。名称见 endpoint-inventory services")
    if (pk := d.get("packages")) is not None:
        if not isinstance(pk, dict) or (bad := set(pk) - PACKAGE_URLS - {"min_age_days"}):
            raise ValueError(f"packages 只能写 {'、'.join(sorted(PACKAGE_URLS | {'min_age_days'}))}")
        if bad := [k for k in PACKAGE_URLS & set(pk) if not re.fullmatch(r"https://[\w.:/-]+", str(pk[k]))]:
            raise ValueError(f"packages 的地址要用 https，且不含空白：{'、'.join(bad)}")
        if type(pk.get("min_age_days", 7)) is not int or not 1 <= pk.get("min_age_days", 7) <= 90:
            raise ValueError("packages.min_age_days 是 1 到 90 的整数，单位是天")
    if d.get("hook_on_fault", "block") not in ("block", "ask", "continue"):
        raise ValueError("hook_on_fault 写 block（默认，阻断）、ask（由本人决定）或 continue（按客户端自己的权限继续）")
    if (to := d.get("result_outlet")) is not None and not (isinstance(to, str) and re.fullmatch(r"/[^\x00-\x1f]+", to)):
        raise ValueError("result_outlet 写出口配置文件在员工电脑上的绝对路径，例如 /etc/adss/result-outlet.yaml")
    if (tn := d.get("tool_call_norms")) is not None:
        if not isinstance(tn, dict) or set(tn) != {"file", "path"} or not all(isinstance(x, str) and x for x in tn.values()):
            raise ValueError("tool_call_norms 需要 file 和 path：file 是动作规范文件，从本文件所在的目录算起；path 是它在员工电脑上的绝对路径")
        if not re.fullmatch(r'/[^\x00-\x1f\x7f"\\]*[^\x00-\x1f\x7f"\\/]', tn["path"]):  # a file and not a folder. The installer reads it from the JSON, so nothing in it may need an escape
            raise ValueError("tool_call_norms.path 写动作规范文件在员工电脑上的绝对路径，要写到文件名，不含引号和反斜线，例如 /etc/adss/norms.yaml")
        if not (own := path.parent / tn["file"]).is_file():
            raise ValueError(f"{path}：tool_call_norms.file 找不到文件 {own}。相对路径从基线文件所在的目录算起。例子是 tools/examples/norms.yaml")
        Norms.load(own)  # the hook would fail with it at every command, and record nothing
        d["norms_file"] = own.read_text("utf-8")
    for p in d.get("plugins") or []:
        if set(p) != {"name", "marketplace", "url"} or not str(p["url"]).startswith("https://"):
            raise ValueError(f"plugins 需要 name、marketplace 和 https 的 url：{p}")
    if name := d.get("coding_standard"):
        own = None if name == "default" else path.parent / str(name)  # default: the standard that comes with the tool, wherever this file is
        if own and not own.is_file():
            raise ValueError(f"{path}：coding_standard 找不到文件 {own}。" + ("这是旧版本中自带规范的位置，改为 coding_standard: default" if coding_rules.OLD_PLACE.search(own.as_posix()) else "相对路径从基线文件所在的目录算起。写 default 时，使用工具自带的规范"))
        std = coding_rules.load(own or coding_rules.STANDARD)
        d["coding_standard"], d["standard_file"] = coding_rules.core(std), Path(std["source"]["path"]).read_text("utf-8")
    return d


def hook_variables(d: dict) -> dict[str, str]:
    """What our hook does when it does not work itself, where its events go, and what a command may send where."""
    return {k: v for k, v in (("HOOK_ON_FAULT", d.get("hook_on_fault")), ("RESULT_OUTLET", d.get("result_outlet")), ("TOOL_CALL_NORMS", (d.get("tool_call_norms") or {}).get("path"))) if v}


def not_for_codex(d: dict) -> list[str]:
    """What the baseline says and the files for Codex do not hold. The managed files of Codex give the hook no variables."""
    fields = [k for k in ("deny_read", "network_allow", "marketplaces", "plugins", "coding_standard") if d.get(k)]
    env = [f"{k}={v}" for k, v in hook_variables(d).items()]
    return ([f"这些基线字段没有写进 Codex 的文件，要另外设置：{'、'.join(fields)}"] if fields else []) + ([f"Hook 的变量没有写进 Codex 的文件，由设备管理另外设置：{'、'.join(env)}"] if env else [])


def claude(d: dict) -> dict:
    login = d["login"]
    env, providers = hook_variables(d), []
    if login.get("claude_org"):
        providers.append("anthropic")
    if login.get("bedrock"):
        providers.append("bedrock")
        env |= {"CLAUDE_CODE_USE_BEDROCK": "1", "AWS_REGION": login["bedrock"]["region"]}
    if login.get("gateway"):
        providers.append("customEndpoint")
        env |= {"ANTHROPIC_BASE_URL": login["gateway"]}
    deny = d.get("deny_read") or []
    out = {
        "permissions": {"deny": [f"{t}({p})" for p in deny for t in ("Read", "Edit")] + [f"Bash({c} *)" for c in d.get("deny_commands") or []],
                        "ask": [f"Bash({c} *)" for c in d.get("ask_commands") or []],
                        "disableBypassPermissionsMode": "disable"},
        "allowManagedPermissionRulesOnly": True, "allowManagedHooksOnly": True, "enableAllProjectMcpServers": False,
        "allowManagedMcpServersOnly": True, "allowedMcpServers": [{"serverUrl": u} for u in d.get("mcp_urls") or []],
        "strictKnownMarketplaces": [{"source": "github", "repo": r} for r in d.get("marketplaces") or []],
        "sandbox": {"enabled": True, "failIfUnavailable": True, "allowUnsandboxedCommands": False, "filesystem": {"denyRead": deny},
                    "network": {"allowedDomains": d.get("network_allow") or [], "allowManagedDomainsOnly": True}},
        "allowedProviders": providers,
    }
    if login.get("claude_org"):
        out |= {"forceLoginMethod": "claudeai", "forceLoginOrgUUID": login["claude_org"]}
    if env:
        out["env"] = env
    if d.get("coding_standard"):  # honoured in managed settings only: a user cannot remove or exclude it
        out["claudeMd"] = d["coding_standard"]
    if ps := d.get("plugins"):  # force-enabled plugins are also the only ones whose hooks run under allowManagedHooksOnly
        src = {p["marketplace"]: {"source": "git", "url": p["url"]} for p in ps}
        out["extraKnownMarketplaces"] = {k: {"source": v} for k, v in src.items()}
        out["strictKnownMarketplaces"] += list(src.values())
        out["enabledPlugins"] = {f"{p['name']}@{p['marketplace']}": True for p in ps}
    return out


def codex(d: dict) -> str:
    q, login = json.dumps, d["login"]
    methods = (["chatgpt"] if login.get("chatgpt_workspace") else []) + (["api"] if login.get("bedrock") or login.get("gateway") else [])
    rule = lambda c, dec: "{pattern = [" + ", ".join("{token = %s}" % q(t) for t in c.split()) + f'], decision = "{dec}", justification = "公司基线"}}'
    # The first line of both files keeps the old command, so that the files that are already on a computer stay the same
    out = ["# 由 adss baseline 生成。不要手工修改。", *(f"# {x}" for x in not_for_codex(d)), 'allowed_approval_policies = ["on-request"]', 'allowed_sandbox_modes = ["read-only", "workspace-write"]',
           'allowed_web_search_modes = ["cached", "disabled"]',
           f"allowed_login_methods = {q(methods or ['chatgpt'])}"]
    if login.get("chatgpt_workspace"):
        out.append(f"allowed_chatgpt_workspaces = {q(login['chatgpt_workspace'])}")
    out += ['cli_auth_credentials_store = "keyring"', "", "[rules]", "prefix_rules = ["]
    out += [f"  {rule(c, 'forbidden')}," for c in d.get("deny_commands") or []] + [f"  {rule(c, 'prompt')}," for c in d.get("ask_commands") or []] + ["]"]
    for i, u in enumerate(d.get("mcp_urls") or []):
        out += ["", f"[mcp_servers.company_{i + 1}]", f"identity = {{url = {q(u.rstrip('*'))}}}"]
    text = "\n".join(out) + "\n"
    tomllib.loads(text)
    return text


def codex_defaults(d: dict) -> str | None:
    """managed_config.toml: Codex starts with the company gateway as its provider. The documentation puts this file above the user's config.toml.
    需要核实: it names no key of requirements.toml that locks the address, so treat this as a default, and let the network block the other addresses."""
    login, q = d["login"], json.dumps
    if not login.get("gateway"):
        return None
    base = login["gateway"].rstrip("/")
    text = "\n".join(["# 由 configuration-checks baseline 生成。不要手工修改。", 'model_provider = "company-gateway"', "", "[model_providers.company-gateway]", 'name = "公司 AI 网关"',
                      f"base_url = {q(login.get('codex_gateway') or (base if base.endswith('/v1') else base + '/v1'))}",
                      f"env_key = {q(login.get('codex_token_env') or 'COMPANY_AI_GATEWAY_TOKEN')}"]) + "\n"
    tomllib.loads(text)
    return text


BOUGHT = {"claude_org": ["Claude"], "chatgpt_workspace": ["ChatGPT"], "google_domains": ["Gemini"], "microsoft": ["Microsoft Copilot"]}
URL_LIMIT = 1000  # Chrome reads this many entries


def blocked_urls(d: dict) -> list[str]:
    """The company's own list, and every AI service of the catalogue that nobody bought and nobody allowed."""
    b, login = d.get("browser") or {}, d["login"]
    urls = set(b.get("blocked_urls") or [])
    if b.get("block_ai_services", True):
        ok = _allowed_apps(d)
        ok |= {"Gemini"} if b.get("allow_gemini") else set()
        ok |= {"Microsoft Copilot"} if b.get("allow_copilot") else set()
        gateway = urlsplit(login["gateway"]).hostname if login.get("gateway") else None
        ours = service(gateway) if gateway else None
        urls |= {x for s in catalogue() if s["app"] not in ok and s is not ours for x in s["domains"]}
    if len(urls) > URL_LIMIT:
        raise ValueError(f"浏览器黑名单有 {len(urls)} 条，超过 Chrome 能读取的 {URL_LIMIT} 条。减少 browser.blocked_urls")
    return sorted(urls)


def packages(d: dict) -> dict[str, str]:
    """Settings of npm, pip and Homebrew for the whole computer: the mirror of the company, a waiting time for new versions, no code at installation.
    A person or a project can override npm and pip. What holds is the mirror, together with a network that does not reach the public registries."""
    p = d.get("packages")
    if p is None:
        return {}
    head, days = "由 configuration-checks baseline 生成。不要手工修改。", p.get("min_age_days", 7)
    npm = [f"# {head}", *([f"registry={p['npm_registry']}"] if p.get("npm_registry") else []), "ignore-scripts=true", f"min-release-age={days}"]
    # A source distribution runs its own code when it is built, so pip takes wheels only. The time needs an index that says when a file was uploaded
    pip = [f"# {head}", "[global]", *([f"index-url = {p['pypi_index']}"] if p.get("pypi_index") else []), f"uploaded-prior-to = P{days}D", "only-binary = :all:"]
    brew = [f"# {head}", "# Homebrew 没有冷静期的设置，只能指定来源", "HOMEBREW_SYSTEM_ENV_TAKES_PRIORITY=1", "HOMEBREW_NO_INSECURE_REDIRECT=1",
            *([f"HOMEBREW_BOTTLE_DOMAIN={p['brew_bottles']}"] if p.get("brew_bottles") else []), *([f"HOMEBREW_API_DOMAIN={p['brew_api']}"] if p.get("brew_api") else [])]
    return {"npmrc": "\n".join(npm) + "\n", "pip.conf": "\n".join(pip) + "\n", "brew.env": "\n".join(brew) + "\n"}


def _allowed_apps(d: dict) -> set[str]:
    b, login = d.get("browser") or {}, d["login"]
    return set(b.get("allowed_services") or []) | {a for k, apps in BOUGHT.items() if login.get(k) for a in apps}


def egress(d: dict) -> str:
    """The proxy lets through what is named and refuses the rest. The AI services are refused by name too, so that the log says what it was."""
    ok = _allowed_apps(d)
    names = {f".{x.removeprefix('*.').lstrip('.')}" for x in [*(d.get("network_allow") or []), *(x for s in catalogue() if s["app"] in ok for x in s["domains"])]}
    names = {x for x in names if not any(x != y and x.endswith(y) for y in names)}  # Squid refuses a name together with its parent
    for g in filter(None, [d["login"].get("gateway"), *(v for k, v in sorted((d.get("packages") or {}).items()) if k in PACKAGE_URLS)]):
        host = urlsplit(g).hostname or ""
        names |= set() if any(f".{host}".endswith(y) for y in names) else {host}
    ai = {f".{x}" for s in catalogue() if s["app"] not in ok for x in s["domains"]}
    ai = {x for x in ai if not any(x != y and x.endswith(y) for y in ai)}
    lines = ["# 由 configuration-checks baseline 生成的示例：默认拒绝出网。先只记录、不拒绝，用一周的日志补全 network_allow，再启用。",
             "# 只对经过这台代理的流量有效。终端防火墙要同时拒绝不经过代理的 443 端口，离开公司网络时用常开 VPN 或终端代理。"]
    lines += [f"acl company_ok dstdomain {x}" for x in sorted(names)] + [f"acl ai_services dstdomain {x}" for x in sorted(ai)]
    return "\n".join(lines + (["http_access allow company_ok"] if names else []) + ["http_access deny ai_services", "http_access deny all"]) + "\n"


def chrome(d: dict) -> dict:
    b = d.get("browser") or {}
    hosts = b.get("sensitive_hosts") or []
    # An entry of its own does not inherit runtime_blocked_hosts from "*", so it is repeated for each extension.
    ext = {"*": {"installation_mode": "blocked", "blocked_install_message": "需要时提交 AI 资产申请", "runtime_blocked_hosts": hosts},
           **{e: {"installation_mode": "allowed", "update_url": "https://clients2.google.com/service/update2/crx",
                  "runtime_blocked_hosts": hosts} for e in b.get("extensions") or []}}
    return {"ExtensionSettings": ext, "ExtensionDeveloperModeSettings": 1, "GeminiSettings": 0 if b.get("allow_gemini") else 1,
            "GeminiActOnWebSettings": 1, "SearchContentSharingSettings": 1, "ThirdPartyAiChatSettings": 1,
            "GenAiDefaultSettings": 1 if b.get("allow_gemini") else 2, "URLBlocklist": blocked_urls(d)}


def edge(d: dict) -> dict:
    c = chrome(d)
    ok = bool((d.get("browser") or {}).get("allow_copilot"))
    ext = {k: {x: y for x, y in v.items() if x != "update_url"} for k, v in c["ExtensionSettings"].items()}
    return {"ExtensionSettings": ext, "ExtensionDeveloperModeSettings": 1, "EdgeCopilotEnabled": ok, "CopilotPageContext": False,
            "EdgeEntraCopilotPageContext": False, "URLBlocklist": c["URLBlocklist"]}


def headers(d: dict) -> list[tuple[str, list[str], str]]:
    """(header, hosts, value) for a proxy that opens TLS for these hosts."""
    login, out = d["login"], []
    none = "00000000-0000-0000-0000-000000000000"  # nothing bought from this vendor: an id that no organisation has
    out.append(("ChatGPT-Allowed-Workspace-Id", ["chatgpt.com"], ",".join(login.get("chatgpt_workspace") or [none])))
    out.append(("anthropic-allowed-org-ids", ["claude.ai", "claude.com", "api.anthropic.com", "anthropic.com"], ",".join(login.get("claude_org") or [none])))
    if login.get("google_domains"):
        out.append(("X-GoogApps-Allowed-Domains", [".google.com", ".googleapis.com"], ",".join(login["google_domains"])))
        out.append(("X-GeminiCodeAssist-Allowed-Domains", ["cloudcode-pa.googleapis.com"], ",".join(login["google_domains"])))
    if m := login.get("microsoft"):
        out.append(("sec-Restrict-Tenant-Access-Policy", ["login.microsoftonline.com", "login.microsoft.com", "login.windows.net", "login.live.com"],
                    f"{m['tenant']}:{m['policy']}"))
    return out


def squid(d: dict) -> str:
    lines = ["# 由 adss baseline 生成。前提：这些域名已经启用 TLS 解密（ssl_bump），终端信任公司证书。", "# 没有 TLS 解密时，代理不能加入请求头，这个文件没有作用。"]
    for i, (h, hosts, v) in enumerate(headers(d)):
        dom = [x if x.startswith(".") else "." + x for x in hosts]
        dom = [x for x in dom if not any(x != y and x.endswith(y) for y in dom)]
        lines += [f"acl ai_tenant_{i} dstdomain {' '.join(dom)}", f"request_header_access {h} deny ai_tenant_{i}",
                  f"request_header_add {h} \"{v}\" ai_tenant_{i}"]
    lines += ["# 未登录也能使用的入口", r"acl chatgpt_anon url_regex ^https://chatgpt\.com/backend-anon/", "http_access deny chatgpt_anon"]
    return "\n".join(lines) + "\n"


def aws(d: dict) -> dict[str, dict]:
    """A service control policy for the organisation, and the policy of the VPC endpoint."""
    b = (d.get("login") or {}).get("bedrock")
    if not b:
        return {}
    invoke = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]
    st = [{"Sid": "OnlyApprovedModels", "Effect": "Deny", "Action": invoke, "NotResource": b["model_arns"]},
          {"Sid": "NoBedrockApiKeys", "Effect": "Deny",
           "Action": ["iam:CreateServiceSpecificCredential", "bedrock:CallWithBearerToken", "bedrock-mantle:CallWithBearerToken"], "Resource": "*"},
          {"Sid": "KeepInvocationLogs", "Effect": "Deny",
           "Action": ["bedrock:DeleteModelInvocationLoggingConfiguration", "bedrock:PutModelInvocationLoggingConfiguration"], "Resource": "*",
           "Condition": {"ArnNotLike": {"aws:PrincipalArn": b.get("admin_role_arn", "arn:aws:iam::*:role/ai-platform-admin")}}}]
    if not b.get("allow_mantle"):  # invocation logging does not cover this endpoint
        st.append({"Sid": "NoUnloggedEndpoint", "Effect": "Deny", "Action": ["bedrock-mantle:CreateInference"], "Resource": "*"})
    if b.get("guardrail_arn"):
        st.append({"Sid": "RequireGuardrail", "Effect": "Deny", "Action": invoke, "Resource": "*",
                   "Condition": {"StringNotEquals": {"bedrock:GuardrailIdentifier": b["guardrail_arn"]}}})
    if b.get("vpc_endpoints"):
        st.append({"Sid": "OnlyFromCompanyNetwork", "Effect": "Deny", "Action": invoke, "Resource": "*",
                   "Condition": {"StringNotEquals": {"aws:SourceVpce": b["vpc_endpoints"]}}})
    out = {"aws-scp.json": {"Version": "2012-10-17", "Statement": st}}
    if b.get("organization"):  # a personal AWS account has another organisation id, so its keys do not work through this endpoint
        out["aws-vpce-policy.json"] = {"Version": "2012-10-17",
                                       "Statement": [{"Effect": "Allow", "Principal": "*", "Action": invoke, "Resource": "*",
                                                      "Condition": {"StringEquals": {"aws:PrincipalOrgID": b["organization"]}}}]}
    return out


def profiles(d: dict) -> dict[str, str]:
    """The same settings as property lists. The name of each file is the preference domain of a configuration profile in MDM (Jamf Pro: Application & Custom Settings)."""
    return {f"{domain}.plist": plistlib.dumps(x).decode() for domain, x in (("com.anthropic.claudecode", claude(d)), ("com.google.Chrome", chrome(d)), ("com.microsoft.Edge", edge(d)))}


def build(d: dict) -> dict[str, str]:
    js = lambda x: json.dumps(x, ensure_ascii=False, indent=2) + "\n"
    defaults = {"codex-managed_config.toml": t} if (t := codex_defaults(d)) else {}
    return {"claude-managed-settings.json": js(claude(d)), "codex-requirements.toml": codex(d), **defaults, "chrome-policy.json": js(chrome(d)),
            "edge-policy.json": js(edge(d)), "squid-tenant.conf": squid(d), "squid-egress.conf": egress(d), **packages(d), **profiles(d), **{k: js(v) for k, v in aws(d).items()},
            **({NORMS_FILE: d["norms_file"]} if d.get("norms_file") else {}), **({coding_rules.FILE: d["standard_file"]} if d.get("standard_file") else {})}  # the hook checks with it: the same version as the text in claudeMd


def _covers(want, have, path: str = "") -> list[str]:
    """Places where the live file is weaker than the baseline. Extra entries in a deny list are fine, in an allow list they are not."""
    if isinstance(want, dict):
        return [x for k, v in want.items() for x in (_covers(v, have[k], f"{path}.{k}") if isinstance(have, dict) and k in have else [f"{path}.{k} 缺失"])]
    if isinstance(want, list):
        if not isinstance(have, list):
            return [f"{path} 不是列表"]
        out = [f"{path} 缺少 {json.dumps(x, ensure_ascii=False)}" for x in want if x not in have] if re.search(r"(?i)deny|ask|rules", path) else []
        if not re.search(r"(?i)deny|ask|rules", path):
            out = [f"{path} 多出 {json.dumps(x, ensure_ascii=False)}" for x in have if x not in want]
        return out
    return [] if want == have else [f"{path} 应为 {json.dumps(want, ensure_ascii=False)}，实际为 {json.dumps(have, ensure_ascii=False)}"]


def live_path(client: str, plat: str) -> Path:
    """The file that counts on this computer: Claude Code puts a configuration profile above its managed file."""
    profile = Path(client_settings.PROFILE)
    return profile if client == "claude" and plat == "darwin" and profile.is_file() else Path(LIVE[client][plat])


def drift(d: dict, live: dict[str, Path]) -> Found:
    f = Found()
    for client, p in live.items():
        if not p.exists():
            f.add("H001", HIGH, "没有下发基线", str(p), client, "DEV-02")
            continue
        try:
            text = p.read_text("utf-8") if p.suffix != ".plist" else ""
            want, have = (claude(d), client_settings.parse(p)) if client == "claude" else (tomllib.loads(codex_defaults(d) if client == "codex_defaults" else codex(d)), tomllib.loads(text))
        except (ValueError, PermissionError) as e:
            f.add("H002", HIGH, "无法读取或解析", str(p), e, "DEV-02")
            continue
        for x in _covers(want, have, client):
            f.add("H003", HIGH if re.search(r"(?i)sandbox|bypass|provider|login|deny", x) else MED, "实际配置弱于基线", str(p), x, "DEV-02")
    if "claude" in live and d.get("norms_file"):  # the settings name it. Without it the hook records no upload
        p = Path(d["tool_call_norms"]["path"])
        try:
            wrong = "" if p.read_text("utf-8") == d["norms_file"] else "内容与基线的不同"
        except FileNotFoundError:
            wrong = "没有这个文件"
        except (OSError, ValueError) as e:
            wrong = f"读不出来：{e}"
        if wrong:
            f.add("H003", MED, "实际配置弱于基线", str(p), f"Hook 使用的动作规范：{wrong}", "DEV-02")
    return f


# ---------- what people really use ----------

def accounts(text: str, company: list[str]) -> tuple[Found, list[str]]:
    """CSV from a proxy or browser with the columns user, host and account (mail address or organisation id of the AI login)."""
    import csv
    import io

    f, seen, unknown = Found(), {}, 0
    rows = csv.DictReader(io.StringIO(text))
    if not {"user", "host", "account"} <= set(rows.fieldnames or []):
        raise ValueError("CSV 需要 user、host 和 account 列")
    for r in rows:
        s = service((r["host"] or "").lower())
        if not s:
            continue
        acc = (r["account"] or "").strip().lower()
        if not acc:
            unknown += 1
            seen.setdefault((r["user"], s["app"], "未登录或无法识别"), 0)
            seen[(r["user"], s["app"], "未登录或无法识别")] += 1
        elif not any(acc == c or acc.endswith("@" + c) for c in map(str.lower, company)):
            kind = "个人账号" if "@" in acc else "其他组织"
            seen[(r["user"], s["app"], kind)] = seen.get((r["user"], s["app"], kind), 0) + 1
    for (u, app, kind), n in sorted(seen.items(), key=lambda x: -x[1]):
        f.add("H010", HIGH if kind != "未登录或无法识别" else MED, f"用{kind}使用 AI 服务" if kind != "未登录或无法识别" else "AI 服务的登录账号不明", app, f"{u} × {n}", "USE-06")
    emit("account_report", "accounts", users=len({k[0] for k in seen}), apps=sorted({k[1] for k in seen}))
    return f, [f"{unknown} 条记录没有账号信息" if unknown else "全部记录都有账号信息"]


_AI_NAME = re.compile(r"(?i)\b(ai|gpt|chatgpt|claude|gemini|copilot|deepseek|assistant|llm|kimi|grok)\b|助手|智能")


def extensions(root: Path, allowed: list[str]) -> Found:
    """root: the `Extensions` folder of a browser profile. Reads manifests only."""
    f = Found()
    for m in sorted(existing(root).glob("*/*/manifest.json")):
        d, eid = json.loads(m.read_text("utf-8-sig", "replace")), m.parts[-3]
        name = str(d.get("name", ""))
        if name.startswith("__MSG_"):
            key = name[6:-2].lower()
            for loc in (d.get("default_locale", "en"), "en"):
                try:
                    msgs = {k.lower(): v for k, v in json.loads((m.parent / "_locales" / loc / "messages.json").read_text("utf-8-sig")).items()}
                    name = msgs[key]["message"]
                    break
                except (OSError, ValueError, KeyError, TypeError):
                    continue
        perms = {str(x) for k in ("permissions", "host_permissions", "optional_host_permissions") for x in d.get(k) or []}
        perms |= {x for c in d.get("content_scripts") or [] for x in c.get("matches") or []}
        wide = sorted(perms & {"<all_urls>", "*://*/*", "https://*/*", "http://*/*"})
        ai_sites = sorted(x for x in perms if re.search(r"chatgpt\.com|openai\.com|claude\.ai|gemini\.google|deepseek\.com|kimi", x))
        power = sorted(perms & {"debugger", "cookies", "webRequest", "nativeMessaging", "tabs", "scripting", "history"})
        if eid in allowed:
            continue
        if ai_sites or (_AI_NAME.search(name) and wide):
            f.add("H011", HIGH, "未批准的扩展可以读取 AI 对话或全部网页", eid, f"{name}：{'、'.join((wide + ai_sites + power)[:8])}", "USE-04")
        elif wide:
            f.add("H012", LOW, "未批准的扩展可以读取全部网页", eid, name, "USE-04")
    return f


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("compile", help="生成各客户端的策略文件")
    x.add_argument("policy", type=Path), x.add_argument("--out", type=Path, required=True)
    x = s.add_parser("check", help="只读比对本机的托管配置")
    x.add_argument("policy", type=Path), x.add_argument("--claude", type=Path), x.add_argument("--codex", type=Path)
    x.add_argument("--codex-defaults", type=Path, help="Codex managed_config.toml 的路径。基线写了 login.gateway 时才检查")
    x.add_argument('--format', choices=['text','json'], default='text')
    x = s.add_parser("accounts", help="从代理日志找出个人账号")
    x.add_argument("log", type=Path), x.add_argument("--company", action="append", required=True, metavar="域名或组织 ID")
    x = s.add_parser("extensions", help="检查浏览器扩展目录")
    x.add_argument("path", type=Path), x.add_argument("--allow", action="append", default=[])

    def run(a) -> int:
        if a.action == "compile":
            out = build(d := load(a.policy))
            a.out.mkdir(parents=True, exist_ok=True)
            for n, t in out.items():
                (a.out / n).write_text(t, "utf-8")
                print(a.out / n)
            for x in [*not_for_codex(d), *policy_entry_points.notes()]:
                print(f"注意：{x}", file=sys.stderr)
            return 0
        if a.action == "check":
            plat = "darwin" if sys.platform == "darwin" else "linux"
            live = {c: getattr(a, c) or live_path(c, plat) for c in LIVE}
            d = load(a.policy)
            if d["login"].get("gateway"):
                live["codex_defaults"] = a.codex_defaults or Path(CODEX_DEFAULTS)
            elif a.codex_defaults:
                raise ValueError("基线没有写 login.gateway，没有内容可以和 --codex-defaults 比较")
            return conclude(drift(d, live), "baseline", "本机托管配置", a.format, policy_entry_points.notes())
        if a.action == "accounts":
            f, notes = accounts(a.log.read_text("utf-8", "replace"), a.company)
            return conclude(f, "accounts", str(a.log), notes=notes)
        return conclude(extensions(a.path, a.allow), "accounts", str(a.path), notes=[f"检查了 {len(list(a.path.glob('*/*/manifest.json')))} 个扩展"])
    p.set_defaults(fn=run)

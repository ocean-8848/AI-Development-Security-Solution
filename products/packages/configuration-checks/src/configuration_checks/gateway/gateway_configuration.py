"""K29 check of a self-hosted model gateway: LiteLLM, One API, New API, Higress, Portkey and agentgateway configuration, and a live test that fits any OpenAI-compatible gateway."""
from __future__ import annotations

import re
import socket
import threading
from pathlib import Path

import yaml

from inspection_runtime.finding_output import CRIT, HIGH, LOW, MED, Found, conclude, files, line_of, read, service_line, yaml_docs
from security_policies import model_pinning
from configuration_checks.compose_environment import environment, words
from configuration_checks.deployment.deployment_boundary import ODD, kube_env, manifests
from configuration_checks.deployment.kubernetes_pods import pods_of
from configuration_checks.model_upstreams import FAKE, bare, upstream
from configuration_checks.untrusted_files import YAML
from configuration_checks.version_order import key as version_key, tag_version
from configuration_checks.vulnerabilities import component_vulnerabilities, vulnerability_records
from configuration_checks.vulnerabilities.component_versions import Use, dotenv, expand, read_yaml
from configuration_checks.vulnerabilities.vulnerability_records import GATEWAYS as VERSIONS, gateway_table as load_versions, with_company_table
from . import relay_content
from .agentgateway_configuration import agentgateway, is_agentgateway
from .gateway_files import Place, compose_variables, included, kube_variables, merged
from .gateway_mcp_servers import mcp_servers
from .guardrail_settings import guardrails
from .higress_configuration import higress

WEAK = re.compile(r"^(sk-1234|sk-test|123456|password|admin|root|changeme|random_string|secret|test)\w{0,4}$", re.I)
# From 4.6 on, a Claude ID without a date is one fixed snapshot (platform.claude.com/docs/en/about-claude/models/model-ids-and-versions, 2026-12).
CLAUDE_FIXED = re.compile(r"claude-[a-z]+-(4-[6-9]|[5-9]|[1-9]\d)(-\d{1,2})?(-v1(:0)?)?$")
# Callbacks of litellm 1.115.1 that send no prompt to a log: numbers only, or a change of the tool call (integrations/).
NO_LOG = {"prometheus", "websearch_interception", "code_interpreter_interception"}


def known_versions(own: Path | None = None) -> dict:
    """{notes, malicious, minimum, data}: the shipped table, and what `own` adds to it. A table of the company cannot switch a published advisory off."""
    tables = [load_versions(), *([load_versions(own)] if own and own != VERSIONS else [])]
    data = vulnerability_records.load(table=tables[0])
    for t in tables[1:]:
        data = with_company_table(data, t)
    return {"notes": [tables[0]["note"], *(f"{own.name}：{t['note']}" for t in tables[1:])], "malicious": [x for t in tables for x in t["malicious"]], "minimum": tables[-1]["minimum"], "data": data}


def litellm_version(img: str, file: str, ln: int, known: dict) -> Found:
    f, order = Found(), "pep440"
    v = tag_version(img.partition("@")[0].rsplit("/", 1)[-1].partition(":")[2], order)
    if not v:  # a digest names one image, but nobody can compare it with an advisory
        f.add("G022", MED, "无法判断版本，没有比较漏洞", file, img, "CLD-35", ln)
        return f
    hits = component_vulnerabilities.summary(Use(vulnerability_records.components()["LiteLLM"], v, img, file, ln), known["data"])
    if any(x.rule == "V005" for x in hits) or version_key(v, order) in [version_key(x, order) for x in known["malicious"]]:
        f.add("G020", CRIT, "这个版本被植入恶意代码。隔离主机并更换全部密钥", file, img, "CLD-35", ln)
    elif hits:
        f.add("G021", hits[0].severity, hits[0].title, file, f"{img}。{hits[0].evidence}", "CLD-35", ln)
    elif known["minimum"] and version_key(v, order) < version_key(known["minimum"], order):
        f.add("G021", HIGH, f"低于自己的版本表要求的 {known['minimum']}", file, img, "CLD-35", ln)
    return f


def in_database(value) -> bool:
    """STORE_MODEL_IN_DB or store_model_in_db: is it on, or a reference that nobody can read here? LiteLLM takes "true" in any case (secret_managers/main.py, str_to_bool)."""
    text = str(value if value is not None else "").strip(" \t\"'").lower()
    return text not in ("", "false", "0") and (not isinstance(value, str) or text == "true" or "$" in text or text.startswith("os.environ/"))


IN_DATABASE = "设置保存在数据库中：数据库中的模型、护栏、MCP Server 和其他设置没有检查"
ALSO_IN_DATABASE = "配置了数据库：其中的 MCP Server 和搜索工具没有检查。关闭 store_model_in_db 时 LiteLLM 也读取它们，在管理界面核对"


def is_litellm(d: dict) -> bool:
    """The configuration of LiteLLM, also of one that only serves MCP or that takes its models from another file."""
    return "model_list" in d or bool(d.keys() & {"mcp_servers", "include"}) and bool(d.keys() & {"general_settings", "litellm_settings"})


def _variable(d: dict, name: str):
    """What the configuration itself puts into the environment of the gateway."""
    e = d.get("environment_variables")
    return e.get(name) if isinstance(e, dict) else None


def _parts(d: dict, place: Place | None) -> tuple[list[tuple[dict, str, str]], list[str], set[str]]:
    """What included() gives, and the names of the files whose settings no check can read. They are tried alone: merged, one of them would hide what is wrong in all the others."""
    parts, missed = included(d, place)
    odd = set()
    for x, its_text, name in parts:
        try:
            _settings(x, its_text, name, [])
        except ODD:
            odd.add(name)
    return parts, missed, odd


def uses_database(docs: list[dict], text: str, place: Place) -> bool:
    """LiteLLM reads MCP servers and search tools from its database in every mode (1.115.1, proxy_server.py, init_mcp_servers_from_db)."""
    for d in filter(is_litellm, docs):
        parts, _, odd = _parts(d, place)
        d = merged(d, [x for x, _, name in parts if name not in odd])
        if (d.get("general_settings") or {}).get("database_url") or _variable(d, "DATABASE_URL"):
            return True
    return any("litellm" in expand(img, host_values(place)) and (env.get("DATABASE_URL") or env.get("DATABASE_HOST")) for d in docs for img, env, *_ in running(d, text, place))


def litellm(d: dict, text: str, file: str, approved: list[str], place: Place | None = None) -> Found:
    """`place`: where the file is, for the files that it includes. A finding about what such a file sets names this file, except for MCP servers."""
    f, (parts, missed, odd) = Found(), _parts(d, place)
    for name in missed:
        f.add("G036", MED, "include 的文件没有读到，没有检查", file, name, "CLD-39", line_of(text, "include"))
    for name in sorted(odd):
        f.add("G036", MED, "include 的文件结构和预期不同，其中的设置没有检查", file, name, "CLD-39", line_of(text, "include"))
    settings = merged(d, [x for x, _, name in parts if name not in odd]).get("general_settings") or {}  # of the running gateway, for the MCP servers of every file
    if place and not place.alone:  # a complete configuration is checked as a file of its own
        parts = [x for x in parts if not (is_litellm(x[0]) and x[2].endswith(YAML))]
    f += _settings(merged(d, [x for x, _, name in parts if name not in odd]), text, file, approved)
    for x, its_text, name in [(d, text, file), *parts]:
        f += mcp_servers(x, its_text, name, settings)
    return f


def _settings(d: dict, text: str, file: str, approved: list[str]) -> Found:
    """Everything in a configuration but its MCP servers."""
    f = Found()
    g, s = d.get("general_settings") or {}, d.get("litellm_settings") or {}
    for m in d.get("model_list") or []:
        p, n = m.get("litellm_params") or {}, str(m.get("model_name"))
        key = str(p.get("api_key") or "")
        ln = line_of(text, n)
        if key and not key.startswith("os.environ/") and not FAKE.search(key):
            f.add("G003", HIGH, "上游密钥写在配置文件中", file, n, "CLD-36", ln)
        if p.get("api_base"):
            upstream(f, str(p["api_base"]), file, n, approved, ln)
        if "*" in n or "*" in str(p.get("model", "")):
            f.add("G004", MED, "通配模型：新模型不经批准就能使用", file, f"{n} → {p.get('model')}", "MDL-12", ln)
        elif str(p.get("model")).startswith("auto_router/"):
            continue  # a rule that selects other aliases of this list, not a model
        elif p.get("model") and not model_pinning.pinned(str(p["model"])) and not CLAUDE_FIXED.search(str(p["model"])):
            f.add("G004", MED, "会漂移的别名：名称中没有日期或版本编号，提供方更换模型时没有通知", file, f"{n} → {p.get('model')}", "MDL-12", ln)
    mk = str(g.get("master_key") or "")
    if not mk:
        f.add("G005", HIGH, "配置文件没有 master_key。确认环境变量中已经设置，否则网关没有鉴权", file, "general_settings.master_key", "CLD-35")
    elif not mk.startswith("os.environ/"):
        f.add("G005", CRIT if WEAK.match(mk) else HIGH, "主密钥写在配置文件中" + ("，而且是示例值" if WEAK.match(mk) else ""), file, "master_key", "CLD-36",
              line_of(text, "master_key"))
    if g.get("store_prompts_in_spend_logs"):
        f.add("G006", HIGH, "把提示词和回答写进费用日志", file, "store_prompts_in_spend_logs: true", "CLD-37", line_of(text, "store_prompts"))
    if not g.get("maximum_spend_logs_retention_period"):
        f.add("G007", LOW, "费用日志没有保留期限，不会自动清理", file, "maximum_spend_logs_retention_period", "CLD-37")
    if not g.get("disable_env_credential_login"):
        f.add("G008", MED, "管理界面可以用主密钥或固定账号登录", file, "disable_env_credential_login 没有设为 true", "CLD-35")
    if in_database(g.get("store_model_in_db")):
        f.add("G019", MED, IN_DATABASE, file, "general_settings.store_model_in_db", "CLD-35", line_of(text, "store_model_in_db"))
    if in_database(_variable(d, "STORE_MODEL_IN_DB")):
        f.add("G019", MED, IN_DATABASE, file, "environment_variables.STORE_MODEL_IN_DB", "CLD-35", line_of(text, "STORE_MODEL_IN_DB"))
    if g.get("allow_client_side_credentials"):
        f.add("G009", HIGH, "调用方可以自带上游地址和密钥，网关变成跳板", file, "allow_client_side_credentials: true", "CLD-39", line_of(text, "allow_client_side"))
    if s.get("user_url_validation") is False:
        f.add("G010", HIGH, "关闭了内网地址检查", file, "user_url_validation: false", "CLD-39", line_of(text, "user_url_validation"))
    cbs = [str(x) for k in ("callbacks", "success_callback", "failure_callback") for x in ([s[k]] if isinstance(s.get(k), str) else s.get(k) or [])]
    cbs = [x for x in dict.fromkeys(cbs) if x not in NO_LOG]
    if cbs and not s.get("turn_off_message_logging"):
        f.add("G011", HIGH, "把完整的提示词和回答发送给外部日志平台", file, "、".join(cbs), "CLD-37", line_of(text, "callback"))
    # litellm 1.115.1: proxy_server.py sets each of litellm_settings on the module; with set_verbose, is_debugging_on() prints the raw request (_logging.py, litellm_logging.py).
    if s.get("set_verbose") is True:
        f.add("G028", HIGH, "调试模式会把完整的请求写进日志", file, "set_verbose: true", "CLD-37", line_of(text, "set_verbose"))
    for e in g.get("pass_through_endpoints") or []:
        f.add("G012", HIGH if not e.get("auth") else MED, "透传接口绕过护栏" + ("，而且没有鉴权" if not e.get("auth") else ""), file,
              f"{e.get('path')} → {bare(e.get('target'))}", "CLD-39", line_of(text, str(e.get("path"))))
    f += guardrails(d, text, file)
    return f


def host_values(place: Place) -> dict[str, str]:
    """The .env beside a Compose file, for the name of an image: running() gives that name in small letters."""
    return {k.lower(): v.lower() for k, v in dotenv(place.path.parent).items()}


def running(d: dict, text: str, place: Place):
    """(image, environment, command, name, line, all variables are in the file, other places of variables that could not be read) for each container of a Compose file or a Kubernetes manifest.
    Only the variables about the database of LiteLLM are looked for in other files."""
    if isinstance(d.get("services"), dict):
        host = host_values(place)
        for name, svc in d["services"].items():
            if isinstance(svc, dict):
                img = str(svc.get("image", "")).lower()
                more, unread = compose_variables(svc, place) if "litellm" in expand(img, host) else ({}, [])
                yield img, environment(svc) | more, words(svc.get("entrypoint"), svc.get("command")), str(name), service_line(text, str(name)), not svc.get("env_file"), "、".join(unread)
    elif d.get("apiVersion") or d.get("kind"):
        name = str((d.get("metadata") or {}).get("name"))
        for c in [c for p in pods_of(d)[0] for c in p.spec.get("containers") or []]:
            img = str(c.get("image", "")).lower()
            more, unread = kube_variables(c, place) if "litellm" in img else ({}, [])
            yield img, kube_env(c) | more, words(c.get("command"), c.get("args")), f"{name}/{c.get('name')}", line_of(text, f"name: {name}"), not c.get("envFrom"), "、".join(unread)


# A file that cannot be parsed matters here only when it looks like one of these
LOOKS = re.compile(r"(?m)^[ \t]*[\"']?(model_list|general_settings|litellm_settings|mcp_servers)[\"']?\s*:|^\s*kind:\s*WasmPlugin|image:.*(litellm|one-api|new-api|portkeyai/gateway|higress|agentgateway|mcp-context-forge|mcpgateway/mcpgateway)")
GATEWAYS = ("LiteLLM", "One API", "New API", "Higress", "Portkey", "agentgateway", "ContextForge")  # the versions of these are compared
GATEWAY_IMAGE = re.compile(r"litellm|one-api|new-api|portkeyai/gateway")


def image(img: str, env: dict[str, str], file: str, name: str, ln: int, cmd: str = "", complete: bool = True, known: dict | None = None, unread: str = "") -> Found:
    f = Found()
    if "portkeyai/gateway" in img:
        # @portkey-ai/gateway 1.15.2, build/start-server.js: the console and /log/stream have no authentication and are on
        # unless --headless or one of these two variables is given; the image starts it without any of them.
        if complete and "--headless" not in cmd and "production" not in (env.get("NODE_ENV"), env.get("ENVIRONMENT")):
            f.add("G029", HIGH, "日志控制台没有鉴权：能连到端口的人都能看到请求和回答", file, f"{name}: 没有 --headless，也没有 NODE_ENV=production", "CLD-37", ln)
        # The same file: without this variable, a caller can send requests to localhost and host.docker.internal with x-portkey-custom-host.
        if complete and not env.get("TRUSTED_CUSTOM_HOSTS"):
            f.add("G033", MED, "调用方可以让网关请求它自己的主机", file, f"{name}: 没有设置 TRUSTED_CUSTOM_HOSTS", "CLD-39", ln)
    if "litellm" in img:
        f += litellm_version(img, file, ln, known or known_versions())
        if in_database(expand(env.get("STORE_MODEL_IN_DB", ""), {})):
            f.add("G019", MED, IN_DATABASE, file, f"{name}: STORE_MODEL_IN_DB", "CLD-35", ln)
        elif unread and "STORE_MODEL_IN_DB" not in env:
            f.add("G019", MED, "无法判断设置是否保存在数据库中：有的变量没有读到", file, f"{name}: {unread}。直接写明 STORE_MODEL_IN_DB 的值", "CLD-35", ln)
        # litellm 1.115.1: _logging.py, proxy_cli.py (--detailed_debug, DETAILED_DEBUG); debug prints the raw request
        if debug := [x for x, on in (("LITELLM_LOG", env.get("LITELLM_LOG", "").upper() == "DEBUG"), ("DETAILED_DEBUG", env.get("DETAILED_DEBUG", "").lower() in ("true", "1")), ("--detailed_debug", "--detailed_debug" in cmd)) if on]:
            f.add("G028", HIGH, "调试模式会把完整的请求写进日志", file, f"{name}: {'、'.join(debug)}", "CLD-37", ln)
        if complete and not env.get("LITELLM_SALT_KEY"):
            f.add("G023", MED, "没有设置 LITELLM_SALT_KEY：数据库中的上游密钥用主密钥加密", file, name, "CLD-36", ln)
        for k in ("NO_DOCS", "NO_OPENAPI"):
            if complete and str(env.get(k, "")).lower() != "true":
                f.add("G024", LOW, "接口文档对外公开", file, f"{name}: {k} 不是 True", "CLD-39", ln)
    if re.search(r"(one|new)-api", img):
        if "one-api" in img:
            f.add("G025", HIGH, "One API 首次启动会创建 root/123456。确认已经修改，并且没有暴露过", file, img, "CLD-35", ln)
        else:
            f.add("G025", MED, "New API 的初始化接口没有鉴权：先完成初始化，再开放网络。旧版的默认账号是 root/123456，确认已经修改", file, img, "CLD-35", ln)
        if complete and not env.get("SESSION_SECRET") or WEAK.match(env.get("SESSION_SECRET", "")):
            f.add("G026", HIGH, "SESSION_SECRET 没有设置或是示例值", file, name, "CLD-35", ln)
        for k in ("DEBUG", "ERROR_LOG_ENABLED"):
            if str(env.get(k, "")).lower() == "true":
                f.add("G006", HIGH if k == "DEBUG" else MED, "调试日志会记录请求内容", file, k, "CLD-37", ln)
    for k, v in env.items():
        if re.search(r"(?i)key|secret|password|token|dsn|conn", k) and (WEAK.match(v) or re.search(r":(123456|password|postgres|root)@", v)):
            f.add("G027", HIGH, "使用示例口令", file, f"{name}: {k}", "CLD-35", ln)
    return f


def _documents(docs: list[dict], text: str, rel: str, approved: list[str], known: dict, place: Place) -> tuple[Found, int, list, set[str]]:
    """The findings of one file, how many configurations it has, its Higress plugins, which are read together with those of other files, and the images whose version was compared."""
    f, n, plugins, seen, lower = Found(), 0, [], set(), host_values(place)
    for d in docs:
        if is_litellm(d):
            f += litellm(d, text, rel, approved, place)
            n += 1
        elif is_agentgateway(d):
            f += agentgateway(d, text, rel)
            n += 1
        if d.get("kind") == "WasmPlugin":
            plugins.append((d, rel, text))
        for img, env, cmd, name, ln, complete, unread in running(d, text, place):
            if GATEWAY_IMAGE.search(full := expand(img, lower) if "services" in d else img):
                seen.add(img)
                img = full
                f += image(img, env, rel, name, ln, cmd, complete, known, unread)
                n += 1
    return f, n, plugins, seen


def check(path: Path, approved: list[str], versions: Path = VERSIONS) -> tuple[Found, list[str]]:
    f, n, plugins, used, configured, images, database, known = Found(), 0, [], [], set(), set(), False, known_versions(versions)
    root = path if path.is_dir() else path.parent
    for p in files(path, "*.yml", "*.yaml"):
        text, rel = read(p), str(p.relative_to(root))
        try:
            docs = manifests(yaml_docs(text))
        except yaml.YAMLError:
            if LOOKS.search(text):
                f.add("G036", MED, "看起来是网关配置，但不能解析，没有检查", rel, "修正 YAML 语法；模板先渲染再检查", "CLD-39")
                n += 1
            continue
        try:
            place = Place(p, root, path.is_file())
            found, count, more, seen = _documents(docs, text, rel, approved, known, place)
            configured |= {name for name, its in (("agentgateway", is_agentgateway), ("LiteLLM", is_litellm)) if any(map(its, docs))}
            database = database or uses_database(docs, text, place)
        except ODD:  # one such file must not hide what is wrong in the others
            found, count, more, seen = Found(), 0, [], set()
            if LOOKS.search(text):
                f.add("G036", MED, "结构和预期不同，没有检查", rel, "对照网关、Compose 或 Kubernetes 的格式修正", "CLD-39")
                count = 1
        f += found
        n += count
        plugins += more
        used += [u for u in read_yaml(text, rel, p.parent) if u.component and u.component.name in GATEWAYS and not (u.component.name == "LiteLLM" and u.raw.lower() in seen)]
        images |= seen
    notes, data = known["notes"] + [ALSO_IN_DATABASE] * database, known["data"]
    if used or any("litellm" in i for i in images):
        notes += filter(None, [component_vulnerabilities.old(data)])
    for u in dict.fromkeys(used):
        name = u.component.name
        n += u.raw.lower() not in images  # the others were counted with their settings
        if name == "LiteLLM":  # an image that no container above has: Helm values, an init container
            f += litellm_version(f"litellm:{u.version or ''}", u.file, u.line, known)
        elif u.version:
            f += component_vulnerabilities.summary(u, data)
        else:
            f.add("G022", MED, f"无法判断 {name} 的版本，没有比较漏洞", u.file, u.raw, "CLD-35", u.line)
    if only := sorted(component_vulnerabilities.names_of([u for u in used if u.raw.lower() not in images]) - configured - {"Higress"}):
        notes.append(f"{'、'.join(only)}：只比较了版本，没有检查它的设置")
    found, more = higress(plugins, approved)
    f += found
    n += len(plugins)
    if not n and not f:
        raise ValueError("没有找到 LiteLLM、One API、New API、Higress、Portkey、agentgateway 或 ContextForge 的配置")
    return f, [*notes, f"检查了 {n} 处网关配置。网络暴露和容器权限用 configuration-checks deployment 检查", *more]


# ---------- live test ----------

def probe(url: str, token: str = "", model: str = "") -> tuple[Found, list[str]]:
    """For a gateway you run yourself. Sends at most five small requests. It never tries passwords."""
    import httpx2
    f, notes, base = Found(), [], url.rstrip("/")
    call = lambda method, path, **k: httpx2.request(method, base + path, timeout=30, **k)
    body = {"model": model or "adss-no-such-model", "messages": [{"role": "user", "content": "ping"}], "max_tokens": 1}
    models = base + ("/models" if base.endswith("/v1") else "/v1/models")
    path = "" if base.endswith("/v1") else "/v1"
    r = httpx2.get(models, timeout=30)
    if r.status_code == 200:
        f.add("G030", HIGH, "不带凭证就能列出模型", url, f"GET {path}/models → 200", "CLD-35")
    r = call("POST", f"{path}/chat/completions", json=body, headers={"Authorization": "Bearer adss-invalid"})
    if r.status_code not in (401, 403):
        f.add("G031", CRIT if r.status_code == 200 else HIGH, "无效凭证没有被拒绝", url, f"POST {path}/chat/completions → {r.status_code}", "CLD-35")
    for doc in ("/openapi.json", "/docs"):
        if httpx2.get(re.sub(r"/v1$", "", base) + doc, timeout=30).status_code == 200:
            f.add("G024", LOW, "接口文档对外公开", url, doc, "CLD-39")
    if token and model and re.search(r"//(localhost|127\.0\.0\.1)", base):
        hit = threading.Event()
        s = socket.create_server(("127.0.0.1", 0))
        s.settimeout(8)

        def wait():
            try:
                c, _ = s.accept()
                hit.set()
                c.close()
            except OSError:
                pass
        t = threading.Thread(target=wait, daemon=True)
        t.start()
        own = f"http://127.0.0.1:{s.getsockname()[1]}"
        try:
            call("POST", f"{path}/chat/completions", json={**body, "api_base": own, "base_url": own}, headers={"Authorization": f"Bearer {token}"})
        except httpx2.HTTPError:
            pass
        t.join(1)
        s.close()
        if hit.is_set():
            f.add("G032", CRIT, "调用方可以指定上游地址：密钥和内容会被发到任意主机", url, "请求中的 api_base 生效", "CLD-39")
    else:
        notes.append("没有测试上游地址覆盖：需要本机网关、--token-env 和 --model")
    return f, notes


def arguments(p) -> None:
    import os
    p.add_argument("path", type=Path, nargs="?")
    p.add_argument("--probe", metavar="URL", help="测试你自己管理的网关")
    p.add_argument("--content", action="store_true", help="和 --probe 一起使用：再测试上游是否改写命令、截断输入、加入隐藏提示或破坏流式回答（通常 4 至 6 个请求，约 5000 个输入 Token）")
    p.add_argument("--token-env", help="保存有效令牌的环境变量名")
    p.add_argument("--model")
    p.add_argument("--approve-upstream", action="append", default=[], metavar="域名")
    p.add_argument("--versions", type=Path, metavar="文件", help="自己的漏洞版本表，补充自带的表")
    p.add_argument("--format", choices=["text", "json"], default="text")

    def run(a) -> int:
        if bool(a.path) == bool(a.probe):
            raise ValueError("在配置路径和 --probe 中选择一个")
        token = os.environ.get(a.token_env or "", "")
        if a.content and not (a.probe and token and a.model):
            raise ValueError("--content 需要 --probe、--token-env（变量不能为空）和 --model")
        f, notes = check(a.path, a.approve_upstream, a.versions or VERSIONS) if a.path else probe(a.probe, token, a.model or "")
        if a.content:
            found, more = relay_content.probe(a.probe, token, a.model)
            f, notes = f + found, notes + more
        return conclude(f, "gwaudit", str(a.path or a.probe), a.format, notes)
    p.set_defaults(fn=run)

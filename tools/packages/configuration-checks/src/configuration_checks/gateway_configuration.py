"""K29 check of a self-hosted model gateway: LiteLLM, One API, New API, Higress, Portkey and agentgateway configuration, and a live test that fits any OpenAI-compatible gateway."""
from __future__ import annotations

import re
import socket
import threading
from datetime import date
from pathlib import Path

import yaml

from inspection_runtime import config_files
from inspection_runtime.finding_output import CRIT, HIGH, LOW, MED, Found, conclude, files, line_of, read, service_line, yaml_docs
from inspection_runtime.state_store import today
from security_policies import model_pinning
from . import component_vulnerabilities, relay_content, vulnerability_records
from .agentgateway_configuration import agentgateway, is_agentgateway
from .component_versions import read_yaml
from .compose_environment import environment, words
from .deployment_boundary import ODD, kube_env, manifests, pod_of
from .guardrail_settings import guardrails
from .higress_configuration import higress
from .model_upstreams import FAKE, bare, upstream

VERSIONS = Path(__file__).parent / "resources/gateway_versions.yaml"  # malicious and vulnerable releases, with the day of the last look at the advisories
WEAK = re.compile(r"^(sk-1234|sk-test|123456|password|admin|root|changeme|random_string|secret|test)\w{0,4}$", re.I)
# From 4.6 on, a Claude ID without a date is one fixed snapshot (platform.claude.com/docs/en/about-claude/models/model-ids-and-versions, 2026-12).
CLAUDE_FIXED = re.compile(r"claude-[a-z]+-(4-[6-9]|[5-9]|[1-9]\d)(-\d{1,2})?(-v1(:0)?)?$")
# Callbacks of litellm 1.115.1 that send no prompt to a log: numbers only, or a change of the tool call (integrations/).
NO_LOG = {"prometheus", "websearch_interception", "code_interpreter_interception"}


def _version(text: str) -> tuple | None:
    m = re.search(r"(?<![\d.])v?(\d+)\.(\d+)\.(\d+)", text)
    return tuple(map(int, m.groups())) if m else None


@config_files.named
def load_versions(path: Path = VERSIONS) -> dict:
    """{as_of, note, malicious, minimum}. An entry that cannot be read is an error: with an empty table every version would pass."""
    d = config_files.mapping(path)
    if type(d["as_of"]) is not date:
        raise ValueError(f"as_of 不是日期：{d['as_of']}")
    if type(d["stale_after_days"]) is not int or d["stale_after_days"] < 1:
        raise ValueError("stale_after_days 要是大于 0 的整数")
    if not isinstance(d["litellm"], dict):
        raise ValueError("litellm 要有 malicious 和 minimum")
    exact = {str(x): _version(str(x)) for x in [*d["litellm"]["malicious"], d["litellm"]["minimum"]]}
    if bad := [x for x, v in exact.items() if not v]:
        raise ValueError(f"不是版本号：{'、'.join(bad)}")
    age = (today() - d["as_of"]).days
    note = f"漏洞版本表截至 {d['as_of']}" + (f"，已经 {age} 天没有更新，之后公布的漏洞没有检查。对照 {d.get('source', '项目的安全公告')} 更新，或用 --versions 指定新的表" if age > d["stale_after_days"] else "")
    return {"note": note, "malicious": {exact[str(x)] for x in d["litellm"]["malicious"]}, "minimum": exact[str(d["litellm"]["minimum"])]}


def litellm(d: dict, text: str, file: str, approved: list[str]) -> Found:
    f, g, s = Found(), d.get("general_settings") or {}, d.get("litellm_settings") or {}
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


def running(d: dict, text: str):
    """(image, environment, command, name, line, all variables are in the file) for each container of a Compose file or a Kubernetes manifest."""
    if isinstance(d.get("services"), dict):
        for name, svc in d["services"].items():
            if isinstance(svc, dict):
                yield str(svc.get("image", "")).lower(), environment(svc), words(svc.get("entrypoint"), svc.get("command")), str(name), service_line(text, str(name)), not svc.get("env_file")
    elif d.get("apiVersion") or d.get("kind"):
        name = str((d.get("metadata") or {}).get("name"))
        for c in pod_of(d)[0].get("containers") or []:
            yield str(c.get("image", "")).lower(), kube_env(c), words(c.get("command"), c.get("args")), f"{name}/{c.get('name')}", line_of(text, f"name: {name}"), not c.get("envFrom")


# A file that cannot be parsed matters here only when it looks like one of these
LOOKS = re.compile(r"(?m)^[ \t]*[\"']?(model_list|general_settings|litellm_settings)[\"']?\s*:|^\s*kind:\s*WasmPlugin|image:.*(litellm|one-api|new-api|portkeyai/gateway|higress)")
GATEWAY_IMAGE = re.compile(r"litellm|one-api|new-api|portkeyai/gateway")


def image(img: str, env: dict[str, str], file: str, name: str, ln: int, cmd: str = "", complete: bool = True, known: dict | None = None) -> Found:
    f, known = Found(), known or load_versions()
    if "portkeyai/gateway" in img:
        # @portkey-ai/gateway 1.15.2, build/start-server.js: the console and /log/stream have no authentication and are on
        # unless --headless or one of these two variables is given; the image starts it without any of them.
        if complete and "--headless" not in cmd and "production" not in (env.get("NODE_ENV"), env.get("ENVIRONMENT")):
            f.add("G029", HIGH, "日志控制台没有鉴权：能连到端口的人都能看到请求和回答", file, f"{name}: 没有 --headless，也没有 NODE_ENV=production", "CLD-37", ln)
        # The same file: without this variable, a caller can send requests to localhost and host.docker.internal with x-portkey-custom-host.
        if complete and not env.get("TRUSTED_CUSTOM_HOSTS"):
            f.add("G033", MED, "调用方可以让网关请求它自己的主机", file, f"{name}: 没有设置 TRUSTED_CUSTOM_HOSTS", "CLD-39", ln)
    if "litellm" in img:
        v = _version(img.rsplit("/", 1)[-1])
        if v in known["malicious"]:
            f.add("G020", CRIT, "这个版本被植入恶意代码。隔离主机并更换全部密钥", file, img, "CLD-35", ln)
        elif v and v < known["minimum"]:
            f.add("G021", HIGH, f"低于 {'.'.join(map(str, known['minimum']))}，有公开漏洞", file, img, "CLD-35", ln)
        elif not v and "@sha256:" not in img:
            f.add("G022", MED, "无法判断版本", file, img, "CLD-35", ln)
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


def _documents(docs: list[dict], text: str, rel: str, approved: list[str], known: dict) -> tuple[Found, int, list]:
    """The findings of one file, how many configurations it has, and its Higress plugins, which are read together with those of other files."""
    f, n, plugins = Found(), 0, []
    for d in docs:
        if "model_list" in d:
            f += litellm(d, text, rel, approved)
            n += 1
        elif is_agentgateway(d):
            f += agentgateway(d, text, rel)
            n += 1
        if d.get("kind") == "WasmPlugin":
            plugins.append((d, rel, text))
        for img, env, cmd, name, ln, complete in running(d, text):
            if GATEWAY_IMAGE.search(img):
                f += image(img, env, rel, name, ln, cmd, complete, known)
                n += 1
    return f, n, plugins


def check(path: Path, approved: list[str], versions: Path = VERSIONS) -> tuple[Found, list[str]]:
    f, n, plugins, others, known = Found(), 0, [], [], load_versions(versions)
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
            found, count, more = _documents(docs, text, rel, approved, known)
        except ODD:  # one such file must not hide what is wrong in the others
            found, count, more = Found(), 0, []
            if LOOKS.search(text):
                f.add("G036", MED, "结构和预期不同，没有检查", rel, "对照网关、Compose 或 Kubernetes 的格式修正", "CLD-39")
                count = 1
        f += found
        n += count
        plugins += more
        # LiteLLM has its own table above; the versions of the others come from the vulnerability data
        others += [u for u in read_yaml(text, rel, p.parent) if u.component and u.component.name in ("One API", "New API", "Higress")]
    notes = [known["note"]]
    if others:
        data = vulnerability_records.load()
        notes += filter(None, [component_vulnerabilities.old(data)])
        for u in dict.fromkeys(others):
            n += u.component.name == "Higress"
            if u.version:
                f += component_vulnerabilities.summary(u, data)
            else:
                f.add("G022", MED, f"无法判断 {u.component.name} 的版本", u.file, u.raw, "CLD-35", u.line)
    found, more = higress(plugins, approved)
    f += found
    n += len(plugins)
    if not n:
        raise ValueError("没有找到 LiteLLM、One API、New API、Higress、Portkey 或 agentgateway 的配置")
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
    p.add_argument("--versions", type=Path, metavar="文件", help="漏洞版本表；默认用工具自带的")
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

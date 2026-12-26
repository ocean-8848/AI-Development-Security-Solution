"""K26 deployment boundary of an AI application: Dockerfile, Compose and Kubernetes manifests, and declared against observed behaviour."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from . import aivuln
from .checks import CRIT, HIGH, LOW, MED, Found, command, files, line_of, read, service_line, yaml_docs
from .secretstore import _PLACEHOLDER as PLACEHOLDER
from .secretstore import scan_lines
from .store import Audit
from .textrules import host_matches

KEYLIKE = r"(?i)(secret|token|password|api_?key|master_key|salt)"
# Names that contain such a word and hold a setting, a path or a name. The etcd variables are an identifier of the cluster and the kind of token.
NOT_SECRET = re.compile(r"(?i)tokens|tokenizer|tiktoken|_(file|path|dir|url|uri|name|id|users?|enabled|required|algorithm|expir\w*|ttl|length|limit|encoding\w*)$|^ETCD_(AUTH|INITIAL_CLUSTER)_TOKEN$")
SETTING = re.compile(r"(?i)(true|false|yes|no|on|off|none|null|/\S*|\d{1,3})")


SAMPLE = re.compile(PLACEHOLDER.pattern + r"|xxx|replace_?with|for-?build")


def is_secret(name: str, value: str) -> bool:
    """A literal value, at least 4 characters, in a variable that holds a secret."""
    return bool(re.search(KEYLIKE, name)) and not NOT_SECRET.search(name) and len(value) >= 4 and not value.startswith("$") and not SETTING.fullmatch(value) \
        and not (value.isdigit() and re.search(r"(?i)token", name))

# Services of an AI stack that have no authentication by default, or whose admin API must not be public.
AI_SERVICES = [(re.compile(p), n, port) for p, n, port in (
    (r"ollama/ollama", "Ollama", 11434), (r"vllm", "vLLM", 8000), (r"rayproject/ray", "Ray", 8265), (r"text-generation-inference|\btgi\b", "TGI", 80),
    (r"sglang", "SGLang", 30000),
    (r"litellm", "LiteLLM", 4000), (r"one-api", "One API", 3000), (r"new-api", "New API", 3000),
    (r"langgenius/dify-(api|web|sandbox|plugin-daemon)|ssrf_proxy", "Dify", 5001), (r"n8nio/n8n|n8n-io", "n8n", 5678),
    (r"flowise", "Flowise", 3000), (r"langflow", "Langflow", 7860), (r"open-webui", "Open WebUI", 8080), (r"comfyui", "ComfyUI", 8188),
    (r"qdrant", "Qdrant", 6333), (r"chroma", "Chroma", 8000),
    (r"milvus", "Milvus", 19530), (r"(^|/)weaviate([:@]|$)", "Weaviate", 8080), (r"jupyter", "Jupyter", 8888), (r"mlflow", "MLflow", 5000),
    (r"openclaw", "OpenClaw", 18789), (r"mcp-context-forge|mcpgateway/mcpgateway", "ContextForge", 4444), (r"portkeyai/gateway", "Portkey", 8787), (r"agentgateway/agentgateway", "agentgateway", 3000))]

# Settings that switch authentication off: (image, name for people, variable, True when the value means "off").
# Each was read in the software or its documents, 2026-12.
_yes, _no = (lambda v: v in ("true", "1", "yes", "on")), (lambda v: v in ("false", "0", "no", "off"))
AUTH_OFF = [(re.compile(p), *x) for p, *x in (
    (r"open-webui", "Open WebUI", "WEBUI_AUTH", _no),                                       # open-webui 0.14.3, env.py
    (r"weaviate", "Weaviate", "AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED", _yes),             # docs.weaviate.io/deploy/configuration/env-vars
    (r"langflow", "Langflow", "LANGFLOW_AUTO_LOGIN", _yes),                                 # lfx 1.14.1, services/settings/auth.py: "This bypasses authentication"
    (r"arizephoenix/phoenix", "Phoenix", "PHOENIX_ENABLE_AUTH", _no),                       # arize-phoenix 23.3.0, config.py auth_enabled_for_host
    (r"mcp-context-forge|mcpgateway/mcpgateway", "ContextForge", "AUTH_REQUIRED", _no),     # mcp-contextforge-gateway 1.1.4, config.py
    (r"mcp-context-forge|mcpgateway/mcpgateway", "ContextForge", "MCP_REQUIRE_AUTH", _no),  # the same file: MCP endpoints allow unauthenticated access
    (r"", "MCP Inspector", "DANGEROUSLY_OMIT_AUTH", _yes))]                                 # @modelcontextprotocol/inspector 2.21.0, clients/web
# Jupyter: "Setting to an empty string disables authentication altogether" (jupyter-server 2.21.3, auth/identity.py).
JUPYTER_OPEN = re.compile(r"--(?:NotebookApp|ServerApp|IdentityProvider)\.token(?:=|\s+)(?:''|\"\"|\\\"\\\")?(?=[\s\"',\]]|$)")
JUPYTER_PASSWORD = re.compile(r"(?:password|hashed_password)(?:=|\s+)['\"]?[^\s'\"]")
# Services that accept everybody until a key is configured: (image, name, variable, flag, the command must contain this).
AUTH_MISSING = [(re.compile(p), n, var, flag, re.compile(cmd)) for p, n, var, flag, cmd in (
    (r"(^|/)qdrant/qdrant", "Qdrant", "QDRANT__SERVICE__API_KEY", "", r""),                  # qdrant.tech/documentation/guides/security
    (r"semitechnologies/weaviate", "Weaviate", "AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED", "", r""),   # the default is true, same page as above
    (r"vllm/vllm-openai", "vLLM", "VLLM_API_KEY", "--api-key", r""),                        # vllm 0.36.0, docs/usage/security.md
    (r"", "vLLM", "VLLM_API_KEY", "--api-key", r"\bvllm serve\b|vllm\.entrypoints\.openai\.api_server"),
    (r"", "SGLang", "", "--api-key", r"sglang\.launch_server|\bsglang serve\b"),            # sglang 1.0.1, srt/arg_groups/fields/serving.py
    (r"", "MLflow", "", "--app-name", r"\bmlflow (server|ui)\b"))]                          # mlflow 3.19.0, server/auth: basic-auth is an app that has to be named
# Passwords that the software itself ships with: (image, name, variable, value).
SHIPPED = [(re.compile(p), n, var, value) for p, n, var, value in (
    (r"langflow", "Langflow", "LANGFLOW_SUPERUSER_PASSWORD", "langflow"),                   # lfx 1.14.1, LEGACY_DEFAULT_SUPERUSER_PASSWORD
    (r"arizephoenix/phoenix", "Phoenix", "PHOENIX_DEFAULT_ADMIN_INITIAL_PASSWORD", "admin"),   # arize-phoenix 23.3.0, auth.py DEFAULT_ADMIN_PASSWORD
    *((r"mcp-context-forge|mcpgateway/mcpgateway", "ContextForge", v, "changeme")           # mcp-contextforge-gateway 1.1.4, config.py
      for v in ("BASIC_AUTH_PASSWORD", "PLATFORM_ADMIN_PASSWORD", "DEFAULT_USER_PASSWORD")))]
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "NET_ADMIN", "DAC_READ_SEARCH", "BPF"}
HOST_PATHS = re.compile(r"^(/|/etc|/root|/home|/var/run|/var/lib/(docker|kubelet)|/proc|/sys|~|\$HOME|\$\{HOME\})/?$|docker\.sock|containerd\.sock|crio\.sock|/\.ssh|/\.aws|/\.kube|/\.claude|/\.codex")


def ai_service(image: str, name: str = "") -> tuple[str, int] | None:
    for rx, n, port in AI_SERVICES:
        if rx.search(image.lower()):
            return n, port
    return ("MCP Server", 0) if re.search(r"(^|[-_/])mcp([-_:/]|$)", f"{image} {name}".lower()) else None


def _image(f: Found, image: str, file: str, where: str, line: int = 1) -> None:
    if not image or "@sha256:" in image:
        return
    tag = image.rsplit("/", 1)[-1].partition(":")[2]
    if tag in ("", "latest", "main", "nightly", "dev", "edge") and not re.search(r"\$|__\w+__", image):       # a variable or a placeholder is not known here
        f.add("B001", MED, "镜像没有锁定版本", file, f"{where}: {image}", "CLD-13", line)


def dockerfile(text: str, file: str) -> Found:
    f = Found()
    user, stages, env = "", {}, {}                           # stages: name → its user, which the next stage inherits
    for n, raw in enumerate(aivuln.joined_lines(text), 1):
        word, _, rest = raw.strip().partition(" ")
        word, rest = word.upper(), rest.strip()
        if word == "FROM":
            parts = [aivuln.expand(p, env) for p in rest.split() if not p.startswith("--")]
            base = parts[0].lower() if parts else ""
            user = stages.get(base, "")
            if base and base not in stages and base != "scratch":
                _image(f, parts[0], file, "FROM", n)
            if len(parts) == 3:
                stages[parts[2].lower()] = user
                name = parts[2].lower()
            else:
                name = ""
        elif word == "USER":
            user = rest
            if stages and name:
                stages[name] = user
        elif word in ("ENV", "ARG"):
            env |= {k: aivuln.expand(v.strip("\"'"), env) for k, v in re.findall(r"(\w+)=(\"[^\"]*\"|'[^']*'|\S+)", rest)}
            pairs = re.findall(r"(\w+)=(?:\"([^\"]*)\"|'([^']*)'|(\S+))", rest) or re.findall(r"^(\w+)\s+(\S+)()()$", rest)
            for name in [k for k, *v in pairs if len(max(v)) >= 8 and is_secret(k, max(v)) and not SAMPLE.search(max(v))]:
                f.add("B002", HIGH, "镜像层中有密钥", file, name, "CLD-02", n)
        elif word == "RUN" and re.search(r"(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba|z)?sh", rest):
            f.add("B003", MED, "构建时下载脚本并直接执行", file, "、".join(re.findall(r"https?://(?:[^/\s@]*@)?([^\s\"'|?#]+)", rest)), "SCM-06", n)
        elif word in ("COPY", "ADD") and re.search(r"(^|\s|/)\.env(\s|$)|\.aws|\.ssh|\.claude|\.codex|\.git(\s|/|$)", what := re.sub(r"--[\w-]+(=\S+)?\s+", "", rest)):
            f.add("B004", HIGH, "把凭证、Agent 配置或 Git 历史复制进镜像", file, what, "CLD-02", n)
        elif word in ("CMD", "ENTRYPOINT") and re.search(r"trust[-_]remote[-_]code", rest):
            f.add("B005", HIGH, "加载模型时执行远程代码", file, "trust_remote_code", "MDL-04", n)
        if word in ("CMD", "ENTRYPOINT", "RUN") and JUPYTER_OPEN.search(rest) and not JUPYTER_PASSWORD.search(rest):
            f.add("B025", HIGH, "Jupyter 关闭了鉴权", file, "token 为空", "CLD-09", n)
    if user.split(":")[0] in ("", "root", "0"):
        f.add("B006", MED, "容器以 root 运行" if user else "没有指定非 root 用户，通常以 root 运行", file, user or "没有 USER", "CLD-11")
    return f


def _env(svc: dict) -> dict[str, str]:
    e = svc.get("environment") or {}
    return {str(k): "" if v is None else str(v) for k, v in (e.items() if isinstance(e, dict) else (x.partition("=")[::2] for x in map(str, e)))}


def words(*parts) -> str:
    """A command as one line. It can be text or a list."""
    return " ".join(" ".join(map(str, p)) if isinstance(p, list) else str(p) for p in parts if p)


def authentication(add, image: str, env: dict[str, str], cmd: str, complete: bool = True, mounts: str = "") -> set[str]:
    """Is authentication on? Returns the variables it reported. `complete`: no variable comes from a place that is not in the file."""
    image, seen, off = image.lower(), set(), set()
    env = {k: aivuln.expand(v, {}).strip().strip("\"'") for k, v in env.items()}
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


def _hardening(read_only: bool, dropped: list) -> str:
    return "、".join(x for x, ok in (("没有只读根文件系统", read_only), ("没有丢弃全部能力", "ALL" in {str(c).upper() for c in dropped})) if not ok)


def compose(text: str, file: str) -> Found:
    f = Found()
    data = next(iter(yaml_docs(text)), {})
    nets = {n for n, c in (data.get("networks") or {}).items() if isinstance(c, dict) and c.get("internal")}
    for name, svc in (data.get("services") or {}).items():
        if not isinstance(svc, dict):
            continue
        image = str(svc.get("image", ""))
        ln = service_line(text, str(name))
        add = lambda r, s, t, ev, c: f.add(r, s, t, file, f"{name}: {ev}", c, ln)
        if not svc.get("build"):                             # with build, this is only the name of the result
            _image(f, image, file, name, ln)
        if svc.get("privileged"):
            add("B010", CRIT, "特权容器", "privileged: true", "CLD-11")
        for k in ("network_mode", "pid", "ipc"):
            if svc.get(k) == "host":
                add("B011", HIGH, "共用主机命名空间", f"{k}: host", "CLD-11")
        whole = bool(image or svc.get("build"))              # otherwise this file only changes a service of another file
        if whole and not svc.get("privileged") and (gap := _hardening(svc.get("read_only") is True, svc.get("cap_drop") or [])):
            add("B024", LOW, "容器没有收紧到最小权限", gap, "CLD-11")
        if caps := DANGEROUS_CAPS & {str(c).upper().removeprefix("CAP_") for c in svc.get("cap_add") or []}:
            add("B012", HIGH, "高危能力", "、".join(sorted(caps)), "CLD-11")
        for v in svc.get("volumes") or []:
            src = str(v.get("source", "") if isinstance(v, dict) else str(v).split(":")[0])
            if HOST_PATHS.search(src):
                add("B013", CRIT if "sock" in src or src == "/" else HIGH, "挂载主机敏感路径", src, "CLD-11")
        ai = ai_service(image, name)
        for port in svc.get("ports") or []:
            spec = f"{port.get('host_ip', '')}:{port.get('published', '')}:{port.get('target', '')}" if isinstance(port, dict) else str(port)
            if ai and not re.match(r"(127\.0\.0\.1|localhost|\[::1\]):", spec):
                add("B014", HIGH, f"{ai[0]} 的端口对所有网卡开放", spec, "CLD-09")
        cmd = words(svc.get("entrypoint"), svc.get("command"))
        done = authentication(add, image, _env(svc), cmd, not svc.get("env_file") and not svc.get("extends"), str(svc.get("volumes")) + str(svc.get("configs")))
        for k, v in _env(svc).items():
            if k in done:
                continue
            if is_secret(k, v):
                add("B015", HIGH, "部署文件中有明文密钥或默认口令", k, "CLD-02")
            elif m := re.search(r"\$\{\w+:-([^}]{4,})\}", v):
                if is_secret(k, m[1]):
                    add("B016", HIGH, "密钥带公开的默认值：没有配置时就用默认值", f"{k}（默认值 {len(m[1])} 个字符）", "CLD-34")
        if ai and whole and not ({*(svc.get("networks") or [])} & nets) and svc.get("network_mode") != "none":
            add("B017", MED, "没有接入 internal 网络，容器可以访问任意外部地址", f"networks: {list(svc.get('networks') or ['default'])}", "CLD-10")
        if re.search(r"trust[-_]remote[-_]code|OLLAMA_ORIGINS=\*", f"{svc.get('command', '')} {' '.join(f'{k}={v}' for k, v in _env(svc).items())}"):
            add("B005", HIGH, "加载远程代码或放开跨域来源", "trust_remote_code 或 OLLAMA_ORIGINS=*", "MDL-04")
    return f


def _selects(selector: dict | None, labels: dict) -> bool:
    return all(labels.get(k) == v for k, v in ((selector or {}).get("matchLabels") or {}).items()) and not (selector or {}).get("matchExpressions")


def _name(d: dict) -> str:
    return (d.get("metadata") or {}).get("name", "?")


def _namespace(d: dict) -> str:
    return (d.get("metadata") or {}).get("namespace", "default")


def _serves(service: dict, ns: str, labels: dict) -> bool:
    """The Service selects a pod with these labels."""
    selector = (service.get("spec") or {}).get("selector")
    return bool(selector) and _namespace(service) == ns and all(labels.get(k) == v for k, v in selector.items())


def _routes_to(ingress: dict, ns: str, service_names: set[str]) -> bool:
    spec = ingress.get("spec") or {}
    backends = [spec.get("defaultBackend")]
    for rule in spec.get("rules") or []:
        backends += [p.get("backend") for p in (rule.get("http") or {}).get("paths") or []]
    return _namespace(ingress) == ns and any(((b or {}).get("service") or {}).get("name") in service_names for b in backends)


def _public(services: list[tuple[dict, str]], ns: str, labels: dict):
    """(how, object, file) for each Service or Ingress that opens a pod with these labels to other networks."""
    behind = {_name(s) for s, _ in services if s["kind"] == "Service" and _serves(s, ns, labels)}
    for s, file in services:
        spec = s.get("spec") or {}
        if s["kind"] == "Ingress":
            if _routes_to(s, ns, behind):
                yield "Ingress", s, file
        elif spec.get("type") in ("LoadBalancer", "NodePort") and spec.get("selector"):
            if all(labels.get(k) == v for k, v in spec["selector"].items()):
                yield spec["type"], s, file


def _open_egress(rule: dict) -> str | None:
    """An egress rule without a destination, or to the whole internet without the metadata range left out."""
    to = rule.get("to")
    if not to:
        return "egress 规则没有 to，允许任意地址"
    for t in to:
        b = t.get("ipBlock") or {}
        if str(b.get("cidr", "")).startswith("169.254."):
            return "放行云元数据地址"
        if b.get("cidr") in ("0.0.0.0/0", "::/0"):
            return "允许整个互联网" + ("" if any(str(x).startswith("169.254.") for x in b.get("except") or []) else "，包括云元数据地址")
    return None


def _pod(d: dict) -> tuple[dict, dict]:
    """(pod spec, labels) of a Pod, of a CronJob, or of any workload with a template. ({}, {}) for another kind."""
    spec = d.get("spec") or {}
    if d.get("kind") == "Pod":
        return spec, (d.get("metadata") or {}).get("labels") or {}
    t = ((spec.get("jobTemplate") or {}).get("spec") or spec).get("template") or {}
    return t.get("spec") or {}, (t.get("metadata") or {}).get("labels") or {}


def _limits_egress(policy: dict, ns: str, labels: dict) -> bool:
    """Does this NetworkPolicy restrict what the pod can reach?"""
    spec = policy.get("spec") or {}
    if _namespace(policy) != ns or not _selects(spec.get("podSelector"), labels):
        return False
    return "Egress" in spec["policyTypes"] if spec.get("policyTypes") else "egress" in spec


def kube_env(c: dict) -> dict[str, str]:
    """The variables of a container. A value from a Secret is only marked as present."""
    return {str(e.get("name")): "$ref" if e.get("valueFrom") else str(e.get("value") or "") for e in c.get("env") or []}


def _container(add, c: dict, pod: dict) -> None:
    """The settings of one container. `add` reports with the name and the line of the workload."""
    sc, psc = c.get("securityContext") or {}, pod.get("securityContext") or {}
    if sc.get("privileged"):
        add("B010", CRIT, "特权容器", c.get("name"), "CLD-11")
    if sc.get("allowPrivilegeEscalation") is not False:
        add("B022", LOW, "没有禁止提升权限", c.get("name"), "CLD-11")
    if not (sc.get("runAsNonRoot") or psc.get("runAsNonRoot")):
        add("B006", MED, "没有要求非 root 运行", c.get("name"), "CLD-11")
    if caps := DANGEROUS_CAPS & {str(x).upper() for x in (sc.get("capabilities") or {}).get("add") or []}:
        add("B012", HIGH, "高危能力", "、".join(sorted(caps)), "CLD-11")
    if not sc.get("privileged") and (gap := _hardening(sc.get("readOnlyRootFilesystem") is True, (sc.get("capabilities") or {}).get("drop") or [])):
        add("B024", LOW, "容器没有收紧到最小权限", f"{c.get('name')}：{gap}", "CLD-11")
    if not (c.get("resources") or {}).get("limits"):
        add("B023", LOW, "没有资源上限", c.get("name"), "CLD-11")
    done = authentication(lambda r, s, t, ev, ctl: add(r, s, t, f"{c.get('name')}：{ev}", ctl), str(c.get("image", "")), kube_env(c), words(c.get("command"), c.get("args")), not c.get("envFrom"), str(c.get("volumeMounts")))
    for e in c.get("env") or []:
        if e.get("name") not in done and is_secret(str(e.get("name")), str(e.get("value") or "")):
            add("B015", HIGH, "清单中有明文密钥", e["name"], "CLD-02")


def kubernetes(docs: list[tuple[dict, str, str]]) -> Found:
    """docs: (manifest, file, text). Policies and workloads can be in different files, so all are read first."""
    f = Found()
    policies = [d for d, _, _ in docs if d.get("kind") == "NetworkPolicy"]
    services = [(d, file) for d, file, _ in docs if d.get("kind") in ("Service", "Ingress")]
    no_token = {(_namespace(d), _name(d)) for d, _, _ in docs if d.get("kind") == "ServiceAccount" and d.get("automountServiceAccountToken") is False}
    bound = {(s.get("namespace") or _namespace(d), s.get("name")) for d, _, _ in docs if d.get("kind") in ("RoleBinding", "ClusterRoleBinding") for s in d.get("subjects") or [] if s.get("kind") == "ServiceAccount"}
    for d, file, text in docs:
        pod, labels = _pod(d)
        if "containers" not in pod:
            continue
        kind, meta = d.get("kind"), d.get("metadata") or {}
        name, ns = meta.get("name", "?"), meta.get("namespace", "default")
        ln = line_of(text, f"name: {name}")
        add = lambda r, s, t, ev, c: f.add(r, s, t, file, f"{kind}/{name}: {ev}", c, ln)
        for k in ("hostNetwork", "hostPID", "hostIPC"):
            if pod.get(k):
                add("B011", HIGH, "共用主机命名空间", k, "CLD-11")
        for v in pod.get("volumes") or []:
            if (hp := (v.get("hostPath") or {}).get("path")) is not None:
                sev = CRIT if "sock" in hp or hp == "/" else HIGH if HOST_PATHS.search(hp) else MED
                add("B013", sev, "挂载主机路径", hp, "CLD-11")
        account = (ns, pod.get("serviceAccountName") or pod.get("serviceAccount") or "default")
        if pod.get("automountServiceAccountToken") is not False and (pod.get("automountServiceAccountToken") or account not in no_token):
            used = account in bound                          # an operator needs its token, so a person only checks the permissions
            add("B020", LOW if used else MED, "挂载集群令牌，并且绑定了权限：确认只有需要的权限" if used else "自动挂载集群令牌，被注入的 Agent 可以调用集群 API", "automountServiceAccountToken 不是 false", "CLD-11")
        agentic = any("agent" in str(x).lower() or "sandbox" in str(x).lower() for x in [name, *labels.values()])
        if agentic and not pod.get("runtimeClassName"):
            add("B021", MED, "运行 Agent 的 Pod 没有使用隔离运行时（gVisor、Kata）", "没有 runtimeClassName", "CLD-14")
        for c in (pod.get("containers") or []) + (pod.get("initContainers") or []):
            if not c.get("image"):
                continue                                     # a patch for another manifest, not a whole container
            image = str(c["image"])
            _image(f, image, file, f"{kind}/{name}", ln)
            _container(add, c, pod)
            if ai := ai_service(image, name):
                for how, s, sfile in _public(services, ns, labels):
                    f.add("B014", HIGH, f"{ai[0]} 通过 {how} 对外开放", sfile, (s.get("metadata") or {}).get("name"), "CLD-09")
        mine = [p for p in policies if _limits_egress(p, ns, labels)]
        if not mine:
            add("B017", HIGH, "没有限制出站的 NetworkPolicy", f"命名空间 {ns}", "CLD-10")
        for p in mine:
            for r in (p.get("spec") or {}).get("egress") or []:
                if why := _open_egress(r):
                    add("B018", HIGH, "出站策略等于没有限制", f"{p['metadata']['name']}：{why}", "CLD-10")
    return f


def check(path: Path, a=None) -> tuple[Found, list[str]]:
    f, k8s, notes, n = Found(), [], [], 0
    root = path if path.is_dir() else path.parent
    for p in files(path, "Dockerfile*", "*.Dockerfile", "Containerfile", "*.yml", "*.yaml"):
        text, rel = read(p), str(p.relative_to(root))
        if "Dockerfile" in p.name or p.name == "Containerfile":
            f += dockerfile(text, rel)
        else:
            try:
                docs = yaml_docs(text)
            except yaml.YAMLError:
                if "{{" in text:
                    notes.append(f"{rel} 是模板，先渲染再检查（例如 helm template）")
                else:
                    f.add("B000", MED, "无法解析的 YAML", rel, "", "CLD-12")
                continue
            if any("apiVersion" in d and "kind" in d for d in docs):
                k8s += [(d, rel, text) for d in docs if d.get("kind")]
            elif any("services" in d for d in docs):
                f += compose(text, rel)
            else:
                continue
        n += 1
        f += [x for x, _ in scan_lines(text, rel)]
    f += kubernetes(k8s)
    found, vague = aivuln.brief(path)
    f += found
    return f, [f"检查了 {n} 个部署文件", *notes, *vague]


# ---------- declared against observed behaviour ----------

def drift(agent: str, declared: dict, events: list[dict] | None = None) -> Found:
    """declared: {hosts: [...], tools: [...], models: [...], max_calls_per_hour: n}. Observed: the shared audit log."""
    f, hours = Found(), {}
    if unknown := set(declared) - {"hosts", "tools", "models", "max_calls_per_hour"}:
        raise ValueError(f"未知的基线字段：{unknown}")
    seen: dict[tuple[str, str], int] = {}
    for e in events if events is not None else Audit().read():
        if e.get("agent") != agent:
            continue
        kind, field = {"egress": ("hosts", "host"), "decision": ("tools", "tool"), "model_call": ("models", "model")}.get(e.get("event"), ("", ""))
        if value := e.get(field, ""):
            seen[kind, value] = seen.get((kind, value), 0) + 1
            hours[e["time"][:13]] = hours.get(e["time"][:13], 0) + 1
    title = {"hosts": "访问了基线之外的地址", "tools": "调用了基线之外的工具", "models": "使用了基线之外的模型"}
    for (kind, value), n in sorted(seen.items()):
        if not (host_matches(value, declared.get(kind, [])) if kind == "hosts" else value in declared.get(kind, [])):
            f.add("B030", HIGH, title[kind], agent, f"{value} × {n}", "CLD-12")
    if (cap := declared.get("max_calls_per_hour")) and (peak := max(hours.values(), default=0)) > cap:
        f.add("B031", MED, "调用频率超过基线", agent, f"每小时最高 {peak}，基线 {cap}", "CLD-12")
    return f


def register(sub) -> None:
    command(sub, "deploy-check", "K26 AI 应用部署边界检查（Dockerfile、Compose、Kubernetes）", check, "deploy")
    command(sub, "behaviour", "K26 对比声明的行为基线与审计日志", lambda p, a: drift(a.agent, yaml.safe_load(read(p))), "deploy", ("--agent", {"required": True}))

"""K26 deployment boundary of an AI application: Dockerfile, Compose and Kubernetes manifests."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from inspection_runtime.finding_output import CRIT, HIGH, LOW, MED, Found, files, line_of, path_check, read, service_line, yaml_docs
from security_policies.secret_detection import PLACEHOLDER, scan_lines
from configuration_checks.compose_environment import environment, words
from configuration_checks.vulnerabilities.component_versions import expand, joined_lines
from configuration_checks.vulnerabilities.component_vulnerabilities import brief
from .kubernetes_pods import HOST, KUSTOMIZE, NO_POD, RUNTIMES, Pod, library, name_label, pods_of
from .service_authentication import JUPYTER_OPEN, JUPYTER_PASSWORD, authentication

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
    if tag in ("", "latest", "main", "nightly", "dev", "edge") and not re.search(r"\$|__\w+__", image):  # a variable or a placeholder is not known here
        f.add("B001", MED, "镜像没有锁定版本", file, f"{where}: {image}", "CLD-13", line)


def dockerfile(text: str, file: str) -> Found:
    f = Found()
    user, stages, env = "", {}, {}  # stages: name → its user, which the next stage inherits
    for n, raw in enumerate(joined_lines(text), 1):
        word, _, rest = raw.strip().partition(" ")
        word, rest = word.upper(), rest.strip()
        if word == "FROM":
            parts = [expand(p, env) for p in rest.split() if not p.startswith("--")]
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
            env |= {k: expand(v.strip("\"'"), env) for k, v in re.findall(r"(\w+)=(\"[^\"]*\"|'[^']*'|\S+)", rest)}
            pairs = re.findall(r"(\w+)=(?:\"([^\"]*)\"|'([^']*)'|(\S+))", rest) or re.findall(r"^(\w+)\s+(\S+)()()$", rest)
            for var in [k for k, *v in pairs if len(max(v)) >= 8 and is_secret(k, max(v)) and not SAMPLE.search(max(v))]:
                f.add("B002", HIGH, "镜像层中有密钥", file, var, "CLD-02", n)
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


def _hardening(read_only: bool, dropped: list) -> str:
    return "、".join(x for x, ok in (("没有只读根文件系统", read_only), ("没有丢弃全部能力", "ALL" in {str(c).upper() for c in dropped})) if not ok)


def compose(text: str, file: str) -> Found:
    f = Found()
    docs = yaml_docs(text)
    nets = {n for d in docs for n, c in (d.get("networks") or {}).items() if isinstance(c, dict) and c.get("internal")}
    for name, svc in [x for d in docs for x in (d.get("services") or {}).items()]:
        if not isinstance(svc, dict):
            continue
        image = str(svc.get("image", ""))
        ln = service_line(text, str(name))
        add = lambda r, s, t, ev, c: f.add(r, s, t, file, f"{name}: {ev}", c, ln)
        if not svc.get("build"):  # with build, this is only the name of the result
            _image(f, image, file, name, ln)
        if svc.get("privileged"):
            add("B010", CRIT, "特权容器", "privileged: true", "CLD-11")
        for k in ("network_mode", "pid", "ipc"):
            if svc.get(k) == "host":
                add("B011", HIGH, "共用主机命名空间", f"{k}: host", "CLD-11")
        whole = bool(image or svc.get("build"))  # otherwise this file only changes a service of another file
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
        done = authentication(add, image, environment(svc), cmd, not svc.get("env_file") and not svc.get("extends"), str(svc.get("volumes")) + str(svc.get("configs")))
        for k, v in environment(svc).items():
            if k in done:
                continue
            if is_secret(k, v):
                add("B015", HIGH, "部署文件中有明文密钥或默认口令", k, "CLD-02")
            elif m := re.search(r"\$\{\w+:-([^}]{4,})\}", v):
                if is_secret(k, m[1]):
                    add("B016", HIGH, "密钥带公开的默认值：没有配置时就用默认值", f"{k}（默认值 {len(m[1])} 个字符）", "CLD-34")
        if ai and whole and not ({*(svc.get("networks") or [])} & nets) and svc.get("network_mode") != "none":
            add("B017", MED, "没有接入 internal 网络，容器可以访问任意外部地址", f"networks: {list(svc.get('networks') or ['default'])}", "CLD-10")
        if re.search(r"trust[-_]remote[-_]code|OLLAMA_ORIGINS=\*", f"{svc.get('command', '')} {' '.join(f'{k}={v}' for k, v in environment(svc).items())}"):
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


def _limits_egress(policy: dict, ns: str, labels: dict) -> bool:
    """Does this NetworkPolicy restrict what the pod can reach?"""
    spec = policy.get("spec") or {}
    if _namespace(policy) != ns or not _selects(spec.get("podSelector"), labels):
        return False
    return "Egress" in spec["policyTypes"] if spec.get("policyTypes") else "egress" in spec


def kube_env(c: dict) -> dict[str, str]:
    """The variables of a container. A value from a Secret is only marked as present."""
    return {str(e.get("name")): "$ref" if e.get("valueFrom") else str(e.get("value") or "") for e in c.get("env") or []}


def _container(add, c: dict, pod: dict, part: bool = False) -> None:
    """The settings of one container. `add` reports with the name and the line of the workload.
    Without an image it is a patch for another manifest, and with `part` it is not all of a pod: only what it sets is reported, not what it leaves out."""
    sc, psc, whole = c.get("securityContext") or {}, pod.get("securityContext") or {}, bool(c.get("image")) and not part
    if sc.get("privileged"):
        add("B010", CRIT, "特权容器", c.get("name"), "CLD-11")
    if (sc.get("allowPrivilegeEscalation") is not False) if whole else sc.get("allowPrivilegeEscalation"):
        add("B022", LOW, "没有禁止提升权限", c.get("name"), "CLD-11")
    if not (sc if sc.get("runAsNonRoot") is not None else psc).get("runAsNonRoot") if whole else sc.get("runAsNonRoot") is False or sc.get("runAsUser") == 0:
        add("B006", MED, "没有要求非 root 运行", c.get("name"), "CLD-11")
    if caps := DANGEROUS_CAPS & {str(x).upper() for x in (sc.get("capabilities") or {}).get("add") or []}:
        add("B012", HIGH, "高危能力", "、".join(sorted(caps)), "CLD-11")
    if whole and not sc.get("privileged") and (gap := _hardening(sc.get("readOnlyRootFilesystem") is True, (sc.get("capabilities") or {}).get("drop") or [])):
        add("B024", LOW, "容器没有收紧到最小权限", f"{c.get('name')}：{gap}", "CLD-11")
    elif not whole and sc.get("readOnlyRootFilesystem") is False:
        add("B024", LOW, "容器没有收紧到最小权限", f"{c.get('name')}：没有只读根文件系统", "CLD-11")
    if whole and not (c.get("resources") or {}).get("limits"):
        add("B023", LOW, "没有资源上限", c.get("name"), "CLD-11")
    done = authentication(lambda r, s, t, ev, ctl: add(r, s, t, f"{c.get('name')}：{ev}", ctl), str(c.get("image", "")), kube_env(c), words(c.get("command"), c.get("args")), not part and not c.get("envFrom"), str(c.get("volumeMounts")))
    for e in c.get("env") or []:
        if e.get("name") not in done and is_secret(str(e.get("name")), str(e.get("value") or "")):
            add("B015", HIGH, "清单中有明文密钥", e["name"], "CLD-02")


def _once(look):
    """`look` with a memory: many workflows can run the same pods and many policies can select them, so the same question comes again and again."""
    known = {}

    def ask(*about):
        if (key := repr(about)) not in known:
            known[key] = look(*about)
        return known[key]
    return ask


def _runs(d: dict, users: dict[tuple, list[dict]]) -> list[tuple[str, dict]]:
    """(namespace, labels of the controller) for each place where the pods of this manifest run. The pods of an Argo template run where the workflow is that uses it."""
    key = library(d)
    if not key or key[0] in RUNTIMES:
        return [(_namespace(d), {})]
    out, seen, todo = {}, {key}, [(key, d)]
    while todo:
        key, lib = todo.pop()
        if key not in users and key[1] is not None:  # nobody here uses it: somebody can still start it in its namespace
            out[key[1], ""] = {}
        for u in users.get(key, []):
            if (k := library(u)) is None:
                own = name_label(u)
                out[_namespace(u), str(own)] = own
            elif k not in seen:
                seen.add(k)
                todo.append((k, u))
    if not out:  # templates that only refer to each other: somebody can start each of them
        out = {(ns, ""): {} for _, ns, _ in seen if ns is not None}
    return [(ns, own) for (ns, _), own in out.items()]


def kubernetes(docs: list[tuple[dict, str, str]]) -> Found:
    """docs: (manifest, file, text). Policies and workloads can be in different files, so all are read first."""
    f = Found()
    policies: dict[str, list[dict]] = {}
    for d in [d for d, _, _ in docs if d.get("kind") == "NetworkPolicy"]:
        policies.setdefault(_namespace(d), []).append(d)
    services = [(d, file) for d, file, _ in docs if d.get("kind") in ("Service", "Ingress")]
    no_token = {(_namespace(d), _name(d)) for d, _, _ in docs if d.get("kind") == "ServiceAccount" and d.get("automountServiceAccountToken") is False}
    bound = {(s.get("namespace") or _namespace(d), s.get("name")) for d, _, _ in docs if d.get("kind") in ("RoleBinding", "ClusterRoleBinding") for s in d.get("subjects") or [] if s.get("kind") == "ServiceAccount"}
    libraries = {x for d, _, _ in docs if (x := library(d))}
    read = [(d, file, text, *pods_of(d, libraries)) for d, file, text in docs]
    whole = {(d.get("kind"), _name(d)) for d, _, _, pods, *_ in read if any(not p.part for p in pods)}
    users: dict[tuple, list[dict]] = {}
    for d, *_, uses in read:
        for x in dict.fromkeys(uses):
            users.setdefault(x, []).append(d)
    limits = _once(lambda ns, labels: [p for p in policies.get(ns, []) if _limits_egress(p, ns, labels)])

    @_once
    def egress(runs: list, labels: dict) -> tuple[list[str], list[dict]]:
        """(the namespaces in which no policy limits this pod, the policies that do)"""
        mine = [(ns, limits(ns, labels | own)) for ns, own in runs]
        return list(dict.fromkeys(ns for ns, ps in mine if not ps)), list({id(p): p for _, ps in mine for p in ps}.values())

    @_once
    def public(runs: list, labels: dict) -> list[tuple]:
        return list({(how, id(s)): (how, s, sfile) for ns, own in runs for how, s, sfile in _public(services, ns, labels | own)}.values())
    for d, file, text, pods, gaps, _ in read:
        kind, meta = d.get("kind"), d.get("metadata") or {}
        name, runs = meta.get("name") or meta.get("generateName") or "?", _runs(d, users)
        if pods and not runs:
            gaps = [*gaps, ("", "检查的文件中没有使用它的 Workflow，不知道它在哪个命名空间运行，集群令牌和出站策略没有检查")]
        ln = line_of(text, f"name: {name}")
        # A patch, for example only the number of replicas, of a workload that is in another manifest here
        patch = (kind, _name(d)) in whole and all(p.part for p in pods) and "containers" not in str(d)
        for where, why in gaps:
            if not (patch and why == NO_POD):
                f.add("B028", MED, "没有检查：读不出容器设置，请人工确认", file, f"{kind}/{name}{' ' * bool(where)}{where}: {why}", "CLD-11", ln)
        for pod in pods:
            _pod(f, pod, f"{kind}/{name}{' ' * bool(pod.where)}{pod.where}", (name, file, ln), runs, egress, public, no_token, bound, kind in RUNTIMES)
    return f


def _pod(f: Found, found: Pod, title: str, place: tuple[str, str, int], runs: list[tuple[str, dict]], egress, public, no_token: set, bound: set, runtime: bool) -> None:
    """One pod. `runs`: see _runs(). `egress` and `public`: see kubernetes(). `runtime`: a template of KServe; the InferenceService that uses it sets the account and the labels, and is checked for them."""
    pod, labels, (name, file, ln) = found.spec, found.labels, place
    add = lambda r, s, t, ev, c: f.add(r, s, t, file, f"{title}: {ev}", c, ln)
    for k in HOST:
        if pod.get(k):
            add("B011", HIGH, "共用主机命名空间", k, "CLD-11")
    for v in pod.get("volumes") or []:
        if (hp := (v.get("hostPath") or {}).get("path")) is not None:
            sev = CRIT if "sock" in hp or hp == "/" else HIGH if HOST_PATHS.search(hp) else MED
            add("B013", sev, "挂载主机路径", hp, "CLD-11")
    for c in [c for k in ("containers", "initContainers", "ephemeralContainers") for c in pod.get(k) or []]:
        image = str(c.get("image") or "")
        _image(f, image, file, title, ln)
        _container(add, c, pod, found.part)
        if ai := ai_service(image, name):
            for how, s, sfile in public(runs, labels):
                f.add("B014", HIGH, f"{ai[0]} 通过 {how} 对外开放", sfile, (s.get("metadata") or {}).get("name"), "CLD-09")
    psc = pod.get("securityContext") or {}
    if found.part and (psc.get("runAsNonRoot") is False or psc.get("runAsUser") == 0):  # the containers that get it can be in another manifest
        add("B006", MED, "没有要求非 root 运行", "Pod 的 securityContext", "CLD-11")
    agentic = any("agent" in str(x).lower() or "sandbox" in str(x).lower() for x in [name, *labels.values()])
    if agentic and not found.part and not pod.get("runtimeClassName"):
        add("B021", MED, "运行 Agent 的 Pod 没有使用隔离运行时（gVisor、Kata）", "没有 runtimeClassName", "CLD-14")
    token, account = pod.get("automountServiceAccountToken"), pod.get("serviceAccountName") or pod.get("serviceAccount") or "default"
    if runtime or found.part and not token:
        return
    for used in dict.fromkeys((ns, account) in bound for ns, _ in runs if token is not False and (token or (ns, account) not in no_token)):  # an operator needs its token, so a person only checks the permissions
        add("B020", LOW if used else MED, "挂载集群令牌，并且绑定了权限：确认只有需要的权限" if used else "自动挂载集群令牌，被注入的 Agent 可以调用集群 API", "automountServiceAccountToken 不是 false", "CLD-11")
    if found.part:
        return
    free, limiting = egress(runs, labels)
    for ns in free:
        add("B017", HIGH, "没有限制出站的 NetworkPolicy", f"命名空间 {ns}", "CLD-10")
    for p in limiting:
        for r in (p.get("spec") or {}).get("egress") or []:
            if why := _open_egress(r):
                add("B018", HIGH, "出站策略等于没有限制", f"{p['metadata']['name']}：{why}", "CLD-10")


PROBE = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "probe", "labels": {"a": "b"}}, "spec": {"containers": [{"name": "c", "image": "ollama/ollama:1"}]}}
ODD = (AttributeError, TypeError, KeyError, ValueError, IndexError)  # what the checks raise for a value of another type, such as a number in place of a list


def alone(d: dict, file: str, text: str) -> None:
    """One manifest is tried together with a workload in its namespace, so that a shape no check expects shows before all of them are read together.
    A policy is tried once more as if it selected this workload: its rules are read only then."""
    probe = (PROBE | {"metadata": PROBE["metadata"] | {"namespace": _namespace(d)}}, file, "")
    kubernetes([probe, (d, file, text)])
    if d.get("kind") == "NetworkPolicy":
        kubernetes([probe, (d | {"spec": (d.get("spec") or {}) | {"podSelector": {}, "policyTypes": ["Egress"]}}, file, text)])


def with_kind(docs: list[dict], p: Path) -> list[dict]:
    """A kustomization.yaml may leave out its apiVersion and its kind."""
    return [{"apiVersion": f"{KUSTOMIZE}/v1beta1", "kind": "Kustomization"} | d for d in docs] if p.stem == "kustomization" else docs


def manifests(docs: list[dict]) -> list[dict]:
    """`kind: List` holds other manifests. In a typed list, such as a PodList, the items do not repeat their kind."""
    out = []
    for d in docs:
        kind = str(d.get("kind") or "")
        if kind.endswith("List") and isinstance(d.get("items"), list) or kind == "List":
            typed = {"apiVersion": d.get("apiVersion"), "kind": kind[:-4]} if kind != "List" else {}
            out += manifests([typed | x for x in d.get("items") or [] if isinstance(x, dict)])
        else:
            out.append(d)
    return out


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
            try:
                docs = manifests(with_kind(docs, p))
                if any("apiVersion" in d and "kind" in d for d in docs):
                    for one in [(d, rel, text) for d in docs if d.get("kind")]:
                        try:
                            alone(*one)
                            k8s.append(one)
                        except ODD:  # the other manifests of the file are still checked
                            f.add("B000", MED, "结构和预期不同，没有检查", rel, f"{one[0]['kind']}/{_name(one[0])}：对照 Kubernetes 的格式修正", "CLD-12")
                elif any("services" in d for d in docs):
                    f += compose(text, rel)
                else:
                    continue
            except ODD:  # one such file must not hide what is wrong in the others
                f.add("B000", MED, "结构和预期不同，没有检查", rel, "对照 Compose 或 Kubernetes 的格式修正", "CLD-12")
        n += 1
        f += [x for x, _ in scan_lines(text, rel)]
    f += kubernetes(k8s)
    found, vague = brief(path)
    f += found
    return f, [f"检查了 {n} 个部署文件", *notes, *vague]


def arguments(p) -> None:
    path_check(p, check, "deploy")

"""K26 deployment boundary of an AI application: Dockerfile, Compose and Kubernetes manifests, and declared against observed behaviour."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from . import aivuln
from .checks import CRIT, HIGH, LOW, MED, Found, command, files, line_of, read, yaml_docs
from .secretstore import scan_lines
from .store import Audit
from .textrules import host_matches

# Services of an AI stack that have no authentication by default, or whose admin API must not be public.
AI_SERVICES = [(re.compile(p), n, port) for p, n, port in (
    (r"ollama/ollama", "Ollama", 11434), (r"vllm", "vLLM", 8000), (r"rayproject/ray", "Ray", 8265), (r"text-generation-inference|\btgi\b", "TGI", 80),
    (r"sglang", "SGLang", 30000),
    (r"litellm", "LiteLLM", 4000), (r"one-api", "One API", 3000), (r"new-api", "New API", 3000),
    (r"langgenius/dify-(api|web|sandbox|plugin-daemon)|ssrf_proxy", "Dify", 5001), (r"n8nio/n8n|n8n-io", "n8n", 5678),
    (r"flowise", "Flowise", 3000), (r"langflow", "Langflow", 7860), (r"open-webui", "Open WebUI", 8080), (r"comfyui", "ComfyUI", 8188),
    (r"qdrant", "Qdrant", 6333), (r"chroma", "Chroma", 8000),
    (r"milvus", "Milvus", 19530), (r"weaviate", "Weaviate", 8080), (r"jupyter", "Jupyter", 8888), (r"mlflow", "MLflow", 5000),
    (r"openclaw", "OpenClaw", 18789))]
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
    if tag in ("", "latest", "main", "nightly", "dev", "edge") and "${" not in image:
        f.add("B001", MED, "镜像没有锁定版本", file, f"{where}: {image}", "CLD-13", line)


def dockerfile(text: str, file: str) -> Found:
    f = Found()
    user, stages = "", set()
    for n, raw in enumerate(re.sub(r"\\\n", "  ", text).splitlines(), 1):
        word, _, rest = raw.strip().partition(" ")
        word, rest = word.upper(), rest.strip()
        if word == "FROM":
            parts = [p for p in rest.split() if not p.startswith("--")]
            user = ""
            if parts and parts[0] not in stages and parts[0] != "scratch":
                _image(f, parts[0], file, "FROM", n)
            if len(parts) == 3:
                stages.add(parts[2])
        elif word == "USER":
            user = rest
        elif word in ("ENV", "ARG") and re.search(r"(?i)(secret|token|password|api_?key)\w*[= ]\s*[\"']?[^\s\"'$]{8,}", rest):
            f.add("B002", HIGH, "镜像层中有密钥", file, re.sub(r"=.*", "=…", rest), "CLD-02", n)
        elif word == "RUN" and re.search(r"(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba|z)?sh", rest):
            f.add("B003", MED, "构建时下载脚本并直接执行", file, rest, "SCM-06", n)
        elif word in ("COPY", "ADD") and re.search(r"(^|\s|/)\.env(\s|$)|\.aws|\.ssh|\.claude|\.codex|\.git(\s|/|$)", rest):
            f.add("B004", HIGH, "把凭证、Agent 配置或 Git 历史复制进镜像", file, rest, "CLD-02", n)
        elif word in ("CMD", "ENTRYPOINT") and re.search(r"trust[-_]remote[-_]code", rest):
            f.add("B005", HIGH, "加载模型时执行远程代码", file, rest, "MDL-04", n)
    if user.split(":")[0] in ("", "root", "0"):
        f.add("B006", MED, "容器以 root 运行", file, user or "没有 USER", "CLD-11")
    return f


def _env(svc: dict) -> dict[str, str]:
    e = svc.get("environment") or {}
    return {str(k): "" if v is None else str(v) for k, v in (e.items() if isinstance(e, dict) else (x.partition("=")[::2] for x in map(str, e)))}


def compose(text: str, file: str) -> Found:
    f = Found()
    data = yaml.safe_load(text) or {}
    nets = {n for n, c in (data.get("networks") or {}).items() if isinstance(c, dict) and c.get("internal")}
    for name, svc in (data.get("services") or {}).items():
        if not isinstance(svc, dict):
            continue
        image = str(svc.get("image", ""))
        ln = line_of(text, f"{name}:")
        add = lambda r, s, t, ev, c: f.add(r, s, t, file, f"{name}: {ev}", c, ln)
        _image(f, image, file, name, ln)
        if svc.get("privileged"):
            add("B010", CRIT, "特权容器", "privileged: true", "CLD-11")
        for k in ("network_mode", "pid", "ipc"):
            if svc.get(k) == "host":
                add("B011", HIGH, "共用主机命名空间", f"{k}: host", "CLD-11")
        if caps := DANGEROUS_CAPS & {str(c).upper().removeprefix("CAP_") for c in svc.get("cap_add") or []}:
            add("B012", HIGH, "高危能力", "、".join(sorted(caps)), "CLD-11")
        for v in svc.get("volumes") or []:
            src = str(v.get("source", "") if isinstance(v, dict) else str(v).split(":")[0])
            if HOST_PATHS.search(src):
                add("B013", CRIT if "sock" in src or src == "/" else HIGH, "挂载主机敏感路径", v, "CLD-11")
        ai = ai_service(image, name)
        for port in svc.get("ports") or []:
            spec = f"{port.get('host_ip', '')}:{port.get('published', '')}:{port.get('target', '')}" if isinstance(port, dict) else str(port)
            if ai and not re.match(r"(127\.0\.0\.1|localhost|\[::1\]):", spec):
                add("B014", HIGH, f"{ai[0]} 的端口对所有网卡开放", spec, "CLD-09")
        for k, v in _env(svc).items():
            if re.search(r"(?i)(secret|token|password|api_?key|master_key|salt)", k) and len(v) >= 4 and not v.startswith("$") and not re.search(r"_FILE$", k):
                add("B015", HIGH, "部署文件中有明文密钥或默认口令", k, "CLD-02")
            elif m := re.search(r"\$\{\w+:-([^}]{4,})\}", v):
                if re.search(r"(?i)(secret|token|password|api_?key|master_key|salt)", k):
                    add("B016", HIGH, "密钥带公开的默认值：没有配置时就用默认值", f"{k} 默认 {m[1][:3]}…", "CLD-34")
        if ai and not ({*(svc.get("networks") or [])} & nets) and svc.get("network_mode") != "none":
            add("B017", MED, "没有接入 internal 网络，容器可以访问任意外部地址", f"networks: {list(svc.get('networks') or ['default'])}", "CLD-10")
        if re.search(r"trust[-_]remote[-_]code|OLLAMA_ORIGINS=\*", f"{svc.get('command', '')} {' '.join(f'{k}={v}' for k, v in _env(svc).items())}"):
            add("B005", HIGH, "加载远程代码或放开跨域来源", svc.get("command") or "OLLAMA_ORIGINS=*", "MDL-04")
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
    if not (c.get("resources") or {}).get("limits"):
        add("B023", LOW, "没有资源上限", c.get("name"), "CLD-11")
    for e in c.get("env") or []:
        if re.search(r"(?i)(secret|token|password|api_?key)", str(e.get("name"))) and len(str(e.get("value") or "")) >= 4:
            add("B015", HIGH, "清单中有明文密钥", e["name"], "CLD-02")


def kubernetes(docs: list[tuple[dict, str, str]]) -> Found:
    """docs: (manifest, file, text). Policies and workloads can be in different files, so all are read first."""
    f = Found()
    policies = [d for d, _, _ in docs if d.get("kind") == "NetworkPolicy"]
    services = [(d, file) for d, file, _ in docs if d.get("kind") in ("Service", "Ingress")]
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
        if pod.get("automountServiceAccountToken") is not False:
            add("B020", MED, "自动挂载集群令牌，被注入的 Agent 可以调用集群 API", "automountServiceAccountToken 不是 false", "CLD-11")
        agentic = any("agent" in str(x).lower() or "sandbox" in str(x).lower() for x in [name, *labels.values()])
        if agentic and not pod.get("runtimeClassName"):
            add("B021", MED, "运行 Agent 的 Pod 没有使用隔离运行时（gVisor、Kata）", "没有 runtimeClassName", "CLD-14")
        for c in (pod.get("containers") or []) + (pod.get("initContainers") or []):
            image = str(c.get("image", ""))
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

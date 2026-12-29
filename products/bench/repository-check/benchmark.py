"""Benchmark for `configuration-checks repository` on public deployment files of AI projects. See README.md in this folder.

    pin     resolve the newest version of each name in NAMES and write manifest.json
    fetch   download the pinned archives, check their hashes and keep only the deployment files. Nothing is installed or run
    render  run `helm template` on the charts, in a container without network
    run     check each project and write the findings to --out. Read them, then label them in labels.json
    score   count true and false findings per rule and write results.md. Rules about a missing setting are checked again by `recheck`
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import io
import json
import re
import shutil
import sys
import tarfile
import zipfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).parent
NAMES = {
    "pypi": """litellm open-webui langflow langflow-base mlflow chromadb letta lightrag-hku skypilot bentoml openllm ray xinference sglang vllm fschat infinity-emb qdrant-client
        zenml arize-phoenix opik mem0ai graphiti-core cognee gpt-researcher haystack-ai hayhooks llama-stack nemoguardrails guardrails-ai guidellm autogenstudio agentscope metagpt
        label-studio argilla docling-serve r2r embedchain khoj swarms agno fastmcp browser-use openhands-ai jupyterhub marimo gradio feast kfp langgraph-cli crewai aider-chat
        unstructured llama-index-cli mcp-server-git mcp-proxy weaviate-client pymilvus dagster prefect truss lmdeploy superagi pr-agent paper-qa txtai marqo clearml wandb
        nvidia-nat garak pyrit deepeval ragas trulens langsmith semantic-kernel strands-agents google-adk a2a-sdk mcp-atlassian mcpo basic-memory memori openlit traceloop-sdk
        helicone portkey-ai langwatch agentops lunary chainlit ragflow-sdk dify-client dify-plugin flowise n8n private-gpt pyspur dbgpt dbgpt-app solace-agent-mesh
        aibrix llm-guard kserve kubeai seldon-core mlserver torchserve triton-model-analyzer jina clip-server docarray fastgpt open-interpreter camel-ai eliza langchain-cli
        mcp-gateway mcp-contextforge-gateway any-llm-gateway archgw llm-d aiproxy vllm-stack gptcache lmcache evidently phoenix-client onyx-sdk""".split(),
    "npm": """n8n flowise @langchain/langgraph-cli promptfoo @portkey-ai/gateway langfuse @elizaos/core @elizaos/cli librechat anythingllm @lobehub/chat botpress @n8n/n8n-nodes-langchain
        mcp-hub @modelcontextprotocol/inspector @mastra/core mastra supergateway @composio/mcp triggerdotdev @helicone/helicone openclaw ruflo claude-flow @anthropic-ai/sandbox-runtime
        @upstash/context7-mcp mcp-remote firecrawl-mcp @playwright/mcp @browserbasehq/mcp-server-browserbase agentgateway node-red @dust-tt/client copilotkit create-llama nanoclaw""".split(),
    "chart": """docker.io/bitnamicharts/milvus docker.io/bitnamicharts/mlflow docker.io/bitnamicharts/jupyterhub docker.io/bitnamicharts/kuberay docker.io/envoyproxy/ai-gateway-helm
        docker.io/envoyproxy/ai-gateway-crds-helm ghcr.io/berriai/litellm-helm docker.io/litellm/litellm-helm ghcr.io/kserve/charts/kserve ghcr.io/kagent-dev/kagent/helm/kagent ghcr.io/kagent-dev/kmcp/helm/kmcp
        docker.io/arizephoenix/phoenix-helm docker.io/bitnamicharts/pytorch docker.io/bitnamicharts/deepspeed ghcr.io/agentgateway/charts/agentgateway ghcr.io/kgateway-dev/charts/agentgateway
        ghcr.io/stacklok/toolhive/toolhive-operator docker.io/mlrun/mlrun-ce ghcr.io/astronomer/ray ghcr.io/zenml-io/zenml docker.io/zenmldocker/zenml public.ecr.aws/zenml/zenml
        ghcr.io/open-telemetry/opentelemetry-helm-charts/opentelemetry-collector ghcr.io/langwatch/langwatch ghcr.io/k8sgpt-ai/k8sgpt-operator docker.io/mintplexlabs/anythingllm-chart
        ghcr.io/jetstack/charts/cert-manager ghcr.io/danny-avila/librechat-chart/librechat ghcr.io/llm-d/llm-d ghcr.io/ollama-helm/ollama""".split()}
WANTED = re.compile(r"(^|/)([^/]*Dockerfile[^/]*|Containerfile|[^/]+\.ya?ml|Chart\.lock|_[^/]+\.tpl|[^/]+\.tpl|NOTES\.txt)$")
HELM = "alpine/helm:3.19.0"
MAX_FILE, MAX_ARCHIVE = 5_000_000, 400_000_000


def get(url: str, **k) -> bytes:
    import httpx2
    with httpx2.stream("GET", url, timeout=120, follow_redirects=True, **k) as r:
        r.raise_for_status()
        out = bytearray()
        for part in r.iter_bytes():
            out += part
            if len(out) > MAX_ARCHIVE:
                raise ValueError("归档过大")
        return bytes(out)


def _oci(name: str, path: str, accept: str) -> bytes:
    import httpx2
    host, _, repo = name.partition("/")
    base = "https://registry-1.docker.io" if host == "docker.io" else f"https://{host}"
    r = httpx2.get(f"{base}/v2/{repo}/tags/list", timeout=60)
    ask = dict(re.findall(r'(\w+)="([^"]*)"', r.headers.get("www-authenticate", "")))
    head = {"Accept": accept}
    if ask:
        t = json.loads(get(f"{ask['realm']}?service={ask.get('service', '')}&scope=repository:{repo}:pull"))
        head["Authorization"] = f"Bearer {t.get('token') or t.get('access_token')}"
    return get(f"{base}/v2/{repo}/{path}", headers=head)


def newest(eco: str, name: str) -> dict:
    if eco == "pypi":
        d = json.loads(get(f"https://pypi.org/pypi/{name}/json"))
        u = next(u for u in d["urls"] if u["packagetype"] == "sdist")
        return {"eco": eco, "name": name, "version": d["info"]["version"], "sha256": u["digests"]["sha256"], "url": u["url"]}
    if eco == "npm":
        d = json.loads(get(f"https://registry.npmjs.org/{name.replace('/', '%2F')}/latest"))
        return {"eco": eco, "name": name, "version": d["version"], "sha256": "", "url": d["dist"]["tarball"]}
    tags = json.loads(_oci(name, "tags/list?n=5000", "application/json"))["tags"]
    tags = [t for t in tags if re.fullmatch(r"v?\d+\.\d+\.\d+", t)]
    tag = max(tags, key=lambda t: [int(x) for x in t.lstrip("v").split(".")])
    m = json.loads(_oci(name, f"manifests/{tag}", "application/vnd.oci.image.manifest.v1+json"))
    layer = next(x for x in m["layers"] if "helm.chart.content" in x["mediaType"])
    return {"eco": eco, "name": name, "version": tag, "sha256": layer["digest"].removeprefix("sha256:"), "url": ""}


def archive(c: dict) -> bytes:
    return get(c["url"]) if c["url"] else _oci(c["name"], f"blobs/sha256:{c['sha256']}", "*/*")


def members(data: bytes):
    """(name, bytes) of the deployment files. Names are used as text only; links are not followed."""
    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for i in z.infolist():
                if WANTED.search(i.filename) and i.file_size <= MAX_FILE:
                    yield i.filename, z.read(i)
        return
    with tarfile.open(fileobj=io.BytesIO(data)) as t:
        for m in t:
            if m.isfile() and WANTED.search(m.name) and m.size <= MAX_FILE:
                yield m.name, t.extractfile(m).read()


def folder(cache: Path, c: dict) -> Path:
    return cache / re.sub(r"[^\w.-]+", "_", f"{c['eco']}-{c['name']}-{c['version']}")


def fetch_one(c: dict, cache: Path) -> int:
    dest = folder(cache, c)
    if not (dest / ".done").exists():
        data = archive(c)
        digest = hashlib.sha256(data).hexdigest()
        if c["sha256"] and digest != c["sha256"]:
            raise RuntimeError(f"{c['name']}：哈希与清单不一致")
        c["sha256"] = digest
        shutil.rmtree(dest, ignore_errors=True)
        dest.mkdir(parents=True)
        for name, raw in members(data):
            p = dest.joinpath(*[x for x in name.split("/")[1:] if x not in ("", ".", "..")])
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(raw)
        (dest / ".done").write_text(digest)
    return sum(p.is_file() for p in dest.rglob("*")) - 1


def render(cache: Path) -> None:
    """Render each chart in a container without network. The chart is only mounted read-only."""
    import subprocess
    for d in sorted(cache.glob("chart-*")):
        if not d.name.endswith(".rendered"):
            r = subprocess.run(["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp", "-e", "HOME=/tmp", "-v", f"{d.resolve()}:/chart:ro", HELM, "template", "demo", "/chart"], capture_output=True, text=True, timeout=300)
            if r.returncode:
                print(f"{d.name}：不能渲染：{r.stderr.strip()[-160:]}", file=sys.stderr)
            elif len(r.stdout) > 10:
                out = cache / f"{d.name}.rendered"
                out.mkdir(exist_ok=True)
                (out / "all.yaml").write_text(r.stdout)


def recheck(path: Path, f: dict) -> bool | None:
    """Is the setting really missing? A second reading of the YAML that shares no code with the checks. None: this rule or shape is not covered."""
    import yaml

    class Loader(yaml.SafeLoader):
        pass
    Loader.add_multi_constructor("!", lambda ld, _, n: ld.construct_sequence(n, True) if isinstance(n, yaml.SequenceNode) else ld.construct_mapping(n, True) if isinstance(n, yaml.MappingNode) else ld.construct_scalar(n))
    rule = f["rule"]
    if rule not in ("B006", "B017", "B018", "B020", "B022", "B023", "B024", "G005", "G007", "G008", "G016") or not path.name.endswith((".yaml", ".yml")):
        return None
    docs = [d for d in yaml.load_all(path.read_text(errors="replace"), Loader) if isinstance(d, dict)]
    if rule[0] == "G":
        g = docs[0].get("general_settings") or {}
        name = f["evidence"].split(":")[0]
        return {"G005": not g.get("master_key"), "G007": "maximum_spend_logs_retention_period" not in g, "G008": g.get("disable_env_credential_login") is not True,
                "G016": any(x.get("guardrail_name") == name and (x.get("litellm_params") or {}).get("default_on") is not True for x in docs[0].get("guardrails") or [])}[rule]
    who, _, rest = f["evidence"].partition(": ")
    if "/" not in who:  # Compose
        s = next(d for d in docs if "services" in d)
        svc = s["services"][who]
        if rule == "B024":
            return not (svc.get("read_only") is True and "ALL" in (svc.get("cap_drop") or []))
        nets = svc.get("networks") or ["default"]
        return svc.get("network_mode") != "none" and not all(((s.get("networks") or {}).get(n) or {}).get("internal") for n in nets) if rule == "B017" else None
    kind, _, name = who.partition("/")
    d = next(x for x in docs if x.get("kind") == kind and x["metadata"].get("name") == name)
    ns, tpl = d["metadata"].get("namespace"), (d["spec"].get("template") or {})
    pod, labels = tpl.get("spec") or d["spec"], (tpl.get("metadata") or d["metadata"]).get("labels") or {}
    policies = [x["spec"] for x in docs if x.get("kind") == "NetworkPolicy" and x["metadata"].get("namespace") == ns and ("Egress" in (x["spec"].get("policyTypes") or []) or "egress" in x["spec"])
                and ((x["spec"].get("podSelector") or {}).get("matchLabels") or {}).items() <= labels.items()]
    if rule == "B017":
        return not policies
    if rule == "B018":
        return any(not (e or {}).get("to") for x in policies for e in x.get("egress") or [])
    if rule == "B020":
        account = next((x for x in docs if x.get("kind") == "ServiceAccount" and x["metadata"]["name"] == (pod.get("serviceAccountName") or "default")), {})
        return pod.get("automountServiceAccountToken", account.get("automountServiceAccountToken")) is not False
    c = next(x for x in (pod.get("initContainers") or []) + pod["containers"] if x["name"] == rest.split("：")[0])
    sec, outer = c.get("securityContext") or {}, pod.get("securityContext") or {}
    return {"B006": not (sec.get("runAsNonRoot") or outer.get("runAsNonRoot") or sec.get("runAsUser") or outer.get("runAsUser")), "B022": sec.get("allowPrivilegeEscalation") is not False,
            "B023": not (c.get("resources") or {}).get("limits"),
            "B024": not (sec.get("readOnlyRootFilesystem") is True and "ALL" in ((sec.get("capabilities") or {}).get("drop") or []))}[rule]


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("step", choices=["pin", "fetch", "render", "run", "score"])
    p.add_argument("--cache", type=Path, required=True, help="目录，不要放在仓库中")
    p.add_argument("--out", type=Path, default=Path("findings.json"))
    a = p.parse_args()
    listed = HERE / "manifest.json"
    if a.step == "pin":
        def one(job):
            try:
                c = newest(*job)
                return c if fetch_one(c, a.cache) else None  # nothing to check in it
            except Exception as e:  # no sdist, no such name, or a registry that is not reachable
                print(f"{job[1]}：{type(e).__name__}", file=sys.stderr)
        with cf.ThreadPoolExecutor(8) as pool:
            rows = [c for c in pool.map(one, [(e, n) for e, names in NAMES.items() for n in names]) if c]
        listed.write_text(json.dumps(rows, indent=1) + "\n")
        return 0
    if a.step == "fetch":
        with cf.ThreadPoolExecutor(8) as pool:
            list(pool.map(lambda c: fetch_one(c, a.cache), json.loads(listed.read_text())))
        return 0
    if a.step == "render":
        render(a.cache)
        return 0
    if a.step == "run":
        from configuration_checks.repository import repository_reports, repository_review
        out = {}
        for c in json.loads(listed.read_text()):
            for d in (folder(a.cache, c), a.cache / f"{folder(a.cache, c).name}.rendered"):
                if d.is_dir():
                    r = json.loads(repository_reports.to_json(repository_review.scan(d)))
                    out[d.name] = {k: r[k] for k in ("checked", "findings", "unchecked")}
        a.out.write_text(json.dumps(out, ensure_ascii=False, indent=1) + "\n")
        return 0
    # labels.json: project → rule → fingerprint → true or false, only for findings that were read next to their source line.
    labels, count, kinds, projects, missed = json.loads((HERE / "labels.json").read_text()), {}, Counter(), 0, 0
    for name, r in json.loads(a.out.read_text()).items():
        kinds.update(r["checked"])
        projects += bool(r["checked"]) and not name.endswith(".rendered")
        missed += len(r["unchecked"])
        for f in r["findings"]:
            c = count.setdefault(f["rule"], [Counter(), set(), f["control"]])
            how, ok = "read", labels.get(name, {}).get(f["rule"], {}).get(f["fingerprint"])
            if ok is None:
                how, ok = "recheck", recheck(a.cache / name / f["file"], f)
            c[0][how if ok is not None else "none", ok] += 1
            c[1].add(name.removesuffix(".rendered"))
    total = sum((c[0] for c in count.values()), Counter())
    cells = lambda n: " | ".join(str(n[k]) for k in (("read", True), ("read", False), ("recheck", True), ("recheck", False), ("none", None)))
    rows = [f"| {rule} | {c[2]} | {len(c[1])} | {cells(c[0])} |" for rule, c in sorted(count.items())]
    text = (f"有部署文件的项目：{projects} 个。文件：{'、'.join(f'{k} {n}' for k, n in kinds.items())}。列为没有检查：{missed} 项。\n\n"
            "| 规则 | 控制 | 项目数 | 阅读：成立 | 阅读：误报 | 程序核对：成立 | 程序核对：误报 | 没有判断 |\n|---|---|---|---|---|---|---|---|\n" + "\n".join(rows) + f"\n| 合计 | | | {cells(total)} |\n")
    (HERE / "results.md").write_text("# 结果\n\n由 `benchmark.py score` 生成，不要手工修改。\n\n" + text)
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

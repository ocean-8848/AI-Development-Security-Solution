"""K27 workflow audit: Dify DSL and n8n JSON. Follow untrusted input (T) to nodes that act (R), and look for a person in between."""
from __future__ import annotations

import json
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from inspection_runtime.data_types import printable
from inspection_runtime.finding_output import HIGH, LOW, MED, Found, files, path_check, read
from security_policies.redaction import SECRETS

_HUMAN = re.compile(r"human[-_]?input|approval|sendandwait", re.I)
_HEADER_KEY = re.compile(r"(?i)\bbearer\s+[a-z0-9._~+/-]{16,}|\b(x-)?api-key\b[\"\s:,]*(\"value\":\s*\")?[a-z0-9._-]{16,}")
_REF = re.compile(r"\{\{\s*#?([^}]*?)#?\s*\}\}")
_PRIVATE = re.compile(r"//(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|metadata\.|100\.100\.100\.200|\[?::1)", re.I)
_WRITE_WORD = re.compile(r"(?i)(send|post|create|update|delete|insert|write|execute|deploy|pay|transfer|refund|merge|push|发送|创建|更新|删除|写入|执行|部署|支付|转账|退款)")


@dataclass
class Node:
    id: str
    title: str
    kind: str                       # source, llm, human, act, code, store, other
    trust: str = ""                 # for a source: T1-T4
    risk: str = "R0"                # what the node can do
    text: str = ""                  # all configuration, for references and secrets
    why: str = ""
    data: dict = field(default_factory=dict, repr=False)


def _dify(d: dict) -> tuple[list[Node], list[tuple[str, str]]]:
    g = (d.get("workflow") or {}).get("graph") or {}
    out = []
    for n in g.get("nodes") or []:
        x = n.get("data") or {}
        t, title, text = str(x.get("type", "")), str(x.get("title", "")), json.dumps(x, ensure_ascii=False)
        node = Node(str(n.get("id")), title or t, "other", text=text, data=x)
        if t in ("start", "trigger-webhook", "trigger-plugin", "trigger-schedule", "trigger_webhook", "trigger_plugin", "trigger_schedule"):
            node.kind, node.trust = "source", "T4" if "webhook" in t or "plugin" in t else "T1" if "schedule" in t else "T2"
        elif t in ("knowledge-retrieval", "document-extractor", "datasource"):
            node.kind, node.trust = "source", "T3"
        elif t in ("llm", "question-classifier", "parameter-extractor"):
            node.kind = "llm"
        elif t == "agent":
            node.kind, node.risk, node.why = "act", "R2", "Agent 节点自行选择工具"
        elif _HUMAN.search(t):
            node.kind = "human"
        elif t == "code":
            node.kind, node.risk, node.why = "code", "R2", "运行代码"
        elif t == "template-transform":
            node.kind, node.risk, node.why = "code", "R0", "Jinja2 模板"
        elif t == "http-request":
            write = str(x.get("method", "get")).lower() not in ("get", "head")
            node.kind, node.risk, node.why, node.trust = "act", "R2" if write else "R1", f"HTTP {str(x.get('method', 'get')).upper()}", "T4"
        elif t == "tool":
            name = f"{x.get('provider_name', '')}.{x.get('tool_name', '')}"
            write = bool(_WRITE_WORD.search(name))
            node.kind, node.risk, node.why, node.trust = "act", "R2" if write else "R1", f"工具 {name}", "T3"
        out.append(node)
    return out, [(str(e.get("source")), str(e.get("target"))) for e in g.get("edges") or []]


_N8N_WRITE = re.compile(r"(?i)\.(executeCommand|ssh|emailSend|gmail|slack|telegram|discord|postgres|mySql|mongoDb|redis|github|gitlab|jira|notion|googleSheets|awsS3|stripe|kubernetes|n8n|ftp|writeBinaryFile|readWriteFile|microsoft\w*)$")


def _n8n(d: dict) -> tuple[list[Node], list[tuple[str, str]]]:
    out, edges = [], []
    for n in d.get("nodes") or []:
        if n.get("disabled"):
            continue
        t, p = str(n.get("type", "")), n.get("parameters") or {}
        short = t.rsplit(".", 1)[-1]
        node = Node(str(n.get("name")), str(n.get("name")), "other", text=json.dumps(p, ensure_ascii=False), data=p)
        op = str(p.get("operation", ""))
        if re.search(r"(?i)webhook$|formTrigger|chatTrigger", short) and "respond" not in short.lower():
            node.kind, node.trust = "source", "T4"
        elif re.search(r"(?i)emailRead|gmailTrigger|rss|telegramTrigger|slackTrigger|githubTrigger|jiraTrigger", short):
            node.kind, node.trust = "source", "T4"
        elif _HUMAN.search(short) or op == "sendAndWait" or (short == "wait" and p.get("resume") == "form"):
            # A wait for some time or for a webhook is not a person.
            node.kind = "human"
        elif short in ("code", "function", "functionItem"):
            node.kind, node.risk, node.why = "code", "R2", "运行代码"
        elif short == "executeCommand" or short == "ssh":
            node.kind, node.risk, node.why = "act", "R3", "在主机上运行命令"
        elif short == "httpRequest":
            write = str(p.get("method", "GET")).upper() not in ("GET", "HEAD")
            node.kind, node.risk, node.why, node.trust = "act", "R2" if write else "R1", f"HTTP {str(p.get('method', 'GET')).upper()}", "T4"
        elif t.startswith("@n8n/n8n-nodes-langchain"):
            node.kind = "act" if short == "agent" else "llm"
            if short == "agent":
                node.risk, node.why = "R2", "Agent 节点自行选择工具"
        elif _N8N_WRITE.search("." + short):
            node.kind, node.risk, node.why = "act", "R2", f"{short} {op}".strip()
            if op in ("get", "getAll", "search", "select", "read"):
                node.risk, node.trust = "R1", "T3"
            elif op in ("delete", "deleteTable", "drop"):
                node.risk = "R3"
        out.append(node)
    for src, kinds in (d.get("connections") or {}).items():
        for kind, outputs in (kinds or {}).items():
            for branch in outputs or []:
                for c in branch or []:
                    edges.append((src, str(c.get("node"))))  # ai_tool edges point from the tool to the agent, so the data flows that way too
                    if kind == "ai_tool":
                        edges.append((str(c.get("node")), src))
    return out, edges


def _paths(nodes: dict[str, Node], edges: list[tuple[str, str]], start: str) -> dict[str, list[str]]:
    """Nodes reachable from start without passing a person. Value: the shortest path."""
    nxt = defaultdict(list)
    for a, b in edges:
        if a in nodes and b in nodes:
            nxt[a].append(b)
    seen, q = {start: [start]}, deque([start])
    while q:
        a = q.popleft()
        for b in nxt[a]:
            if b not in seen and nodes[b].kind != "human":
                seen[b] = seen[a] + [b]
                q.append(b)
    return seen


def _reads_internal(n: Node) -> bool:
    """A node whose result is company data: a knowledge base, a database or business tool that is only read, or a GET to a private address."""
    t = str(n.data.get("type", ""))
    if t in ("knowledge-retrieval", "datasource"):
        return True
    return n.kind == "act" and n.risk == "R1" and (n.trust == "T3" and t != "tool" or bool(_PRIVATE.search(str(n.data.get("url", "")))))


def _carries(n: Node, reached: dict[str, list[str]], edges: list[tuple[str, str]]) -> bool:
    """Does the configuration of this node use the result of a node that the data has reached?"""
    for ref in _REF.findall(n.text.replace('\\"', '"')):
        if re.search(r"\$(json|input|binary)\b", ref) and any(b == n.id and a in reached for a, b in edges):
            return True
        names = {ref.split(".")[0].strip(), *re.findall(r"""\$(?:node\[|\()\s*["']([^"']+)["']""", ref)}
        if names & (set(reached) - {n.id}):
            return True
    return False


def audit(data: dict, file: str) -> Found:
    f = Found()
    if "workflow" in data or data.get("kind") == "app":
        platform, (ns, edges) = "Dify", _dify(data)
        if not ns and (data.get("model_config") or {}).get("agent_mode", {}).get("enabled"):
            f.add("W009", MED, "Agent 模式的应用没有流程图，工具由模型自行选择", file, "agent_mode", "CLD-32")
        for v in (data.get("workflow") or {}).get("environment_variables") or []:
            if v.get("value") and (v.get("value_type") == "secret" or re.search(r"(?i)key|token|secret|password", str(v.get("name")))):
                f.add("W001", HIGH, "导出文件中有密钥", file, f"环境变量 {v.get('name')}", "CLD-33")
    elif "nodes" in data and "connections" in data:
        platform, (ns, edges) = "n8n", _n8n(data)
        if data.get("pinData"):
            f.add("W008", MED, "导出文件带有固定的测试数据，可能是真实数据", file, "、".join(data["pinData"]), "CLD-33")
    else:
        raise ValueError(f"不是 Dify DSL 或 n8n 导出文件：{file}")
    nodes = {n.id: n for n in ns}
    for n in ns:
        where = f"{platform} 节点「{printable(n.title, 40)}」"
        for name, rx in SECRETS:
            if rx.search(n.text.replace('\\"', '"')):
                f.add("W001", HIGH, "导出文件中有密钥", file, f"{where} {name}", "CLD-33")
                break
        else:
            auth = n.data.get("authorization") or {}
            if (auth.get("config") or {}).get("api_key") and "{{" not in str(auth["config"]["api_key"]) or _HEADER_KEY.search(n.text):
                f.add("W001", HIGH, "导出文件中有密钥", file, f"{where} 请求头或 authorization", "CLD-33")
        url = str(n.data.get("url", ""))
        if _REF.search(url) and re.match(r"\s*(=\s*)?(https?://)?\{\{", url):
            f.add("W002", HIGH, "请求地址由变量决定，可以用来访问内网（SSRF）", file, f"{where} {url}", "CLD-34")
        if _PRIVATE.search(url):
            f.add("W003", MED, "直接访问内网或元数据地址", file, f"{where} {url}", "CLD-34")
        if str(n.data.get("ssl_verify", "")).lower() == "false" or "allowUnauthorizedCerts\": true" in n.text:
            f.add("W004", MED, "关闭了证书校验", file, where, "CLD-34")
        code = str(n.data.get("code") or n.data.get("jsCode") or n.data.get("pythonCode") or n.data.get("functionCode") or "")
        if re.search(r"\bexec\(|\beval\(|subprocess|os\.system|child_process|__import__|new Function\(", code):
            f.add("W005", HIGH, "代码节点运行动态代码或系统命令", file, where, "CLD-31")
        # n8n leaves the field out when a webhook has no authentication.
        n8n_open = platform == "n8n" and n.kind == "source" and "authentication" not in n.data and "httpMethod" in n.data
        if n.trust == "T4" and (n.data.get("authentication") == "none" or n8n_open):
            f.add("W006", MED, "Webhook 没有鉴权", file, where, "CLD-34")
    best: dict[str, tuple] = {}
    for s in ns:
        if s.trust not in ("T2", "T3", "T4"):
            continue
        for target, path in _paths(nodes, edges, s.id).items():
            n = nodes[target]
            if target == s.id or n.risk < "R2":
                continue
            sev = HIGH if (s.trust == "T4" or n.risk == "R3") else MED
            if target not in best or (sev, s.trust) > best[target][:2]:
                best[target] = (sev, s.trust, path, n)
    for sev, trust, path, n in best.values():
        via_llm = any(nodes[p].kind == "llm" for p in path) or n.why.startswith("Agent")
        f.add("W007", sev if via_llm or trust == "T4" else LOW, f"{trust} 输入不经过人工就到达 {n.risk} 节点", file,
              " → ".join(printable(nodes[p].title, 30) for p in path) + f"（{n.why}）", "CLD-32")
    # Every step is below R2, but together they send company data out: a write to the outside, whatever the HTTP method (handbook chapter 07, section 4.0.5).
    done = set()
    for s in filter(_reads_internal, ns):
        reached = _paths(nodes, edges, s.id)
        for target, path in reached.items():
            n = nodes[target]
            if target == s.id or target in done or not n.why.startswith("HTTP ") or n.risk != "R1" or _PRIVATE.search(str(n.data.get("url", ""))):
                continue
            if _carries(n, reached, edges):
                done.add(target)
                f.add("W010", MED, "每一步都低于 R2，合起来把内部数据发到外部", file,
                      " → ".join(printable(nodes[p].title, 30) for p in path) + f"（{n.why}）", "AGT-03")
    return f


def load(text: str) -> dict:
    d = json.loads(text) if text.lstrip().startswith(("{", "[")) else yaml.safe_load(text)
    if not isinstance(d, dict):
        raise ValueError("工作流文件格式无效")
    return d


def check(path: Path, a=None) -> tuple[Found, list[str]]:
    f, n = Found(), 0
    for p in files(path, "*.yml", "*.yaml", "*.json"):
        try:
            data = load(read(p))
            f += audit(data, p.name if path.is_file() else str(p.relative_to(path)))
            n += 1
        except (ValueError, yaml.YAMLError):
            if path.is_file():
                raise ValueError("不是 Dify DSL 或 n8n 导出文件")
    return f, [f"检查了 {n} 个工作流"]


def arguments(p) -> None:
    path_check(p, check, "workflow")

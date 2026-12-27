"""K11 for AI applications: an audit of the key inventory, a check of application code, and provider usage against the gateway log."""
from __future__ import annotations

import csv
import re
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from human_approval import reviewers
from inspection_runtime.finding_output import CRIT, HIGH, LOW, MED, Found, conclude, files, read
from inspection_runtime.tool_links import MissingTool
from security_policies import application_source_rules
from .other_tools import assets

GATEWAY = "adss-model-gateway"
KEY = r"(?:(?![\w.]*(?:primary|foreign|sort|cache|partition|public|idempotency|object|dict)_?key)[\w.]*(?:api_?key|_key\b|secret|(?:access|auth|bearer|refresh)_?token|passw(?:or)?d|credential)\w*)"
ENV_KEY = r"(?:process\.env\.\w*(?:KEY|SECRET|TOKEN|PASSWORD)\w*|os\.(?:environ(?:\.get)?[\[(]|getenv\()[\"']\w*(?:KEY|SECRET|TOKEN|PASSWORD)\w*[\"'][\])])"
SECRET = f"(?:{ENV_KEY}|{KEY})"
CLIENT = re.compile(r"(?i)(^|/)(android|ios|miniprogram|miniapp|electron|renderer|extension|mobile|lib/screens)/|\.(swift|kt|dart|wxml|plist)$|(^|/)(strings\.xml|app\.json|manifest\.json|google-services\.json)$")
MODEL_SDK = re.compile(r"(?i)\b(openai|anthropic|langchain|llama_index|litellm|dashscope|zhipuai|genai|tool_calls?|mcp)\b")
# rule, severity, title, control, pattern
RULES = [
    ("APP02", HIGH, "把环境变量或密钥写进日志", "IAM-18", re.compile(
        rf"(?i)(?:console\.(?:log|error|info|debug)|print|log(?:ger|ging)?\.\w+)\([^\n]*(?:process\.env\b(?!\.)|os\.environ\b(?!\.get|\[)|{ENV_KEY}|(?<![\w\"'])(?:req(?:uest)?\.)?headers\b(?!\.get|\[)|\{{\s*{KEY}\s*\}}|,\s*{KEY}\s*\))")),
    ("APP03", HIGH, "把密钥放进提示或消息", "IAM-09", re.compile(
        rf"(?i)(?:content|system|prompt|instructions?)[\"']?\s*[:=]\s*f?[\"'`][^\n]*?(?:\$\{{|\{{)\s*{SECRET}\s*\}}")),
    ("APP05", MED, "把密钥放进网址。网址会进入代理日志和浏览器历史", "IAM-18", re.compile(rf"(?i)[?&](?:key|api_?key|token|access_token)=(?:\$\{{|\{{|[\"']\s*\+)\s*{SECRET}")),
    ("APP06", MED, "应用直接持有模型密钥，没有使用网关的短期令牌", "IAM-05", re.compile(
        rf"(?:OpenAI|AsyncOpenAI|Anthropic|AsyncAnthropic|AzureOpenAI)\((?![^)]*base_?url)[^)]*\)|(?:process\.env\.|getenv\([\"']|environ(?:\.get)?[\[(][\"']|^\s*(?:- )?)(?:OPENAI|ANTHROPIC|DEEPSEEK|DASHSCOPE|GEMINI|ZHIPU(?:AI)?|ARK|MOONSHOT)_API_KEY\b", re.M)),
    ("APP08", MED, "错误上报包含请求头和用户数据", "IAM-18", re.compile(r"send_?default_?pii[\"']?\s*[:=]\s*true", re.I)),
]
COLUMN = re.compile(r"(?im)^\s*[\"`]?((?:\w*(?:openai|anthropic|provider|llm|model|customer|tenant|user|byok)\w*_)?(?:api_?key|access_token|refresh_token|client_secret)\w*)[\"`]?\s+(?:text|varchar|character varying|json)")
ROUTE = re.compile(r"@\w+\.(?:post|get|route|api_route)\([^\n]*|export\s+(?:async\s+)?(?:function|const)\s+(?:POST|GET)\b|export\s+default\s+(?:async\s+)?function\s+handler|\b(?:app|router)\.(?:post|get|all)\([^\n]*")
CALL = re.compile(r"chat\.completions\.create|responses\.create|messages\.(?:create|stream)|/chat/completions|/v1/messages|generateContent|streamText\(|generateText\(")
AUTH = re.compile(r"(?i)depends\(|authoriz|authenticat|session|current_?user|get_?user|login_required|verify_|require_?(?:user|auth|login)|\bauth\(")
CHILD = re.compile(r"subprocess\.(?:run|Popen|check_output|call)\((?:[^()]|\([^()]*\))*\)|child_process|(?<![\w.])(?:exec|spawn)(?:Sync)?\((?:[^()]|\([^()]*\))*\)")


def source(text: str, rel: str) -> Found:
    from security_policies.secret_detection import IGNORE, scan_lines
    f, lines = Found(), text.splitlines()
    n = lambda pos: text.count("\n", 0, pos) + 1
    client = bool(CLIENT.search(rel)) or (bool(application_source_rules.CLIENT.search(rel)) and not application_source_rules.SERVER.search(rel) and not rel.endswith(".py"))
    for x in application_source_rules.source(text, rel):
        if x.rule in ("V010", "V011", "V012"):
            f.add("APP01", CRIT, "客户端代码中有密钥，或直接调用模型：" + x.title, rel, x.evidence, "IAM-17", x.line)
    for x, _ in scan_lines(text, rel):
        if client:
            f.add("APP07", CRIT, "安装包或页面中有密钥", rel, x.evidence, "IAM-17", x.line)
        else:
            f.add("APP11", HIGH, "代码或配置中有明文密钥", rel, x.evidence, "IAM-05", x.line)
    for rule, sev, title, control, rx in RULES:
        for m in rx.finditer(text):
            if not re.match(r"\s*(#|//|\*)", lines[n(m.start()) - 1]):
                f.add(rule, sev, title, rel, m[0][:120], control, n(m.start()))
                break
    if (m := ROUTE.search(text)) and CALL.search(text) and not AUTH.search(text):
        f.add("APP10", HIGH, "转发模型请求的接口没有看到登录检查。没有鉴权的代理等于公开密钥", rel, m[0][:120], "IAM-17", n(m.start()))
    if MODEL_SDK.search(text) and not rel.endswith((".md", ".sql")):
        for m in CHILD.finditer(text):
            if m[0] != "child_process" and not re.search(r"\benv\s*[=:]", m[0]):
                f.add("APP04", MED, "Agent 启动的子进程继承全部环境变量。只传入需要的变量", rel, m[0][:120], "IAM-18", n(m.start()))
                break
    if rel.endswith((".sql", ".prisma")):
        for m in COLUMN.finditer(text):
            if not re.search(r"(?i)hash|enc|cipher|ref|_id\b", m[1]):
                f.add("APP09", MED, "数据表看起来用明文保存密钥或用户令牌", rel, m[0].strip(), "IAM-20", n(m.start(1)))
    return Found(x for x in f if not IGNORE.search(lines[x.line - 1] if 0 < x.line <= len(lines) else ""))


def check(path: Path) -> tuple[Found, list[str]]:
    f, n, root = Found(), 0, path if path.is_dir() else path.parent
    for p in files(path, "*.py", "*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs", "*.vue", "*.svelte", "*.html", "*.sql", "*.prisma", "*.swift", "*.kt",
                   "*.java", "*.dart", "*.wxml", "*.plist", "*.xml",
                   "*.json", "*.y*ml", "*.toml", "*.ini", "*.properties", "*.env", ".env", ".env.*", "*.txt", "*.j2", "*.prompt", limit=20_000):
        if p.name.endswith((".example", ".sample", ".template")) or p.name in ("package-lock.json", "pnpm-lock.yaml"):
            continue
        n += 1
        f += source(read(p, 20_000_000), p.relative_to(root).as_posix())
    return f, [f"检查了 {n} 个文件", "这个检查看代码，不看运行环境。运行环境用 configuration-checks runtime，部署文件用 configuration-checks deployment，Git 历史用 credential-management scan <仓库目录> --history"]


def audit(now: float | None = None) -> Found:
    """Every key needs an owner, one application, one environment and a way to revoke it."""
    from . import credential_vault
    f, now, same = Found(), now or time.time(), defaultdict(list)
    for s in credential_vault.listing():
        name, add = s["name"], lambda r, sev, t, c, ev="": f.add(r, sev, t, s["name"], ev, c)
        if s["fp"]:
            same[s["fp"]].append(name)
        if s["state"] != "active":
            add("KEY09", HIGH, "已停用，还没有换成新值。确认它已在提供方吊销", "IAM-15")
            continue
        if s["tenant"]:
            if len(s["allow"]) > 1:
                add("KEY03", MED, "多个 Agent 可以使用同一个客户的密钥", "IAM-20", "、".join(s["allow"]))
            continue
        if miss := [k for k in ("asset", "env", "owner", "provider", "revoke") if not s.get(k)]:
            add("KEY01", MED, "清单不完整。事故时不知道找谁、到哪里吊销", "IAM-16", "缺少 " + "、".join(miss))
        if s.get("owner"):
            try:
                reviewers.get(s["owner"])
            except reviewers.PeopleError:
                add("KEY02", HIGH, "负责人已离职或不在通讯录。离职的人可能知道这个值，现在轮换", "IAM-21", s["owner"])
        try:
            if s.get("asset") and not assets().approved(s["asset"]):
                add("KEY10", MED, "对应的 AI 应用没有登记、没有批准，或已下线", "IAM-16", s["asset"])
        except MissingTool as e:
            add("KEY10", MED, "没有核对对应的 AI 应用是否批准", "IAM-16", f"{s['asset']}：{e}")
        if len(s["allow"]) > 1:
            add("KEY03", MED, "多个 Agent 共用一个密钥，无法定位来源，也无法单独吊销", "IAM-04", "、".join(s["allow"]))
        if GATEWAY in s["allow"] and not s.get("cap"):
            add("KEY04", MED, "模型密钥没有登记提供方的消费上限。泄露后没有损失上限", "IAM-19")
        if s["rotated"] < now - s["max_age_days"] * 86400:
            add("KEY05", MED, "超过轮换周期", "IAM-10", f"{(now - s['rotated']) / 86400:.0f} 天")
        if max(s["last_used"] or 0, s["created"] or s["rotated"]) < now - 90 * 86400:
            add("KEY06", LOW, "90 天没有使用，应该吊销", "IAM-13")
    for names in same.values():
        if len(names) > 1:
            f.add("KEY07", HIGH, "多个条目是同一个值。应用或环境没有真正分开", "、".join(names), "", "IAM-04")
    for s in credential_vault.ended_in_use():
        f.add("KEY08", CRIT, "还在使用已停用、泄露或吊销的密钥。写入新值", s["name"], "", "IAM-15")
    for o in credential_vault.retired():
        if o["state"] != "grace" or o["until"] < now:
            f.add("KEY08", CRIT if o["state"] == "leaked" else HIGH, "旧值还没有确认在提供方吊销，它仍然可以使用", o["name"], f"{o['id']}  提供方编号 {credential_vault.shown_number(o['upstream'])}", "IAM-10")
    return f


def reconcile(path: Path, tolerance: float = 0.1, floor: int = 1000) -> list[dict]:
    """Compare a provider export (day,key,tokens; UTC days; key = id at the provider or vault name) with the gateway log.

    Tokens that the provider charged and the gateway did not see mean a stolen key or a way around the gateway (IAM-22).
    """
    from . import credential_vault, key_matching
    from inspection_runtime.state_store import Audit, emit
    stored = credential_vault.listing()
    ids = {s["upstream"].removesuffix(key_matching.UNSURE): s["name"] for s in [*stored, *credential_vault.retired()] if s.get("upstream")}
    names = {s["name"] for s in stored}
    billed, seen = defaultdict(int), defaultdict(int)
    with Path(path).open(encoding="utf-8-sig", newline="") as fh:
        r = csv.DictReader(fh)
        if miss := {"day", "key", "tokens"} - set(r.fieldnames or []):
            raise ValueError(f"用量文件缺少列：{sorted(miss)}")
        for row in r:
            day = datetime.strptime(row["day"], "%Y-%m-%d").date().isoformat()
            billed[(day, ids.get(row["key"], row["key"]))] += int(row["tokens"])
    for e in Audit().read():
        if e.get("event") == "model_call" and e.get("key"):
            day = datetime.fromisoformat(e["time"]).astimezone(timezone.utc).date().isoformat()
            seen[(day, e["key"])] += e.get("tokens_in", 0) + e.get("tokens_out", 0)
    out = []
    for (day, key), n in sorted(billed.items()):
        if key not in names or n > seen[(day, key)] * (1 + tolerance) + floor:
            out.append({"day": day, "key": key, "billed": n, "gateway": seen[(day, key)], "registered": key in names})
            emit("key_usage_gap", "secrets", **out[-1])
    return out


def add_actions(s) -> None:
    for name, help in (("audit", "审计密钥清单：负责人、共用、超期、没有吊销的旧值"), ("app-check", "检查 AI 应用代码怎样使用密钥")):
        x = s.add_parser(name, help=help)
        if name == "app-check":
            x.add_argument("path", type=Path)
        x.add_argument("--format", choices=["text", "json"], default="text")
    x = s.add_parser("reconcile", help="把提供方的用量和网关日志对账。文件列：day,key,tokens")
    x.add_argument("path", type=Path)
    x.add_argument("--tolerance", type=float, default=0.1)


def _reconcile(a) -> int:
    gaps = reconcile(a.path, a.tolerance)
    for g in gaps:
        print(f"⛔ {g['day']}  {g['key']}  提供方 {g['billed']}，网关 {g['gateway']}" + ("" if g["registered"] else "，不在密钥清单中"))
    print(f"{len(gaps)} 处差异" + ("。运行 incident-response detection run 生成告警" if gaps else ""))
    return 2 if gaps else 0


def _app_check(a) -> int:
    found, notes = check(a.path)
    return conclude(found, "secrets", str(a.path), a.format, notes)


ACTIONS = {"audit": lambda a: conclude(audit(), "secrets", "密钥清单", a.format), "app-check": _app_check, "reconcile": _reconcile}

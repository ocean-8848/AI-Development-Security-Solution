"""K02 shadow AI discovery: proxy, DNS and egress logs against a catalogue and against the inventory (K01)."""
from __future__ import annotations

import csv
import io
import json
import re
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import assets
from .store import Audit, emit

_AI_WORD = re.compile(r"(?:^|[.-])(?:ai|gpt|llm|chatbot|copilot|agent)(?:[.-]|$)|\.ai$")


@lru_cache(maxsize=1)
def catalogue() -> list[dict]:
    return yaml.safe_load((Path(__file__).parent / "ai_services.yaml").read_text("utf-8"))


def service(host: str) -> dict | None:
    host = host.lower().rstrip(".")
    hits = [(len(d), s) for s in catalogue() for d in s["domains"] if host == d or host.endswith("." + d)]
    return max(hits, key=lambda h: h[0])[1] if hits else None


def sanctioned() -> set[str]:
    """Domains of approved SaaS, model and development tool assets."""
    return {d.lower() for a in assets.listing() if assets.approved(a["id"]) for d in a["card"].get("domains", [])}


# ---------- parsers: each yields (user, host, bytes up) ----------

def _squid(text: str):
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 8 and re.match(r"\d+\.\d+$", f[0]):
            url = f[6]
            host = url.rsplit(":", 1)[0] if f[5] == "CONNECT" else urlsplit(url).hostname
            yield (f[7] if f[7] != "-" else f[2]), host or "", int(f[4]) if f[4].isdigit() else 0


def _dnsmasq(text: str):
    for m in re.finditer(r"query\[(?:A|AAAA|HTTPS)\] (\S+) from (\S+)", text):
        yield m[2], m[1], 0


_FIELDS = {"user": ("user", "username", "cs-username", "src", "client", "c-ip"), "host": ("host", "domain", "cs-host", "dest_host", "url"),
           "up": ("bytes_up", "cs-bytes", "upload", "bytes_out", "sent")}


def _csv(text: str):
    r = csv.DictReader(io.StringIO(text))
    names = {(n or "").lower(): n for n in r.fieldnames or []}
    col = {k: next((names[a] for a in al if a in names), None) for k, al in _FIELDS.items()}
    if not col["user"] or not col["host"]:
        raise ValueError("CSV 需要用户列和域名列")
    for row in r:
        h = row[col["host"]] or ""
        up = row.get(col["up"] or "", "") or "0"
        yield row[col["user"]], (urlsplit(h).hostname or "") if "//" in h else h.split("/")[0].split(":")[0], int(up) if up.isdigit() else 0


def _egress(_: str = ""):
    for e in Audit().read():
        if e.get("event") == "egress":
            yield e.get("user") or e.get("agent") or "?", e["host"], e.get("bytes_up", 0)


def parse(text: str) -> list[tuple[str, str, int]]:
    head = text[:2000]
    if "query[" in head:
        return list(_dnsmasq(text))
    if re.match(r"\s*\d+\.\d+\s+\d+\s", head):
        return list(_squid(text))
    return list(_csv(text))


def report(events) -> dict:
    ok = sanctioned()
    allowed = lambda h: any(h == d or h.endswith("." + d) for d in ok)
    apps: dict[str, dict] = {}
    unknown: dict[str, set] = defaultdict(set)
    seen = 0
    for user, host, up in events:
        host = host.lower().rstrip(".")
        seen += 1
        s = service(host)
        if not s:
            if _AI_WORD.search(host) and not allowed(host):
                unknown[host].add(user)
            continue
        a = apps.setdefault(s["app"], {"app": s["app"], "category": s["category"], "risk": s["risk"], "approved": True, "users": set(), "requests": 0,
                                       "bytes_up": 0, "hosts": set()})
        a["approved"] &= allowed(host)
        a["users"].add(user)
        a["hosts"].add(host)
        a["requests"] += 1
        a["bytes_up"] += up
    out = sorted(apps.values(), key=lambda a: (a["approved"], -a["risk"], -a["bytes_up"]))
    for a in out:
        a["users"], a["hosts"] = sorted(a["users"]), sorted(a["hosts"])
    return {"events": seen, "apps": out, "unknown": {h: sorted(u) for h, u in sorted(unknown.items())}}


def blocklist() -> list[str]:
    """Catalogue domains that no approved asset covers."""
    ok = sanctioned()
    return sorted(d for s in catalogue() for d in s["domains"] if not any(d == o or d.endswith("." + o) for o in ok))


# ---------- tools on this computer ----------

_LOCAL = {"Claude Code": [".claude"], "Codex": [".codex"], "Gemini CLI": [".gemini"], "Cursor": [".cursor"], "Windsurf": [".codeium"],
          "Trae": [".trae", ".trae-cn"],
          "OpenCode": [".config/opencode", ".opencode"], "Qwen Code": [".qwen"], "CodeBuddy": [".codebuddy"], "ZCode": [".zcode"],
          "OpenClaw": [".openclaw", ".clawdbot", ".moltbot"],
          "Continue": [".continue"], "Ollama": [".ollama"], "Aider": [".aider.conf.yml"], "Goose": [".config/goose"]}


def local_tools(home: Path) -> list[dict]:
    """Looks only at whether a configuration folder exists. It opens no file."""
    devtools = {a["name"].lower() for a in assets.listing() if a["type"] == "devtool" and assets.approved(a["id"])}
    return [{"tool": t, "path": str(home / p), "approved": t.lower() in devtools} for t, ps in _LOCAL.items() for p in ps if (home / p).exists()]


def register(sub) -> None:
    p = sub.add_parser("shadow", help="K02 影子 AI 发现")
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("report", help="分析 Squid、dnsmasq 或 CSV 日志；不给文件时分析出站代理的记录")
    x.add_argument("log", type=Path, nargs="?")
    x.add_argument("--format", choices=["text", "json"], default="text")
    local = s.add_parser('local', help='macOS 本机只读盘点并保存快照')
    local.add_argument('--skill-dir', action='append', default=[], metavar='CLIENT=DIR', help='只读检查指定目录的一级子目录 SKILL.md')
    local.add_argument('--mcp-config', action='append', default=[], metavar='CLIENT=FILE', help='只读检查指定 JSON/TOML MCP 配置')
    local.add_argument('--model-config', action='append', default=[], metavar='CLIENT=FILE', help='仅盘点指定配置中的模型端点')
    local.add_argument('--policy', type=Path, help='可信管理员提供的版本规则 JSON')
    local.add_argument('--console', action='store_true', help='盘点后启动只读控制台')
    local.add_argument('--port', type=int, default=8795)
    fleet_parser = s.add_parser("fleet", help="只读汇总授权终端快照，反查组件影响范围")
    fleet_parser.add_argument("batch", type=Path)
    fleet_parser.add_argument("--observed", help="指定带时区的采集时间并保存批次")
    for parser in (local, fleet_parser):
        parser.add_argument('--check-result', action='append', default=[], metavar='DEVICE,CLIENT,KEY,MODULE=FILE', help='关联静态检查 JSON 结果')
    s.add_parser('risks', help='输出风险体检报告 JSON').add_argument('--batch', type=int)
    s.add_parser("history", help="查询盘点、变化与工单")
    task = s.add_parser("assign", help="分派移除工单")
    for field in ('device', 'key', 'owner', 'due'):
        task.add_argument(field)
    verify = s.add_parser("retest", help="复测移除工单")
    verify.add_argument("ticket", type=int)
    verify.add_argument("reviewer")
    s.add_parser("blocklist", help="输出未批准服务的域名")
    s.add_parser("host", help="列出本机安装过的 AI 工具")

    def run(a) -> int:
        if a.action == 'risks':
            from .fleet_risk import command
            return command(a)
        if a.action == 'local':
            from . import fleet_local
            return fleet_local.run(a)
        if a.action in ('assign', 'history', 'retest'):
            from .fleet_history import command
            return command(a)
        if a.action == "fleet":
            from . import fleet
            return fleet.run(a)
        if a.action == "blocklist":
            print("\n".join(blocklist()))
        elif a.action == "host":
            for t in local_tools(Path.home()):
                print("✅ 已批准" if t["approved"] else "🟡 未登记", t["tool"], t["path"])
        else:
            r = report(parse(a.log.read_text("utf-8", "replace")) if a.log else _egress())
            bad = [x for x in r["apps"] if not x["approved"]]
            emit("shadow_report", "shadow", events=r["events"], unapproved=[x["app"] for x in bad], unknown=len(r["unknown"]))
            if a.format == "json":
                print(json.dumps(r, ensure_ascii=False, indent=2))
            else:
                for x in r["apps"]:
                    print(f"{'✅' if x['approved'] else '⛔'} {x['app']:<18}{x['category']:<12}风险 {x['risk']}  用户 {len(x['users'])}  请求 {x['requests']}  上传 {x['bytes_up'] / 1e6:.1f} MB")
                for h, u in r["unknown"].items():
                    print(f"❓ {h}  用户 {len(u)}（不在目录中，名称像 AI 服务）")
            return 1 if bad or r["unknown"] else 0
        return 0
    p.set_defaults(fn=run)

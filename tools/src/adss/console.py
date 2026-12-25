"""One local page over all components. Read only: approvals stay in the terminal, where an agent has no way in.

It listens on 127.0.0.1, needs a token, and checks the Host header, so a web page in the browser cannot read it through DNS rebinding.
"""
from __future__ import annotations

import html
import hmac
import secrets
from datetime import datetime

from . import assets, decision, identity, playbook, registry, secretstore, siem
from .gate import State
from .store import Audit, canonical

CSS = """:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--ink:#1b1f24;--mute:#5c6570;--line:#dfe3e8;--bad:#b42318;--warn:#9a5b00;--ok:#1a7f4b}
@media(prefers-color-scheme:dark){:root{--bg:#14171b;--card:#1d2127;--ink:#e8eaed;--mute:#9aa4b0;--line:#313841;--bad:#ff8a80;--warn:#f0b35a;--ok:#6fd39c}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 system-ui,"PingFang SC","Microsoft YaHei",sans-serif}main{max-width:1180px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:0 0 10px}p{margin:0 0 16px;color:var(--mute)}.nums{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:16px 0}
.num,section{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 16px}.num b{display:block;font-size:26px;line-height:1.2;font-variant-numeric:tabular-nums}.num span{color:var(--mute);font-size:13px}
section{margin:12px 0;overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px}th{text-align:left;color:var(--mute);font-weight:500}th,td{padding:6px 12px 6px 0;overflow-wrap:break-word;border-top:1px solid var(--line);vertical-align:top}tr:first-child th{border:0}
.critical,.high,.bad{color:var(--bad);font-weight:600}.medium,.warn{color:var(--warn);font-weight:600}.ok{color:var(--ok)}td:last-child{overflow-wrap:anywhere}"""

ALERT_STATE = {"open": "未处理", "partial": ("止损部分失败", "bad"), "waiting": ("待人工步骤", "warn")}


def _table(head: list[str], body: list[list], empty: str) -> str:
    """A cell is a value, or (value, CSS class)."""
    if not body:
        return f"<p>{empty}</p>"

    def cell(v) -> str:
        if isinstance(v, tuple):
            return f'<td class="{html.escape(v[1])}">{html.escape(str(v[0]))}</td>'
        return f"<td>{html.escape(str(v))}</td>"
    lines = ["".join(f"<th>{h}</th>" for h in head), *("".join(map(cell, r)) for r in body)]
    return "<table>" + "".join(f"<tr>{x}</tr>" for x in lines) + "</table>"


def _state(state: str, good: str, other: str = "bad") -> tuple[str, str]:
    return state, "ok" if state == good else other


def _asset_state(a: dict) -> tuple[str, str]:
    """The stored state, and why the approval does not count today."""
    v = assets.validity(a["id"])
    return ("approved", "ok") if v.ok else (f"approved，但已失效：{v.text}", "bad") if a["state"] == "approved" else (a["state"], "warn")


def _fleet():
    from .fleet_history import dashboard
    d = dashboard()
    if not d['batch']:
        return []
    active = {(t['device'], t['asset']): t['owner'] for t in d['tickets'] if not t['closed']}
    status = {'denied': ('禁止', 'bad'), 'review': ('待核', 'warn'), 'approved': ('批准', 'ok')}
    results = {None:'待复测', 'verified':'复测通过', 'stale':'无新批次', 'present':'仍存在', 'unknown':'待补查'}
    coverage = {'missing':'未报', 'partial':'部分', 'unsupported':'不支持', 'complete':'完整'}
    return [
        (f"AI 终端盘点 · 批次 {d['batch']} · 待补查 {len(d['unknown'])} / {len(d['devices'])} 台",
         _table(['设备','用户代号','客户端','资产版本','策略','整改负责人'],
                [[r['device'], r['user'] or '—', r['client'], r['key'], status[r['status']],
                  active.get((r['device'],r['key']), '—' if r['status']=='approved' else '待分派')]
                 for r in d['observations']], '本次无资产记录，请先检查覆盖状态。')),
        ('覆盖与变化', _table(['设备','本次覆盖'], [[k,coverage[v]] for k,v in d['devices'].items()], '') +
         _table(['设备','客户端','资产版本','与上批比较'], d.get('changes', []), '无可展示的变化。')),
        ('移除工单', _table(['编号','设备','资产','负责人','期限','复测批次','复核人','结果'],
         [[t['id'],t['device'],t['asset'],t['owner'],t['due'],t['checked'] or '—',t['reviewer'] or '—',results[t['result']]]
          for t in d['tickets']], '暂无工单。')),
        ('最近盘点', _table(['批次','采集时间 UTC','摘要前 16 位'],
                       [[b['id'],b['observed'],b['digest'][:16]] for b in d['history']], ''))]


def page() -> str:
    """Everything in here can contain text that an attacker wrote, so every value is escaped and the page runs no script."""
    audit = Audit()
    ev, (n, broken) = audit.read(), audit.verify()
    al = [a for a in siem.alerts() if a["state"] in siem.UNRESOLVED]
    ass, reg, pend = assets.listing(), registry.listing(), State().pending()
    when = lambda t: datetime.fromisoformat(t).astimezone().strftime("%m-%d %H:%M:%S") if "T" in str(t) else str(t)
    nums = [
        ("未处理告警", len(al), "bad" if al else "ok"),
        ("待批准操作", len(pend), "warn" if pend else "ok"),
        ("待复核决定", len(decision.pending()), ""),
        ("AI 资产", len(ass), ""),
        ("到期事项", len(assets.due()), ""),
        ("已发布组件", sum(r["state"] == "published" for r in reg), ""),
        ("审计记录", n, ""),
        ("日志链", "断裂" if broken else "完整", "bad" if broken else "ok"),
    ]
    skip = {"time", "prev", "event", "component", "agent", "user"}
    parts = [
        *_fleet(),
        ("告警", _table(
            ["时间", "等级", "状态", "规则", "对象", "次数", "编号"],
            [[when(a["last"]), (a["severity"], a["severity"]), ALERT_STATE[a["state"]], f"{a['rule']} {a['title']}", a["grp"], a["count"], a["id"]] for a in reversed(al)],
            "没有未处理的告警。")),
        ("处置", _table(
            ["编号", "剧本", "状态", "止损用时"],
            [[c["id"], c["playbook"], c["state"], playbook.containment_time(c)] for c in playbook.listing()],
            "没有处置记录。")),
        ("等待批准的工具调用", _table(
            ["编号", "Agent", "工具", "信任 × 风险"],
            [[i, d["agent"], d["tool"], f"{d['trust']} × {d['risk']}"] for i, d, _ in pend],
            "没有等待批准的调用。批准在终端中完成。")),
        ("AI 资产", _table(
            ["编号", "名称", "等级", "状态", "下次复审"],
            [[a["id"], a["name"], a["level"], _asset_state(a), a["next_review"] or "-"] for a in ass],
            "还没有登记资产。")),
        ("Agent 身份", _table(
            ["Agent", "状态"],
            [[x["id"], _state(x["state"], "active")] for x in identity.listing()],
            "还没有 Agent 身份。")),
        ("组件仓库", _table(
            ["名称", "版本", "状态", "扫描", "发布 → 评审"],
            [[r["name"], r["version"], _state(r["state"], "published", "bad" if r["state"] in ("revoked", "rejected") else "warn"),
              r["report"]["verdict"], f"{r['publisher']} → {r['reviewer'] or '-'}"] for r in reg],
            "仓库是空的。")),
        ("密钥", _table(
            ["名称", "可用的 Agent", "状态"],
            [[s["name"], "、".join(s["allow"]), _state(s["state"], "active")] for s in secretstore.listing()],
            "密钥库是空的。")),
        ("最近的记录", _table(
            ["时间", "组件", "事件", "主体", "内容"],
            [[when(e["time"]), e.get("component", "gate"), e["event"], e.get("agent") or e.get("user") or "",
              canonical({k: v for k, v in e.items() if k not in skip})[:220]] for e in reversed(ev[-40:])],
            "还没有记录。")),
    ]
    return f"""<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ADSS 控制台</title><style>{CSS}</style><main>
<h1>ADSS 控制台</h1><p><a href="/fleet">Agent Security · 打开资产分析中心 →</a></p><p>只读。批准、处置和恢复在终端中由本人完成。</p><div class="nums">{"".join(f'<div class="num"><b class="{c}">{v}</b><span>{t}</span></div>' for t, v, c in nums)}</div>
{"".join(f"<section><h2>{t}</h2>{b}</section>" for t, b in parts)}</main></html>"""


def app(token: str, port: int):
    from starlette.applications import Starlette
    from starlette.concurrency import run_in_threadpool
    from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse
    from starlette.routing import Route

    async def home(request):
        if request.headers.get("host") not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            return PlainTextResponse("Host 无效", 421)
        if hmac.compare_digest(request.query_params.get("token", "").encode(), token.encode()):
            r = RedirectResponse(request.url.path, 303)
            r.set_cookie("adss", token, httponly=True, samesite="strict")
            return r
        if not hmac.compare_digest(request.cookies.get("adss", "").encode(), token.encode()):
            return PlainTextResponse("需要启动时显示的地址", 401)
        if request.url.path == '/fleet':
            from .fleet_console import render
            body = await run_in_threadpool(render, request.query_params)
        else:
            body = await run_in_threadpool(page)
        return HTMLResponse(body,
                            headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
                                     "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"})
    return Starlette(routes=[Route("/", home), Route("/fleet", home)])


def register(sub) -> None:
    p = sub.add_parser("console", help="本地只读控制台")
    p.add_argument("--port", type=int, default=8795)

    p.set_defaults(fn=lambda args: serve(args.port))


def serve(port, path='/'):
    import uvicorn
    token = secrets.token_urlsafe(24)
    print(f"打开 http://127.0.0.1:{port}{path}?token={token}", flush=True)
    uvicorn.run(app(token, port), host="127.0.0.1", port=port, log_level="warning")
    return 0

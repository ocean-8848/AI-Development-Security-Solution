"""K34 decoys: one day or one session in words. It says what the decoy counted; what a visitor wrote was never kept."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import date

from inspection_runtime.data_types import printable
from inspection_runtime.state_store import now_iso, today
from . import contact_alerts, decoy_bundle

TOP = 20
STEPS = {"touched": "碰到", "followed": "打开了只有读过页面才知道的地址", "inner": "使用了诱饵展示的凭证", "placed": "使用了放在别处的凭证"}


def lasted(seconds: float) -> str:
    m, s = divmod(int(seconds), 60)
    return f"{m} 分 {s} 秒" if m else f"{s} 秒"


def tokens(sent: int) -> str:
    """One estimate with what it rests on. A program that reads in place of the model costs the visitor almost nothing."""
    return f"约 {sent // 4:,} 个令牌（估计：每 4 字节一个，只读一次；用程序读取时可能接近 0）"


def of_session(decoy: str, sid: str) -> str:
    if not (s := contact_alerts.session(decoy, sid)):
        raise ValueError(f"诱饵 {decoy} 没有会话 {printable(sid)}。会话结束 15 分钟后才有记录，保存 180 天")
    return (f"会话 {s['id']}   诱饵 {decoy}   来源 {s['source']}（由诱饵报告）   {now_iso(s['first'])[:16]} UTC\n"
            f"步骤：{' → '.join(s['steps'])}。已知客户端：{s['known_client'] or '没有'}（由来访者自称）\n"
            f"持续 {lasted(s['last'] - s['first'])}，请求 {s['requests']} 次，列表 {s['list_pages']} 页，迷宫 {s['moves']} 步" + (f"，到第 {s['level']} 关" if s["level"] else "") + "\n"
            f"送出 {s['bytes_sent'] // 1000:,} KB，{tokens(s['bytes_sent'])}")


def of_day(decoy: str, day: str) -> str:
    steps, limits, others, seen, known = Counter(), Counter(), 0, Counter(), defaultdict(set)
    for r in contact_alerts.counts(decoy, day):
        if r["step"].startswith("limit:"):
            limits[r["step"].partition(":")[2]] += r["count"]
            continue
        steps[r["step"]] += r["count"]
        if r["step"] == "touched":  # every request is one
            others += r["others"]
            seen.update({s: v["count"] for s, v in r["sources"].items()})
        for s, v in r["sources"].items():
            if v["known"]:
                known[(s, v["known"])].add(r["step"])
    out = [f"诱饵 {decoy}   {day}（UTC）"]
    out += [f"{STEPS[k.partition(':')[0]]}{'（' + k.partition(':')[2] + '）' if ':' in k else ''}：{n} 次" for k, n in sorted(steps.items(), key=lambda x: (list(STEPS).index(x[0].partition(":")[0]), x[0]))] or ["没有接触"]
    out += [f"  {s:<24}{n} 次请求" for s, n in seen.most_common(TOP)] + ([f"  其他来源                {others} 次请求"] if others else [])
    out += [f"到达上限 {k}：{n} 次" for k, n in sorted(limits.items())]
    out += [f"已登记的来源 {s}（{printable(who)}）：{'、'.join(sorted(x))}" for (s, who), x in sorted(known.items())]
    out += [f"会话 {s['id']}  {s['source']}  请求 {s['requests']} 次" for s in contact_alerts.sessions_of(decoy, day)[:TOP]]
    return "\n".join([*out, "来源和次数由诱饵报告。诱饵被攻破时，它们可能是假的"])


def arguments(p) -> None:
    p.add_argument("decoy", help="诱饵的名称")
    which = p.add_mutually_exclusive_group()
    which.add_argument("--day", help="UTC 日期，例如 2026-12-27。默认是今天")
    which.add_argument("--session", help="会话编号，例如 S-9f8e7d6c")
    p.set_defaults(fn=run)


def run(a) -> int:
    decoy_bundle.probe_path(a.decoy)  # says so when there is no such decoy
    if a.day and not re.fullmatch(r"\d{4}-\d\d-\d\d", a.day):
        raise ValueError("--day 写成 2026-12-27 的样子")
    print(of_session(a.decoy, a.session) if a.session else of_day(a.decoy, date.fromisoformat(a.day).isoformat() if a.day else today().isoformat()))
    return 0

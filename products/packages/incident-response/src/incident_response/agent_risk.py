"""K12 risk summary of each agent, with every reason. A report only: nothing is blocked or changed here.

Three parts: exposure (gaps of the asset card), reach (what the grants allow) and runtime (alerts). Two rules keep it honest:
configuration alone never gives more than medium, and repeats of one alert count once. Nothing is added up, so there is no score
to argue about: the level follows from the worst reasons, and the report says which ones.
"""
from __future__ import annotations

import json
import re
import time

from execution_control.agent_stop import StopControl
from human_approval import reviewers
from inspection_runtime.data_types import printable
from . import event_detection
from .other_tools import assets, identities

LEVELS = ["low", "medium", "high"]
LABEL = {"low": "低", "medium": "中", "high": "高"}
CONFIRMED_DAYS = 30
_READS = {"read", "list", "get", "view", "search", "query"}


def _worst(reasons: list[dict]) -> str:
    return max((r["level"] for r in reasons), key=LEVELS.index, default="low")


def _r(level: str, text: str) -> dict:
    return {"level": level, "text": text}


def exposure(row: dict) -> list[dict]:
    out = []
    if not reviewers.active(row["owner"]):
        accepted_gap = reviewers.exception_until("identity", row["id"], row["owner"])
        out.append(_r("medium", "负责人已离开，" + ("在已批准的例外期内，仍可使用" if accepted_gap else "身份不能取得令牌，先移交或停用")))
    try:
        a = assets().get(row["asset"])
    except assets().AssetError:
        return [*out, _r("medium", f"资产清单中没有 {row['asset']}")]
    card = a["card"]
    if not (v := assets().validity(a["id"])).ok:
        out.append(_r("medium", f"资产的批准现在无效：{v.text}"))
    accepted = {r["control"]: r["expires"] for r in a["risks"] if r["in_force"]}
    for p in assets().problems(card):
        control = p.rpartition("（")[2].rstrip("）")
        out.append(_r("low", f"{p}；风险已接受，{accepted[control]} 到期") if control in accepted
                   else _r("high" if control in ("AGT-07", "AGT-08") else "medium", p))
    if card.get("public", True):
        out.append(_r("medium", "面向公众开放"))
    if card.get("reads_t4", True):
        out.append(_r("low", "读取外部不可信内容（T4），可能被注入"))
    return out


def reach(row: dict) -> list[dict]:
    grants, out = json.loads(row["grants"]), []
    # The last word of a scope says what it does. A word we do not know counts as a change.
    changes = sorted(f"{aud} {s}" for aud, ss in grants.items() for s in ss if re.split(r"[:._/-]", s)[-1] not in _READS)
    if changes:
        out.append(_r("medium", f"能修改数据或执行操作：{'、'.join(changes[:5])}{f' 等 {len(changes)} 项' if len(changes) > 5 else ''}"))
    if len(grants) >= 5:
        out.append(_r("medium", f"能访问 {len(grants)} 个系统"))
    try:
        card = assets().get(row["asset"])["card"]
    except assets().AssetError:
        card = {}
    data, op = card.get("max_data_level", "L4"), card.get("max_operation_level", "R3")
    if data >= "L3" or op >= "R2":
        out.append(_r("medium", f"资产卡片：数据最高 {data}，操作最高 {op}"))
    if row["mode"] == "service" and grants:
        out.append(_r("low", "使用服务身份：没有用户在场"))
    if n := identities().open_elevations(row["id"]):
        out.append(_r("medium", f"有 {n} 项还没有使用的临时权限"))
    return out


def _of(name: str, ids: set[str]) -> str:
    """The shared gateway writes `<agent>:<person>` as the agent name. An exact name wins."""
    head = name.partition(":")[0]
    return head if name not in ids and head in ids else name


def _alerts(ids: set[str]) -> dict[str, dict[str, dict]]:
    """agent -> rule -> one reason. Ten alerts of one rule are one reason with a number."""
    bad = event_detection.confirmed(time.time() - CONFIRMED_DAYS * 86400)
    out: dict[str, dict[str, dict]] = {}
    for a in event_detection.alerts():
        sure = a["id"] in bad
        if not sure and a["state"] not in (*event_detection.UNRESOLVED, "handled"):
            continue
        level = "high" if sure or a["severity"] in ("high", "critical") else a["severity"]
        if a["state"] == "handled" and not sure:
            level = "low"
        ev = [e for e in a["evidence"] if isinstance(e, dict)]
        for agent in {_of(str(e["agent"]), ids) for e in ev if e.get("agent")}:
            mine = [e for e in ev if e.get("agent") and _of(str(e["agent"]), ids) == agent]
            r = out.setdefault(agent, {}).setdefault(a["rule"], {"level": "low", "alerts": [], "title": a["title"], "sure": False, "outside": True,
                                                                 "open": False})
            r["level"] = max(r["level"], level, key=LEVELS.index)
            r["alerts"].append(a["id"])
            r["sure"] |= sure
            r["open"] |= a["state"] in event_detection.UNRESOLVED
            r["outside"] &= all(e.get("component") == "external" for e in mine)
    return out


def _runtime(found: dict[str, dict]) -> list[dict]:
    out = []
    for rule, r in sorted(found.items()):
        notes = [t for ok, t in ((len(r["alerts"]) > 1, f"{len(r['alerts'])} 条告警，只算一次"), (r["sure"], "人工确认为真实攻击"),
                                 (not r["open"] and not r["sure"], "已处置，还没有结论"), (r["outside"], "证据来自外部导入的事件")) if ok]
        out.append({**_r(r["level"], f"{rule} {r['title']}（{'；'.join([r['alerts'][-1], *notes])}）"), "rule": rule, "alerts": r["alerts"]})
    return out


def judge(exp: list[dict], rea: list[dict], run: list[dict]) -> tuple[str, str]:
    """The level and the one sentence that explains it."""
    e, g, r = _worst(exp), _worst(rea), _worst(run)
    if r == "high":
        return "high", "有高危告警，或人工确认的攻击"
    if r == "medium" and e != "low" and g != "low":
        return "high", "有中危告警，同时有配置缺口，影响范围也不小"
    if r == "medium":
        return "medium", "有中危告警"
    if "high" in (e, g):
        return "medium", "只有配置问题，没有中危以上的告警，所以最高为中"
    if "medium" in (e, g):
        return "medium", "有配置问题或较大的影响范围，没有中危以上的告警"
    return "low", "没有中级以上的原因"


def report(agent: str | None = None) -> dict:
    everyone = identities().listing()
    ids = {r["id"] for r in everyone}
    if agent is not None and agent not in ids:
        raise identities().IdentityError(f"Agent 身份不存在：{printable(agent, 60)}")
    found, out, st = _alerts(ids), [], StopControl()
    for row in everyone:
        if agent not in (None, row["id"]):
            continue
        parts = exposure(row), reach(row), _runtime(found.get(row["id"], {}))
        level, why = judge(*parts)
        state = "stopped" if st.killed(row["id"]) is not None else row["state"]
        out.append({"agent": row["id"], "owner": row["owner"], "state": state, "level": level, "why": why,
                    "exposure": parts[0], "reach": parts[1], "runtime": parts[2]})
    out.sort(key=lambda x: (-LEVELS.index(x["level"]), x["agent"]))
    # An agent without an identity is not in the list above. Leaving it out silently would hide the worst case.
    return {"agents": out, "unregistered": [] if agent else sorted(set(found) - ids)}


def _show(agent: str | None, as_json: bool) -> int:
    r = report(agent)
    if as_json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0
    for x in r["agents"]:
        print(f"[{LABEL[x['level']]}] {printable(x['agent'])}  负责人 {printable(x['owner'])}  {x['state']}\n    {x['why']}")
        for name, key in (("暴露面", "exposure"), ("影响范围", "reach"), ("告警", "runtime")):
            for y in x[key]:
                print(f"    {name} [{LABEL[y['level']]}] {printable(y['text'], 300)}")
    if r["unregistered"]:
        print(f"⚠️ 有告警，但没有登记身份：{'、'.join(printable(n, 60) for n in r['unregistered'])}")
    print("只供人判断，不自动拦截。告警取自最近一次 incident-response detection run；没有运行过检测时，“没有告警”不代表安全")
    return 0


def arguments(p) -> None:
    p.add_argument("agent", nargs="?", help="Agent 的编号；不写时列出全部")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=lambda a: _show(a.agent, a.json))

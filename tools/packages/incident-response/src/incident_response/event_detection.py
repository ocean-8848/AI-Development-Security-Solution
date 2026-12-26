"""K16 detection: rules over the shared audit log, alerts with evidence, check for silent sources, OpenTelemetry export."""
from __future__ import annotations

import json
import re
import time
import unicodedata
from collections import defaultdict
from pathlib import Path

import yaml

from human_approval import reviewers
from inspection_runtime.data_types import printable
from inspection_runtime.state_store import Audit, canonical, db, emit, joined, rows, sha, timestamp, today
from inspection_runtime.tool_links import MissingTool
from . import alert_outlet, violation_cases
from .other_tools import assets

SCHEMA = """CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY, rule TEXT, title TEXT, severity TEXT, grp TEXT, first TEXT, last TEXT, count INTEGER, evidence TEXT, playbook TEXT, state TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS alert_verdicts(id TEXT PRIMARY KEY, verdict TEXT, person TEXT, at REAL);
CREATE TABLE IF NOT EXISTS alert_assets(alert TEXT, asset TEXT, since REAL, state TEXT, fix TEXT, evidence TEXT, person TEXT, at REAL, PRIMARY KEY(alert, asset));"""
SETTLED = ("已销账", "已停用")
# What a person still has to work on. "partial": a containment step failed. "waiting": a manual step is not done. The other states are
# "handled" (every step of the playbook is done), "closed" and "auto_closed" (somebody wrote a conclusion).
HISTORY = 30 * 86400
UNRESOLVED = ("open", "partial", "waiting")
_RANK = ["low", "medium", "high", "critical"]
TYPES = {"match", "count", "distinct", "sum", "sequence", "spike", "new_value", "unregistered_model", "silence"}


def load(path: Path | None = None) -> list[dict]:
    rs = yaml.safe_load((path or Path(__file__).parent / "resources/event_detection_rules.yaml").read_text("utf-8"))
    for r in rs:
        if r.get("type") not in TYPES or not r.get("id"):
            raise ValueError(f"检测规则无效：{r.get('id')}")
        ext = r.get("external", [])
        if not isinstance(ext, list) or not all(isinstance(x, str) and x for x in ext):
            raise ValueError(f"检测规则无效：{r['id']} 的 external 必须是事件名列表")
    return rs


def external_events(rule_file: Path | None = None) -> set[str]:
    """Event names that `detection ingest` may write: the ones a rule says come from outside. Everything else is ours to write."""
    return {x for r in load(rule_file) for x in r.get("external", [])}


def _one(want, have, event: dict) -> bool:
    if isinstance(want, list):
        return have in want
    if not isinstance(want, dict):
        return have == want
    for op, v in want.items():
        if op == "gte" and not (have is not None and type(have) is type(v) and have >= v):
            return False
        if op == "lte" and not (have is not None and type(have) is type(v) and have <= v):
            return False
        if op == "contains" and v not in (have if isinstance(have, str) else canonical(have or [])):
            return False
        if op == "nonempty" and bool(have) is not v:
            return False
        if op == "not" and (have in v if isinstance(v, list) else have == v):
            return False
        if op == "differs_from" and str(have) == str(event.get(v)):
            return False
        if op not in ("gte", "lte", "contains", "nonempty", "not", "differs_from"):
            raise ValueError(f"未知的条件：{op}")
    return True


def matches(where: dict, e: dict) -> bool:
    return any(matches(w, e) for w in where["any"]) if "any" in where else all(_one(v, e.get(k), e) for k, v in where.items())


def _ts(e: dict) -> float:
    """When it happened. An import of a gateway log writes the calls of days at once, each with its own time."""
    return min(timestamp(e["time"]), timestamp(e["called_at"])) if e.get("event") == "gateway_use" and e.get("called_at") else timestamp(e["time"])


def _field(e: dict, name: str):
    return e.get("tokens_in", 0) + e.get("tokens_out", 0) if name == "tokens" else e.get(name)


def evaluate(rule: dict, events: list[dict], now: float) -> list[tuple[str, list[dict]]]:
    """Returns (group, evidence). One burst gives one result."""
    t, out = rule["type"], []
    if t != "silence":
        # Events from `detection ingest` are not written by our components: they must not match or teach a rule that trusts our
        # own fields, such as the UC-06 baseline of known hosts. A rule reads only the outside events it names in `external`.
        ext = set(rule.get("external", []))
        events = [e for e in events if e.get("component") != "external" or e.get("event") in ext]
    if each := rule.get("each"):
        events = [x for e in events for x in _apart(e, each)]
    if t == "silence":
        day, per = 86400, defaultdict(lambda: [0, 0])
        for e in events:
            age = now - _ts(e)
            if 0 <= age < day:
                per[e.get("component", "gate")][0] += 1
            elif age < 8 * day:
                per[e.get("component", "gate")][1] += 1
        # A source with few events a day is quiet by nature, so it needs at least ten a day to count.
        for c, (n, past) in per.items():
            if (mean := past / 7) >= 10 and n < mean * rule["ratio"]:
                out.append((c, [{"last_24h": n, "daily_mean": round(mean, 1)}]))
        return out
    if t == "sequence":
        a, b = rule["steps"]
        seen: dict[str, dict] = {}
        for e in events:
            if not (g := _group(rule, e)):
                continue
            if g in seen and matches(b, e) and _ts(e) - _ts(seen[g]) <= rule["window"]:
                out.append((g, [seen.pop(g), e]))
            if matches(a, e):
                seen[g] = e
        return out
    by: dict[str, list[dict]] = defaultdict(list)
    for e in events:
        # What happened is worth an alert also when the event does not say to whom. Only the rules that count or compare need the group.
        if matches(rule["where"], e) and (g := _group(rule, e) or (f"没有 {'、'.join(rule['group'])}" if t == "match" and rule.get("group") else "")):
            by[g].append(e)
    for g, es in by.items():
        if t == "match":
            out.append((g, es))
        elif t in ("count", "distinct", "sum"):
            out += [(g, burst) for burst in _bursts(rule, es)]
        elif t == "spike":
            hour = [e for e in es if now - _ts(e) < 3600]
            past = sum(_field(e, rule["field"]) or 0 for e in es if 3600 <= now - _ts(e) < 7 * 86400)
            used = sum(_field(e, rule["field"]) or 0 for e in hour)
            if used > max(rule["floor"], past / 167 * rule["factor"]):
                out.append((g, hour))
        elif t == "new_value":
            known: set = set()
            for i, e in enumerate(es):
                v = e.get(rule["field"])
                if v not in known and i >= rule["history"]:  # the first events are the baseline
                    out.append((f"{g}|{v}", [e]))
                known.add(v)
        elif t == "unregistered_model":
            # An unknown model, or a provider that answered with another one than the gateway asked for
            if bad := [e for e in es if _unknown_model(g, e) or e.get("version_check") == "mismatch"]:
                out.append((g, bad))
    return out


def _unknown_model(model: str, e: dict) -> bool:
    """What the gateway found when it made the call. A review that is due since then is work for the owner (UC-24, `ai-asset-registry due`), not a call to an unknown
    model. A call from before the gateway wrote this counts only when nobody ever registered the model: today's approval says nothing about that day."""
    then = e.get("model_validity")
    if then:
        return then not in ("valid", "review_due")
    try:
        return assets().validity(model, "model").reason in ("unregistered", "wrong_type")
    except MissingTool:  # without the inventory no model is registered
        return True


def _apart(e: dict, fields) -> list[dict]:
    """One event for every object that the event names in these fields, so that each object gets its own alert and nothing is left out."""
    rest = {k: v for k, v in e.items() if k not in fields}
    return [{**rest, "finding": f, "object": _plain(str(v)) if f == "reason" else printable(str(v))} for f in fields for v in (e[f] if isinstance(e.get(f), list) else [e.get(f)]) if v]


def _plain(reason: str) -> str:
    """A reason without case, width, spaces and punctuation, so that 赶活动 and “赶 活动！” are one. Other words for the same thing stay apart: the exporting system
    can send `reason_code` for that."""
    return re.sub(r"[\W_]+", "", unicodedata.normalize("NFKC", reason).casefold()) or printable(reason)


def _bursts(rule: dict, es: list[dict]) -> list[list[dict]]:
    """A burst starts when the window goes over the limit and ends after a quiet window. A later burst is a new result."""
    out, win, over = [], [], False
    for e in es:
        if over and _ts(e) - _ts(win[-1]) <= rule["window"]:
            win.append(e)
            continue
        win, over = [*(x for x in ([] if over else win) if _ts(e) - _ts(x) <= rule["window"]), e], False
        if _size(rule, win) > rule.get("limit", rule.get("count", 0) - (rule["type"] == "count")):
            over = True
            out.append(win)
    return out


def _size(rule: dict, win: list[dict]) -> float:
    """What the rule compares with its limit: the events, the sum of a field, or its different values."""
    if rule["type"] == "count":
        return len(win)
    if rule["type"] == "sum":
        return sum(_field(x, rule["field"]) or 0 for x in win)
    values = [x.get(rule["field"]) for x in win]
    return len({v for x in values for v in (x if isinstance(x, list) else [x])})


def _group(rule: dict, e: dict) -> str:
    vals = [str(e.get(k) or "") for k in rule.get("group", [])]
    return "|".join(vals) if any(vals) else ""


def ingest(text: str, rule_file: Path | None = None) -> int:
    """Write outside events to the audit log as component "external". Only event names a rule lists under `external` are taken,
    so an outside log cannot write egress, model_call or other events of our own components. The whole file is checked first:
    one bad line and nothing is written."""
    allowed, events = external_events(rule_file), []
    for i, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            e = json.loads(line)
        except ValueError as x:
            raise ValueError(f"第 {i} 行不是有效的 JSON") from x
        if not isinstance(e, dict) or not isinstance(e.get("event"), str):
            raise ValueError(f"第 {i} 行没有 event")
        if e["event"] not in allowed:
            raise ValueError(f"第 {i} 行：事件 {e['event'][:60]!r} 不能导入，只能导入 {sorted(allowed)}")
        events.append(e)
    for e in events:
        emit(e.pop("event"), "external", **{k: v for k, v in e.items() if k not in ("time", "prev", "component")})
    return len(events)


def run(rule_file: Path | None = None, events: list[dict] | None = None, now: float | None = None) -> list[dict]:
    """Evaluate all rules. Returns the new alerts. Running twice gives no duplicates."""
    audit = Audit()
    now = now or time.time()
    events = [(e, now - _ts(e)) for e in (audit.read() if events is None else events) if "time" in e]
    # A rule that counts over a quarter needs the events of a quarter
    found = [(r, g, ev) for r in load(rule_file) for keep in [max(HISTORY, r.get("window", 0))] for g, ev in evaluate(r, [e for e, age in events if age < keep], now)]
    n, bad = audit.verify()
    if bad:
        found.append(({"id": "UC-00", "title": "审计日志被修改", "severity": "critical"}, f"第 {bad} 条", [{"line": bad}]))
    new = []
    with db(SCHEMA) as c:
        for r, g, ev in found:
            a = as_alert(r, g, ev, now)
            old = c.execute("SELECT * FROM alerts WHERE id=?", (a["id"],)).fetchone()
            if not old:
                c.execute("INSERT INTO alerts VALUES(?,?,?,?,?,?,?,?,?,?,'open','')",
                          (*(a[k] for k in ("id", "rule", "title", "severity", "grp", "first", "last", "count")), canonical(a["evidence"]), a["playbook"]))
            else:
                c.execute("UPDATE alerts SET last=?, count=? WHERE id=?", (a["last"], a["count"], a["id"]))
                later = [e for e in ev if "time" in e and _ts(e) > _ts({"time": old["last"]})]
                if old["state"] == "open" and later and _RANK.index(a["severity"]) > _RANK.index(old["severity"]):
                    c.execute("UPDATE alerts SET severity=?, evidence=? WHERE id=?", (a["severity"], canonical(_short(later)), a["id"]))  # it got worse: say so again
                elif old["state"] == "open" or not later:
                    continue
                else:
                    # The conclusion was about the events before it. It says nothing about these.
                    c.execute("UPDATE alerts SET state='open', severity=?, note=?, evidence=? WHERE id=?",
                              (max(old["severity"], a["severity"], key=_RANK.index), f"{old['note']}（{old['state']}之后又有 {len(later)} 条新事件，重新打开）",
                               canonical(_short(later)), a["id"]))
            new.append({"id": a["id"], "rule": a["rule"], "title": a["title"], "severity": a["severity"], "group": g, "count": a["count"], "reopened": bool(old)})
    for a in new:
        emit("alert", "siem", id=a["id"], rule=a["rule"], severity=a["severity"], group=a["group"], reopened=a["reopened"])
    return new


def _short(ev: list[dict]) -> list[dict]:
    return [{k: v for k, v in e.items() if k != "prev"} for e in ev[:20]]


def _severity(r: dict, ev: list[dict]) -> str:
    """A rule can take the severity from its events; an unknown value falls back to that of the rule."""
    got = ev[-1].get(r["severity_from"]) if r.get("severity_from") else None
    return got if got in ("low", "medium", "high", "critical") else r["severity"]


def as_alert(r: dict, g: str, ev: list[dict], now: float) -> dict:
    first = ev[0].get("time", today(now).isoformat())
    return {"id": "AL-" + sha(canonical([r["id"], g, first]))[:8], "rule": r["id"], "title": r["title"], "severity": _severity(r, ev), "grp": g,
            "first": first, "last": ev[-1].get("time", first), "count": len(ev), "evidence": _short(ev),
            "playbook": r["each"][ev[0]["finding"]] if r.get("each") else r.get("playbook", "")}


def alerts(state: str | None = None) -> list[dict]:
    with db(SCHEMA) as c:
        rs = rows(c.execute("SELECT * FROM alerts" + (" WHERE state=?" if state else "") + " ORDER BY first", (state,) if state else ()))
    return [{**r, "evidence": json.loads(r["evidence"])} for r in rs]


def get(aid: str) -> dict:
    if a := next((x for x in alerts() if x["id"] == aid), None):
        return a | {"assets": affected(aid)}
    raise ValueError(f"没有这条告警：{aid}")


# DET-17: an incident ends asset by asset. People name the assets that it affected; the alert stays open until each one is settled.

def affected(aid: str) -> list[dict]:
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT asset, state, fix, evidence, person, since, at FROM alert_assets WHERE alert=? ORDER BY asset", (aid,)))


def owed(aid: str) -> list[str]:
    """Affected assets that are not settled yet."""
    return [x["asset"] for x in affected(aid) if x["state"] not in SETTLED]


def affect(aid: str, names: list[str], by: str) -> list[str]:
    """Write down which assets the incident affected. A conclusion that was already written is open again."""
    reviewers.require(by, "登记受影响的资产")
    alert, ids = get(aid), sorted({assets().get(n)["id"] for n in names})
    with db(SCHEMA) as c:
        new = [i for i in ids if c.execute("INSERT OR IGNORE INTO alert_assets VALUES(?,?,?,'未销账','','','',NULL)", (aid, i, time.time())).rowcount]
        if new and alert["state"] not in UNRESOLVED:
            reopen(aid, f"{alert['note']}（又有受影响的资产没有销账，重新打开）")
    emit("asset_affected", "siem", id=aid, assets=new, user=by)
    return new


def settle(aid: str, name: str, by: str, fix: str, evidence: str) -> str:
    """One affected asset is done: it was repaired, tested and admitted again after it was named here, or it is out of use. Returns the new state."""
    reviewers.require(by, "销账")
    asset = assets().get(name)
    row = next((x for x in affected(aid) if x["asset"] == asset["id"]), None)
    if not row:
        raise ValueError(f"{asset['id']} 不在 {aid} 的受影响资产中")
    if not fix.strip() or not evidence.strip():
        raise ValueError("销账需要整改项和验证结果（DET-17）")
    if asset["state"] in ("retired", "suspended"):
        state = "已停用"
    elif assets().approved(asset["id"]) and any(e.get("event") == "human_approval" and e.get("kind") == "asset" and e.get("subject") == asset["id"] and e.get("complete")
                                              and _ts(e) >= row["since"] - 0.001 for e in Audit().read()):  # the log keeps milliseconds
        state = "已销账"
    else:
        raise ValueError(f"{asset['id']} 在事件之后没有重新准入，也没有停用，不能销账（DET-17）")
    with db(SCHEMA) as c:
        c.execute("UPDATE alert_assets SET state=?, fix=?, evidence=?, person=?, at=? WHERE alert=? AND asset=?", (state, fix, evidence, by, time.time(), aid, asset["id"]))
    emit("asset_settled", "siem", id=aid, asset=asset["id"], state=state, user=by, fix=fix, evidence=evidence)
    return state


def close(aid: str, by: str, note: str, verdict: str = "") -> None:
    """`verdict` is what a person found: benign or malicious. Triage learns only from these."""
    reviewers.require(by, "关闭告警")
    case = get(aid)["grp"] if verdict and get(aid)["rule"] == "UC-23" else ""
    if case:
        reviewers.require(by, "关闭违规案件的告警", "security", "admin")
    _close(aid, by, note, "closed", verdict)
    if case:
        violation_cases.alert_verdict(case, verdict, by, note)


def auto_close(aid: str, note: str) -> None:
    """The triage closes an alert. That is no verdict, and the records say who it was."""
    _close(aid, "triage", note, "auto_closed", "")


def _close(aid: str, by: str, note: str, state: str, verdict: str) -> None:
    if not note.strip():
        raise ValueError("关闭告警必须写结论")
    get(aid)
    if left := owed(aid):
        raise ValueError(f"还有受影响的资产没有销账：{'、'.join(left)}。逐个销账后再关闭：incident-response detection settle <告警编号> <资产> --by <人员> --fix <整改项> --evidence <验证结果>（DET-17）")
    with db(SCHEMA) as c:
        c.execute("UPDATE alerts SET state=?, note=? WHERE id=?", (state, note, aid))
        if verdict:
            record_verdict(aid, verdict, by)
    emit("alert_closed", "siem", id=aid, user=by, note=note, state=state, verdict=verdict)


# What triage (K16) asks and changes. The changes and revision() join the transaction in which triage keeps its own record.

def recent_decisions(rule: str, skip: str, limit: int = 200) -> list[dict]:
    """The alerts of a rule on which a person wrote a verdict, newest verdict first, without the alert `skip`."""
    with db(SCHEMA) as c:
        rs = rows(c.execute("SELECT a.*, v.verdict FROM alerts a JOIN alert_verdicts v ON v.id=a.id WHERE a.rule=? AND a.id<>? ORDER BY v.at DESC LIMIT ?", (rule, skip, limit)))
    return [{**r, "evidence": json.loads(r["evidence"])} for r in rs]


def verdicts() -> dict[str, str]:
    """What people found, by alert."""
    with db(SCHEMA) as c:
        return {r["id"]: r["verdict"] for r in c.execute("SELECT id, verdict FROM alert_verdicts")}


def revision(aid: str) -> tuple[str, str, int]:
    """(state, time of the last event, number of events). When it differs from before, somebody or something changed the alert."""
    with joined(SCHEMA) as c:
        return tuple(c.execute("SELECT state, last, count FROM alerts WHERE id=?", (aid,)).fetchone())


def record_verdict(aid: str, verdict: str, person: str) -> None:
    reviewers.require(person, "写告警的结论")
    with joined(SCHEMA) as c:
        c.execute("INSERT OR REPLACE INTO alert_verdicts VALUES(?,?,?,?)", (aid, verdict, person, time.time()))


def reopen(aid: str, note: str) -> None:
    with joined(SCHEMA) as c:
        c.execute("UPDATE alerts SET state='open', note=? WHERE id=?", (note, aid))


def responded(aid: str, case: str, by: str, failed: int, todo: int, first: bool = True) -> str:
    """The only way in which a containment case (K17) changes an alert. Only a case without failed and without open steps makes it "handled",
    and only when every affected asset is settled.
    A later step of the case (first=False) changes nothing when a person closed the alert or new events opened it again."""
    reviewers.require(by, "改变告警的状态")
    new = "partial" if failed else "waiting" if todo or owed(aid) else "handled"
    with db(SCHEMA) as c:
        old = c.execute("SELECT state, note FROM alerts WHERE id=?", (aid,)).fetchone()
        if not old:
            raise ValueError(f"没有这条告警：{aid}")
        if not first and (old["state"] not in ("partial", "waiting", "handled") or old["note"] != case):
            return old["state"]
        c.execute("UPDATE alerts SET state=?, note=? WHERE id=?", (new, case, aid))
    emit("alert_response", "siem", id=aid, case=case, user=by, was=old["state"], state=new, failed=failed, todo=todo)
    return new


def otel(events: list[dict]) -> list[dict]:
    """Attributes from the GenAI semantic conventions (still in development, names may change), plus adss.* for the security fields."""
    out = []
    for e in events:
        if e.get("event") == "model_call":
            a = {"gen_ai.operation.name": "chat", "gen_ai.request.model": e.get("model"), "gen_ai.response.model": e.get("model_returned"), "adss.version_check": e.get("version_check"), "gen_ai.usage.input_tokens": e.get("tokens_in"),
                 "gen_ai.usage.output_tokens": e.get("tokens_out")}
        elif e.get("event") == "decision":
            a = {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": e.get("tool"), "adss.risk": e.get("risk"), "adss.decision": e.get("action")}
        elif e.get("event") == "rag_search":
            a = {"gen_ai.operation.name": "retrieval", "adss.documents": len(e.get("docs") or [])}
        else:
            continue
        a |= {"gen_ai.agent.name": e.get("agent"), "gen_ai.conversation.id": e.get("session"), "enduser.id": e.get("user"),
              "adss.trust": e.get("trust"), "adss.data_level": e.get("data_level")}
        out.append({"time": e["time"], "name": a["gen_ai.operation.name"], "attributes": {k: v for k, v in a.items() if v not in (None, "")}})
    return out


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("run", help="运行检测规则")
    x.add_argument("--rules", type=Path)
    s.add_parser("alerts")
    s.add_parser("show").add_argument("id")
    x = s.add_parser("close")
    x.add_argument("id"), x.add_argument("--by", required=True), x.add_argument("--note", required=True)
    x.add_argument("--verdict", choices=["benign", "malicious"], default="", help="无害还是真实攻击；分诊用它计算漏报")
    x = s.add_parser("affected", help="登记这起事件影响的资产；没有逐个销账时，告警不能关闭（DET-17）")
    x.add_argument("id"), x.add_argument("asset", nargs="+", help="资产编号或名称"), x.add_argument("--by", required=True)
    x = s.add_parser("settle", help="一个受影响的资产已经整改、验证并重新准入，或者已经停用")
    x.add_argument("id"), x.add_argument("asset"), x.add_argument("--by", required=True)
    x.add_argument("--fix", required=True, help="整改项"), x.add_argument("--evidence", required=True, help="验证结果和复测证据")
    x = s.add_parser("ingest", help="导入外部事件（每行一个 JSON，需要 event 字段；只能是规则 external 中列出的事件）")
    x.add_argument("file", type=Path)
    x.add_argument("--rules", type=Path)
    s.add_parser("otel", help="按 OpenTelemetry GenAI 约定导出")

    def go(a) -> int:
        if a.action == "run":
            new = run(a.rules)
            for x in new:
                print(f"🚨 {x['id']}  [{x['severity']}] {x['rule']} {x['title']}  {x['group']}  × {x['count']}{'  重新打开' if x['reopened'] else ''}")
            print(f"{len(new)} 条新告警")
            alert_outlet.publish([x for x in alerts() if x["state"] in UNRESOLVED], bool(new))
            return 1 if new else 0
        if a.action == "alerts":
            for x in alerts():
                print(f"{x['id']}  {x['state']:<9}{x['severity']:<9}{x['rule']} {x['title']}  {x['grp']}")
        elif a.action == "show":
            print(json.dumps(get(a.id), ensure_ascii=False, indent=2))
        elif a.action == "close":
            reviewers.login(a.by)
            close(a.id, a.by, a.note, verdict=a.verdict)
        elif a.action in ("affected", "settle"):
            reviewers.login(a.by)
            if a.action == "affected":
                affect(a.id, a.asset, a.by)
            else:
                settle(a.id, a.asset, a.by, a.fix, a.evidence)
            for x in affected(a.id):
                print(f"{x['state']}  {x['asset']}  {printable(x['fix'], 200)}")
        elif a.action == "ingest":
            print(f"导入 {ingest(a.file.read_text('utf-8'), a.rules)} 条")
        else:
            for x in otel(Audit().read()):
                print(json.dumps(x, ensure_ascii=False))
        return 0
    p.set_defaults(fn=go)

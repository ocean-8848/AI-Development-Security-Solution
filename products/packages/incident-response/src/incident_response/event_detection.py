"""K16 detection: rules over the shared audit log, alerts with evidence, check for silent sources, OpenTelemetry export."""
from __future__ import annotations

import json
import re
import sys
import time
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path

import yaml

from human_approval import reviewers
from conversation_records.conversation_sessions import pseudonym
from inspection_runtime import config_files
from inspection_runtime.data_types import printable
from inspection_runtime.state_store import Audit, broken_text, canonical, db, emit, joined, new_id, rows, sha, timestamp, today
from inspection_runtime.tool_links import MissingTool
from . import alert_outlet, violation_cases
from .other_tools import assets

SCHEMA = """CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY, rule TEXT, title TEXT, severity TEXT, grp TEXT, first TEXT, last TEXT, count INTEGER, evidence TEXT, playbook TEXT, state TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS alert_verdicts(id TEXT PRIMARY KEY, verdict TEXT, person TEXT, at REAL);
CREATE TABLE IF NOT EXISTS alert_assets(alert TEXT, asset TEXT, since REAL, state TEXT, fix TEXT, evidence TEXT, person TEXT, at REAL, PRIMARY KEY(alert, asset));
CREATE TABLE IF NOT EXISTS improvements(id TEXT PRIMARY KEY, alert TEXT, rule TEXT, action TEXT, owner TEXT, due REAL, state TEXT, person TEXT, evidence TEXT, at REAL);"""
SETTLED = ("已销账", "已停用")
# What a person still has to work on. "partial": a containment step failed. "waiting": a manual step is not done. The other states are
# "handled" (every step of the playbook is done), "closed" and "auto_closed" (somebody wrote a conclusion).
HISTORY = 30 * 86400
UNRESOLVED = ("open", "partial", "waiting")
_RANK = ["low", "medium", "high", "critical"]
LIMITS = {"count", "limit", "window", "factor", "floor", "history", "ratio"}  # what a company can set without its own rule file
GENERAL = "review-general"  # the playbook of an alert whose rule names none
TOGETHER = "；"              # between the groups of an alert for one cause
TYPES = {"match", "count", "distinct", "sum", "sequence", "spike", "new_value", "unregistered_model", "silence"}


def load(path: Path | None = None, limits: Path | None = None) -> list[dict]:
    """`limits`: a file of the company with other thresholds, {UC-25: {count: 15}}. The limits that come with the product were tried on a sample, not on real data."""
    rs = yaml.safe_load((path or Path(__file__).parent / "resources/event_detection_rules.yaml").read_text("utf-8"))
    for r in rs:
        if r.get("type") not in TYPES or not r.get("id"):
            raise ValueError(f"检测规则无效：{r.get('id')}")
        for k, what in (("external", "事件名"), ("relayed", "事件名"), ("skip", "组件名")):
            ext = r.get(k, [])
            if not isinstance(ext, list) or not all(isinstance(x, str) and x for x in ext):
                raise ValueError(f"检测规则无效：{r['id']} 的 {k} 必须是{what}列表")
    if limits:
        own, known = config_files.mapping(limits), {r["id"]: r for r in rs}
        for uc, x in own.items():
            if uc not in known or not isinstance(x, dict) or not x or set(x) - (LIMITS & set(known[uc])) or not all(type(v) in (int, float) and v > 0 for v in x.values()):
                raise ValueError(f"{limits}：{uc} 无效。写已有的规则编号，每个值是大于 0 的数，并且规则本身有这一项{'：' + '、'.join(sorted(LIMITS & set(known[uc]))) if uc in known else ''}")
            known[uc].update(x)
    return rs


def external_events(rule_file: Path | None = None) -> set[str]:
    """Event names that `detection ingest` may write: the ones a rule says come from outside. Everything else is ours to write."""
    return {x for r in load(rule_file) for x in r.get("external", [])}


def relayed_events(rule_file: Path | None = None) -> set[str]:
    """Events that our own tool wrote on another computer, such as the hook of a developer. They come only inside an envelope of the result outlet, and only the rules that name them under `relayed` read them."""
    return {x for r in load(rule_file) for x in r.get("relayed", [])}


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
        # own fields, such as the UC-06 baseline of known hosts. A rule reads only the outside events it names in `external` or `relayed`.
        ext = {*rule.get("external", []), *rule.get("relayed", [])}
        events = [e for e in events if e.get("component") != "external" or e.get("event") in ext]
    if (each := rule.get("each")) and rule.get("merge"):
        whole = {}  # each part -> its event
        for e in (e for e in events if matches(rule["where"], e)):  # a part does not have the other fields any more
            whole.update({id(x): (x, e) for x in _apart(e, each)})
        found = evaluate({k: v for k, v in rule.items() if k not in ("each", "merge")} | {"where": {}}, [x for x, _ in whole.values()], now)
        return _one_cause([(g, [whole[id(x)][1] for x in ev]) for g, ev in found])
    if each:
        events = [x for e in events for x in _apart(e, each)]
    if t == "silence":
        day, per = 86400, defaultdict(lambda: [0, 0, 0, False])  # today, the seven days before, the same day a week ago, and whether the source is older than that
        for e in events:
            age = now - _ts(e)
            if 0 <= age < day:
                per[e.get("component", "gate")][0] += 1
            elif day <= age < 8 * day:
                per[e.get("component", "gate")][1] += 1
            if 7 * day <= age < 8 * day:
                per[e.get("component", "gate")][2] += 1
            if age >= 8 * day:
                per[e.get("component", "gate")][3] = True
        # A source with few events a day is quiet by nature, so it needs at least ten a day to count.
        # A day that was quiet a week ago too is a weekend, not a source that stopped.
        for c, (n, past, same, old) in per.items():
            if c in rule.get("skip", []):  # how much it writes depends on others, not on whether it works
                continue
            low = lambda usual: n < usual * rule["ratio"]
            if (mean := past / 7) >= 10 and low(mean) and (not old or same >= mean * rule["ratio"] or same >= 10 and low(same)):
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


def _one_cause(found: list[tuple[str, list[dict]]]) -> list[tuple[str, list[dict]]]:
    """Results that rest on the same events are one alert that names all their groups. Two results belong together when half the events of the smaller one are in the other."""
    out: list[tuple[list[str], dict]] = []
    for g, ev in found:
        names, mine = [g], {id(e): e for e in ev}
        for x in [x for x in out if 2 * len(x[1].keys() & mine.keys()) >= min(len(x[1]), len(mine))]:
            names, mine = x[0] + names, x[1] | mine
            out.remove(x)
        out.append((names, mine))
    return [(TOGETHER.join(sorted(set(names))), sorted(ev.values(), key=_ts)) for names, ev in out]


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
    if rule["type"] == "count":  # once_per: several events for the same change or case are one decision
        once = [next((f"{k}|{x[k]}" for k in rule.get("once_per", ()) if x.get(k)), None) for x in win]
        return once.count(None) + len(set(once) - {None})
    if rule["type"] == "sum":
        return sum(_field(x, rule["field"]) or 0 for x in win)
    values = [x.get(rule["field"]) for x in win]
    return len({v for x in values for v in (x if isinstance(x, list) else [x])})


def _group(rule: dict, e: dict) -> str:
    vals = [str(e.get(k) or "") for k in rule.get("group", [])]
    return "|".join(vals) if any(vals) else ""


def read_outside(text: str, rule_file: Path | None = None) -> tuple[list[dict], dict[str, int]]:
    """The events in a file from outside, and what was left out with the reason. A line is an event, or an envelope of the result outlet, which can hold several.
    An event of its own must be one that a rule lists under `external`, so an outside log cannot write egress, model_call or other events of our own components: one bad line
    and nothing is taken. An envelope brings what a rule lists under `relayed`; the rest in it is counted. A receiver can get the same envelope twice, so its number is kept and taken once."""
    allowed, relayed, events, left, seen = external_events(rule_file), relayed_events(rule_file), [], defaultdict(int), None
    lines = [(i, line) for i, line in enumerate(text.splitlines(), 1) if line.strip()]
    if not lines:
        raise ValueError("文件是空的，没有内容可检查，不能当作“没有事件”的依据。核对导出是否成功。确实没有事件时，这一次不用导入")
    for i, line in lines:
        try:
            e = json.loads(line)
        except ValueError as x:
            raise ValueError(f"第 {i} 行不是有效的 JSON") from x
        if isinstance(e, dict) and "envelope_version" in e:
            inside = e.get("events", [])
            if not isinstance(e.get("id"), str) or not e["id"] or not isinstance(inside, list) or not all(isinstance(x, dict) and isinstance(x.get("event"), str) for x in inside):
                raise ValueError(f"第 {i} 行：检查结果的 id 或 events 无效")
            seen = {x.get("envelope") for x in Audit().read() if x.get("component") == "external"} if seen is None else seen
            if e["id"] in seen:
                left["已经导入过"] += 1
                continue
            seen.add(e["id"])
            take = [{**x, "envelope": e["id"]} for x in inside if x["event"] in relayed]
            left["没有规则读取的事件"] += len(inside) - len(take)
            left["没有事件的检查结果"] += not inside
            events += take
            continue
        if not isinstance(e, dict) or not isinstance(e.get("event"), str):
            raise ValueError(f"第 {i} 行没有 event")
        if e["event"] not in allowed:
            raise ValueError(f"第 {i} 行：事件 {e['event'][:60]!r} 不能导入，只能导入 {sorted(allowed)}")
        events.append(e)
    return events, {k: n for k, n in left.items() if n}


def take(events: list[dict]) -> int:
    """Write them to the audit log as component "external", with the time of now."""
    for e in events:
        emit(e["event"], "external", **{k: v for k, v in e.items() if k not in ("event", "time", "prev", "component")})
    return len(events)


def ingest(text: str, rule_file: Path | None = None) -> int:
    return take(read_outside(text, rule_file)[0])


def run(rule_file: Path | None = None, events: list[dict] | None = None, now: float | None = None, limits: Path | None = None) -> list[dict]:
    """Evaluate all rules. Returns the new alerts. Running twice gives no duplicates."""
    audit = Audit()
    now = now or time.time()
    events = [(e, now - _ts(e)) for e in (audit.read() if events is None else events) if "time" in e]
    # A rule that counts over a quarter needs the events of a quarter
    found = [(r, g, ev) for r in load(rule_file, limits) for keep in [max(HISTORY, r.get("window", 0))] for g, ev in evaluate(r, [e for e, age in events if age < keep], now)]
    n, bad = audit.verify()
    if bad:
        found.append(({"id": "UC-00", "title": "审计日志被修改或缺少记录", "severity": "critical", "playbook": "review-log"}, f"第 {bad} 条", [{"line": bad, "what": broken_text(n, bad)}]))
    new = []
    with db(SCHEMA) as c:
        for r, g, ev in found:
            a = as_alert(r, g, ev, now)
            old = c.execute("SELECT * FROM alerts WHERE id=?", (a["id"],)).fetchone()
            if r.get("type") == "silence" and (same := c.execute(f"SELECT * FROM alerts WHERE rule=? AND grp=? AND state IN ({','.join('?' * len(UNRESOLVED))})", (a["rule"], g, *UNRESOLVED)).fetchone()):
                old, a["id"], a["count"] = same, same["id"], same["count"] + (a["last"] > same["last"])  # still silent: the same alert, and for how many days
            elif r.get("merge") and (same := _same_cause(c, a)):  # it had fewer groups when it was found
                old, a["id"] = same, same["id"]
                c.execute("UPDATE alerts SET grp=? WHERE id=?", (a["grp"], a["id"]))
            elif not old and (same := _begun_before(c, a)):  # its first event is older than what the rule looks at by now
                old, a["id"] = same, same["id"]
            if not old:
                c.execute("INSERT INTO alerts VALUES(?,?,?,?,?,?,?,?,?,?,'open','')",
                          (*(a[k] for k in ("id", "rule", "title", "severity", "grp", "first", "last", "count")), canonical(a["evidence"]), a["playbook"]))
            else:
                later = [e for e in ev if "time" in e and _ts(e) > _ts({"time": old["last"]})]
                a["count"] = max(a["count"], old["count"] + len(later))  # those that are too old by now were counted before
                c.execute("UPDATE alerts SET last=?, count=? WHERE id=?", (a["last"], a["count"], a["id"]))
                if old["state"] == "open" and later and _RANK.index(a["severity"]) > _RANK.index(old["severity"]):
                    c.execute("UPDATE alerts SET severity=?, evidence=? WHERE id=?", (a["severity"], canonical(_short(later)), a["id"]))  # it got worse: say so again
                elif old["state"] == "open" or not later:
                    continue
                else:
                    # The conclusion was about the events before it. It says nothing about these.
                    c.execute("UPDATE alerts SET state='open', severity=?, note=?, evidence=? WHERE id=?",
                              (max(old["severity"], a["severity"], key=_RANK.index), f"{old['note']}（{old['state']}之后又有 {len(later)} 条新事件，重新打开）",
                               canonical(_short(later)), a["id"]))
            new.append({"id": a["id"], "rule": a["rule"], "title": a["title"], "severity": a["severity"], "group": g, "count": a["count"], "reopened": bool(old), "text": explain({**a, "state": "open", "note": ""})})
    for a in new:
        emit("alert", "siem", id=a["id"], rule=a["rule"], severity=a["severity"], group=a["group"], reopened=a["reopened"])
    return new


def _same_cause(c, a: dict):
    """The stored alert of the same rule that has one of these groups and an event in the same time."""
    mine = set(a["grp"].split(TOGETHER))
    return next((x for x in c.execute("SELECT * FROM alerts WHERE rule=? ORDER BY first", (a["rule"],)).fetchall()
                 if mine & set(x["grp"].split(TOGETHER)) and x["first"] <= a["last"] and x["last"] >= a["first"]), None)


def _begun_before(c, a: dict):
    """The stored alert of the same rule and group that these events belong to: it was still going on when the first of them happened."""
    return c.execute("SELECT * FROM alerts WHERE rule=? AND grp=? AND first<=? AND last>=? ORDER BY last DESC", (a["rule"], a["grp"], a["first"], a["first"])).fetchone()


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
            "playbook": (r["each"][ev[0]["finding"]] if r.get("each") and not r.get("merge") else r.get("playbook", "")) or GENERAL}


def alerts(state: str | None = None) -> list[dict]:
    with db(SCHEMA) as c:
        rs = rows(c.execute("SELECT * FROM alerts" + (" WHERE state=?" if state else "") + " ORDER BY first", (state,) if state else ()))
    return [{**r, "evidence": json.loads(r["evidence"])} for r in rs]


def get(aid: str) -> dict:
    if a := next((x for x in alerts() if x["id"] == aid), None):
        return a | {"assets": affected(aid)}
    raise ValueError(f"没有这条告警：{aid}")


# What an alert says to the person who gets it: what happened, who is involved, and one command.

PEOPLE = ("user", "approver", "account", "approver_team", "author", "person")
NAMES = {"agent": "Agent", "session": "会话", "user": "用户", "approver": "批准人", "approver_team": "批准人的团队", "account": "本机账号", "device": "设备", "project": "项目", "mr": "合并请求", "model": "模型",
         "subject": "对象", "object": "对象", "source": "来源", "key": "密钥", "task": "任务", "app": "应用", "customer": "客户", "scenario": "场景", "doc": "文档", "case": "案件", "sink": "出口", "rule": "检查项",
         "team": "团队", "reason": "原因", "reason_code": "原因代码", "missing_check": "缺少的检查", "control": "控制", "cause": "原因", "changed": "被修改的组件", "unregistered": "未登记的组件", "server": "未登记的服务",
         "asset": "资产", "day": "日期", "about": "被申诉的判定", "decoy": "诱饵", "credential": "诱饵凭证", "step": "发生了什么", "visitor": "来访者"}
CAUSES = {"model": "模型暂时不可用", "setup": "没有设置模型", "change": "改动太大或读不完"}
STEPS = {"touched": "有请求", "followed": "打开了只有读过诱饵页面才知道的地址", "inner": "使用了诱饵页面上的凭证", "placed": "使用了放在别处的诱饵凭证", "used": "在真实系统上使用了诱饵凭证",
         "silent": "诱饵没有正常工作", "limited": "诱饵到达上限", "unreadable": "诱饵的记录无法读取"}
WORDS = {"cause": CAUSES, "step": STEPS}


def _masked(name: str, value: object) -> str:
    text = printable(str(value), 120)
    return text if name not in PEOPLE or text.startswith("员工-") else pseudonym(text)


def _about(alert: dict) -> str:
    """The group of an alert in words. Its parts are read from an event, because a value can contain the sign between them."""
    rule, last = next((r for r in load() if r["id"] == alert["rule"]), {}), (alert["evidence"] or [{}])[-1]
    if rule.get("merge"):
        return "、".join(f"{NAMES.get(f, f)} {_masked(f, v)}" for f, _, v in (g.partition("|") for g in alert["grp"].split(TOGETHER)))
    named = []
    for k in rule.get("group", []):
        if k in ("event", "finding") or not last.get(k):
            continue
        name = str(last.get("finding") or k) if k == "object" else k
        named.append(f"{NAMES.get(name, name)} {WORDS.get(k, {}).get(str(last[k])) or _masked(name, last[k])}")
    if rule.get("type") == "new_value" and last.get(rule["field"]):
        named.append(f"新的{'域名' if rule['field'] == 'host' else '网络'} {printable(str(last[rule['field']]), 120)}")
    return "、".join(named) or printable(alert["grp"], 120)


def involved(alert: dict) -> list[str]:
    """The people whom the events name, as pseudonyms. Who they are stands in the evidence, for those who work on the alert."""
    return list(dict.fromkeys(_masked(k, e[k]) for e in alert["evidence"] if isinstance(e, dict) for k in (*PEOPLE, "subject") if e.get(k) and isinstance(e[k], str) and (k != "subject" or e[k].startswith("员工-"))))


def next_step(alert: dict) -> str:
    """One command. A case that began is continued; else the plan is shown, which switches nothing off."""
    if alert["state"] in ("partial", "waiting") and re.fullmatch(r"CASE-\w+", alert["note"]):
        return f"incident-response containment show {alert['note']}"
    return f"incident-response containment plan {alert['id']}"


def explain(alert: dict) -> str:
    who = involved(alert)
    return (f"{alert['title']}：{_about(alert)}，{alert['count']} 次，最近一次 {alert['last'][:16].replace('T', ' ')} UTC。"
            + (f"涉及 {'、'.join(who[:5])}{f' 等 {len(who)} 人' if len(who) > 5 else ''}" if who else "涉及的人：没有记录") + f"。下一步：{next_step(alert)}")


# What a review of an alert leads to: the work was normal, or something has to be improved.

def improve(aid: str, by: str, owner: str, action: str, days: int = 30) -> str:
    """Closes the alert with a piece of work for somebody. Returns its number."""
    reviewers.require(by, "生成改进事项")
    if not action.strip() or not owner.strip() or days < 1:
        raise ValueError("写明要改什么、谁负责和多少天内完成")
    alert, iid = get(aid), new_id("IMP")
    if alert["state"] not in UNRESOLVED:
        raise ValueError(f"告警 {aid} 已经有结论")
    _close(aid, by, f"需要改进：{iid} {printable(action, 300)}", "closed", "")
    with db(SCHEMA) as c:
        c.execute("INSERT INTO improvements VALUES(?,?,?,?,?,?,'open',?,'',?)", (iid, aid, alert["rule"], printable(action, 500), printable(owner, 80), time.time() + days * 86400, by, time.time()))
    emit("improvement", "siem", id=iid, alert=aid, rule=alert["rule"], state="open", owner=owner, user=by)
    return iid


def improved(iid: str, by: str, evidence: str) -> None:
    reviewers.require(by, "完成改进事项")
    if not evidence.strip():
        raise ValueError("写明改了什么，以及怎样确认有效")
    with db(SCHEMA) as c:
        if not c.execute("UPDATE improvements SET state='done', evidence=? WHERE id=? AND state='open'", (f"{by}：{printable(evidence, 500)}", iid)).rowcount:
            raise ValueError(f"没有未完成的改进事项 {iid}")
    emit("improvement", "siem", id=iid, state="done", user=by)


def improvements(open_only: bool = True) -> list[dict]:
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT * FROM improvements" + (" WHERE state='open'" if open_only else "") + " ORDER BY due"))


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


def confirmed(since: float) -> set[str]:
    """The alerts that a person called an attack after this time."""
    with db(SCHEMA) as c:
        return {r["id"] for r in c.execute("SELECT id FROM alert_verdicts WHERE verdict='malicious' AND at>?", (since,))}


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


EXPORTED = ("model_call", "decision", "rag_search")  # what the GenAI conventions have a name for


def otel(events: list[dict]) -> list[dict]:
    """Only the events in EXPORTED. Attributes from the GenAI semantic conventions (still in development, names may change), plus adss.* for the security fields."""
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
    x.add_argument("--rules", type=Path), x.add_argument("--limits", type=Path, metavar="文件", help="公司自己的阈值，例如 {UC-25: {count: 15}}。产品自带的阈值依据的是样本，不是真实数据")
    s.add_parser("alerts")
    x = s.add_parser("improve", help="复核的结论是需要改进：关闭告警，并生成有负责人和期限的改进事项")
    x.add_argument("id"), x.add_argument("--by", required=True), x.add_argument("--owner", required=True, help="谁负责"), x.add_argument("--action", required=True, dest="what", help="要改什么")
    x.add_argument("--days", type=int, default=30, help="多少天内完成")
    x = s.add_parser("improvements", help="列出没有完成的改进事项")
    x.add_argument("--all", action="store_true", help="也列出已经完成的")
    x = s.add_parser("improved", help="一个改进事项已经完成")
    x.add_argument("id"), x.add_argument("--by", required=True), x.add_argument("--evidence", required=True, help="改了什么，怎样确认有效")
    s.add_parser("show").add_argument("id")
    x = s.add_parser("close")
    x.add_argument("id"), x.add_argument("--by", required=True), x.add_argument("--note", required=True)
    x.add_argument("--verdict", choices=["benign", "malicious"], default="", help="无害还是真实攻击；分诊用它计算漏报")
    x = s.add_parser("affected", help="登记这起事件影响的资产；没有逐个销账时，告警不能关闭（DET-17）")
    x.add_argument("id"), x.add_argument("asset", nargs="+", help="资产编号或名称"), x.add_argument("--by", required=True)
    x = s.add_parser("settle", help="一个受影响的资产已经整改、验证并重新准入，或者已经停用")
    x.add_argument("id"), x.add_argument("asset"), x.add_argument("--by", required=True)
    x.add_argument("--fix", required=True, help="整改项"), x.add_argument("--evidence", required=True, help="验证结果和复测证据")
    x = s.add_parser("ingest", help="导入外部事件（每行一个 JSON：一个事件，需要 event 字段，只能是规则 external 中列出的；或者结果出口送来的一份检查结果）")
    x.add_argument("file", type=Path)
    x.add_argument("--rules", type=Path)
    s.add_parser("otel", help="按 OpenTelemetry GenAI 约定导出")

    def go(a) -> int:
        if a.action == "run":
            new = run(a.rules, limits=a.limits)
            for x in new:
                print(f"🚨 {x['id']}  [{x['severity']}] {x['rule']} {x['text']}{'  重新打开' if x['reopened'] else ''}")
            print(f"{len(new)} 条新告警")
            alert_outlet.publish([x for x in alerts() if x["state"] in UNRESOLVED], bool(new))
            return 1 if new else 0
        if a.action == "alerts":
            for x in alerts():
                print(f"{x['id']}  {x['state']:<9}{x['severity']:<9}{x['rule']} {explain(x) if x['state'] in UNRESOLVED else x['title'] + '。' + x['note']}")
        elif a.action == "improve":
            reviewers.login(a.by)
            print(f"已生成改进事项 {improve(a.id, a.by, a.owner, a.what, a.days)}，告警 {a.id} 已关闭。完成后运行 incident-response detection improved <编号> --by <人员> --evidence <依据>")
        elif a.action == "improvements":
            for x in improvements(not a.all):
                print(f"{x['id']}  {x['state']}  {x['rule']} {x['alert']}  负责人 {x['owner']}  期限 {time.strftime('%Y-%m-%d', time.gmtime(x['due']))}  {x['action']}")
        elif a.action == "improved":
            reviewers.login(a.by)
            improved(a.id, a.by, a.evidence)
            print(f"{a.id} 已完成")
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
            events, left = read_outside(a.file.read_text("utf-8"), a.rules)
            print(f"导入 {take(events)} 条" + "".join(f"；{k} {n} 条，没有导入" for k, n in left.items()))
        else:
            events = Audit().read()
            for x in otel(events):
                print(json.dumps(x, ensure_ascii=False))
            if left := Counter(printable(str(e.get("event")), 60) for e in events if e.get("event") not in EXPORTED):
                print(f"没有导出 {left.total()} 条，GenAI 约定中没有对应的名称：{'、'.join(f'{k} {n}' for k, n in left.most_common())}。这些事件仍在审计日志中", file=sys.stderr)
        return 0
    p.set_defaults(fn=go)

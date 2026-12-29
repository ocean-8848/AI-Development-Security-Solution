"""K18 AI decisions that affect people or money: routing, review with evidence first, quality sampling, drift, trace-back, appeal."""
from __future__ import annotations

import json
import math
import random
import time
from collections import Counter, defaultdict
from pathlib import Path

import yaml

from human_approval import reviewers
from inspection_runtime import config_files
from inspection_runtime.data_types import UNKNOWN_SOURCE
from inspection_runtime.state_store import canonical, db, emit, new_id, rows, sha

SCHEMA = """CREATE TABLE IF NOT EXISTS scenarios(id TEXT PRIMARY KEY, spec TEXT, state TEXT);
CREATE TABLE IF NOT EXISTS decisions(id TEXT PRIMARY KEY, scenario TEXT, at REAL, subject TEXT, input TEXT, input_sha TEXT, evidence TEXT, model TEXT, prompt TEXT, ai_result TEXT, confidence REAL, route TEXT, reasons TEXT,
 final TEXT, state TEXT, seeded TEXT, seen REAL);
CREATE TABLE IF NOT EXISTS decision_basis(decision TEXT PRIMARY KEY, provider TEXT, thresholds TEXT, effective REAL);
CREATE TABLE IF NOT EXISTS decision_knowledge(decision TEXT, doc TEXT, version TEXT, PRIMARY KEY(decision, doc, version));
CREATE TABLE IF NOT EXISTS knowledge_shifts(scenario TEXT, doc TEXT, version TEXT, PRIMARY KEY(scenario, doc, version));
CREATE TABLE IF NOT EXISTS reviews(id TEXT PRIMARY KEY, decision TEXT, kind TEXT, person TEXT, own TEXT, final TEXT, reason TEXT, seconds REAL, at REAL);
CREATE TABLE IF NOT EXISTS review_openers(decision TEXT, person TEXT, at REAL, PRIMARY KEY(decision, person));
CREATE TABLE IF NOT EXISTS appeals(id TEXT PRIMARY KEY, decision TEXT, text TEXT, state TEXT, outcome TEXT, at REAL);"""
NO_KNOWLEDGE = "无"  # written into the record when a decision used no knowledge source, so that a gap in the record is not taken for "none"
SAMPLE = {"A1": 0.0, "A2": 0.02, "A3": 0.05}   # BIZ-12
PROMISES = ("every", "sampled", "none")         # what the company tells customers about review by a person (BIZ-01)


class DecisionError(ValueError):
    pass


def define(spec: dict) -> None:
    """id, autonomy A1-A3, level S1-S3, reversible, owner, outcomes, min_confidence, limits {field: {min, max}}, rules [...], group_field,
    review_promise: every (a person reviews each result before it takes effect) | sampled | none."""
    need = {"id", "autonomy", "level", "reversible", "owner", "outcomes", "min_confidence"}
    if miss := need - set(spec):
        raise DecisionError(f"场景缺少 {sorted(miss)}")
    if spec["autonomy"] not in SAMPLE or spec["level"] not in ("S1", "S2", "S3"):
        raise DecisionError("autonomy 是 A1–A3，level 是 S1–S3")
    if spec["autonomy"] == "A3" and spec["level"] == "S3" and spec["reversible"] is not True:
        raise DecisionError("S3 且不可逆的决定不能使用 A3（BIZ-06）")
    if spec.get("review_promise", "none") not in PROMISES:
        raise DecisionError(f"review_promise 是 {'、'.join(PROMISES)}")
    if spec.get("review_promise") == "every" and spec["autonomy"] == "A3":
        raise DecisionError("对外承诺每笔都由人工复核后生效，不能使用 A3。先更新合同和对外说明（BIZ-01）")
    who = reviewers.here("登记决策场景")
    reviewers.get(spec["owner"])
    if spec["level"] == "S3" and not (spec.get("offline_accuracy") and spec.get("bias_report")):
        raise DecisionError("S3 场景上线前需要离线准确率和偏差评估报告（BIZ-03、BIZ-04）")
    with db(SCHEMA) as c:
        c.execute("INSERT OR REPLACE INTO scenarios VALUES(?,?,'on')", (spec["id"], canonical(spec)))
    emit("scenario_defined", "decision", scenario=spec["id"], autonomy=spec["autonomy"], level=spec["level"], user=who, owner=spec["owner"])


def _scenario(sid: str) -> dict:
    with db(SCHEMA) as c:
        r = c.execute("SELECT * FROM scenarios WHERE id=?", (sid,)).fetchone()
    if not r:
        raise DecisionError(f"场景没有登记：{sid}")
    return {**json.loads(r["spec"]), "state": r["state"]}


def switch(sid: str, on: bool, by: str, reason: str) -> None:
    """Off: every new decision goes to a person (BIZ-10)."""
    reviewers.require(by, "切换决策场景")
    _scenario(sid)
    with db(SCHEMA) as c:
        c.execute("UPDATE scenarios SET state=? WHERE id=?", ("on" if on else "manual", sid))
    emit("scenario_switch", "decision", scenario=sid, on=on, user=by, reason=reason)


def _allowed(s: dict, result) -> bool:
    return any(type(o) is type(result) and o == result for o in s["outcomes"])


def _refs(knowledge) -> list[tuple[str, str]]:
    """[document@version, …] as pairs. An empty list says that no knowledge source was used; UNKNOWN_SOURCE says that nobody knows which."""
    if not isinstance(knowledge, (list, tuple)):
        raise DecisionError("决策记录要写知识源版本：文档编号@版本 的列表；没有用到知识源时写空列表（BIZ-11）")
    out = [(x, "") if x == UNKNOWN_SOURCE else x.rpartition("@")[::2] if isinstance(x, str) else ("", "") for x in knowledge]
    if bad := [x for x, (doc, version) in zip(knowledge, out) if x != UNKNOWN_SOURCE and (not doc.strip() or not version.strip())]:
        raise DecisionError(f"知识源要写成 文档编号@版本：{bad[0]!r}（BIZ-11）")
    return sorted(set(out)) or [(NO_KNOWLEDGE, "")]


def submit(sid: str, subject: str, data: dict, evidence: list[str] | None, result: str | None, confidence: float | None, model: str, prompt: str, *,
           knowledge: list[str], provider: str) -> dict:
    """Record the AI conclusion and decide who has the last word. `subject` is a pseudonym, not a name.

    knowledge: what the model was given, as document@version. rag.answer returns this list as `knowledge`.
    """
    s, refs = _scenario(sid), _refs(knowledge)
    if miss := [n for n, v in (("模型", model), ("供应商", provider), ("提示版本", prompt)) if not isinstance(v, str) or not v.strip()]:
        raise DecisionError(f"决策记录缺少{'、'.join(miss)}（BIZ-11）")
    why = []
    # A model that refuses, or an answer that cannot be parsed, must reach a person and leave a record. It is never a default result (OUT-03).
    if result is None or not str(result).strip():
        why.append("没有结论")
        result = None
    elif not _allowed(s, result):
        why.append("结论不在允许的范围内")
        result = str(result)[:500]
    evidence = [x for x in (evidence if isinstance(evidence, (list, tuple)) else [evidence]) if x and str(x).strip()]
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not math.isfinite(confidence) or confidence > 1 >= s["min_confidence"]:
        why.append("置信度无效")
        confidence = None
    if s["state"] != "on":
        why.append("熔断开关已启用")
    if s["autonomy"] == "A1":
        why.append("A1：AI 只提供建议")
    elif s["autonomy"] == "A2":
        why.append("A2：每个决定生效前由人复核")
    if confidence is not None and confidence < s["min_confidence"]:
        why.append(f"置信度低于 {s['min_confidence']}")
    if not evidence:
        why.append("没有依据")
    for f, lim in (s.get("limits") or {}).items():
        v = data.get(f)
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not lim.get("min", -math.inf) <= v <= lim.get("max", math.inf):
            why.append(f"{f} 超出自动处理范围")
    if result in (s.get("always_review") or []):
        why.append(f"结论“{result}”必须人工复核")
    did, route, now = new_id("DEC"), "review" if why else "auto", time.time()
    with db(SCHEMA) as c:
        c.execute("INSERT INTO decisions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,NULL)",
                  (did, sid, now, subject, canonical(data), sha(canonical(data)), canonical(evidence), model, prompt, result, confidence, route,
                                                                                     canonical(why), None if why else result, "pending" if why else "final"))
        c.execute("INSERT INTO decision_basis VALUES(?,?,?,?)", (did, provider, canonical({"min_confidence": s["min_confidence"], "limits": s.get("limits") or {}}), None if why else now))
        c.executemany("INSERT INTO decision_knowledge VALUES(?,?,?)", [(did, *r) for r in refs])
    emit("decision_recorded", "decision", id=did, scenario=sid, model=model, provider=provider, prompt=prompt, knowledge=_names(refs), route=route, reasons=why)
    return {"id": did, "route": route, "final": None if why else result, "reasons": why}


def seed(sid: str, data: dict, evidence: list[str], wrong: str, truth: str, model: str = "seeded") -> str:
    """A case with a known wrong AI conclusion. It shows whether reviewers think or only click."""
    if wrong == truth:
        raise DecisionError("种子样本的 AI 结论必须是错的")
    if not _allowed(_scenario(sid), wrong):
        raise DecisionError(f"结论不在允许的范围内：{wrong}")
    d = submit(sid, "seed", data, evidence, wrong, 0.0, model, "seed", knowledge=[], provider="seeded")
    with db(SCHEMA) as c:
        c.execute("UPDATE decisions SET seeded=? WHERE id=?", (truth, d["id"]))
    return d["id"]


def _load(did: str) -> dict:
    with db(SCHEMA) as c:
        r = c.execute("SELECT * FROM decisions WHERE id=?", (did,)).fetchone()
    if not r:
        raise DecisionError("没有这个决定")
    return {**dict(r), **{k: json.loads(r[k]) for k in ("input", "evidence", "reasons")}}


def _names(refs) -> list[str]:
    return [f"{doc}@{version}" if version else doc for doc, version in refs]


def record(did: str) -> dict:
    """The whole record of one decision (BIZ-11). A record of an earlier release has None where it has no value."""
    d = _load(did)
    with db(SCHEMA) as c:
        b = c.execute("SELECT * FROM decision_basis WHERE decision=?", (did,)).fetchone()
        refs = [(r["doc"], r["version"]) for r in c.execute("SELECT doc, version FROM decision_knowledge WHERE decision=? ORDER BY doc, version", (did,))]
        reviews = rows(c.execute("SELECT kind, person, own, final, reason, at FROM reviews WHERE decision=? ORDER BY at", (did,)))
    return d | {"provider": b and b["provider"], "thresholds": b and json.loads(b["thresholds"]), "effective": b and b["effective"], "knowledge": _names(refs) or None, "reviews": reviews}


def _takes_effect(c, did: str, final: str) -> None:
    c.execute("UPDATE decisions SET final=?, state='final' WHERE id=?", (final, did))
    c.execute("UPDATE decision_basis SET effective=? WHERE decision=?", (time.time(), did))
    c.execute("DELETE FROM review_openers WHERE decision=?", (did,))  # whoever still had it open has nothing left to decide


def open_case(did: str, person: str) -> dict:
    """First step of a review: the facts, without the AI conclusion (BIZ-09)."""
    reviewers.require(person, "复核决定")
    d = _load(did)
    with db(SCHEMA) as c:
        c.execute("UPDATE decisions SET seen=? WHERE id=?", (time.time(), did))
        c.execute("INSERT OR REPLACE INTO review_openers VALUES(?,?,?)", (did, person, time.time()))
    return {k: d[k] for k in ("id", "scenario", "subject", "input", "evidence")} | {"outcomes": _scenario(d["scenario"])["outcomes"]}


def own_judgement(did: str, person: str, own: str) -> dict:
    """Second step: the reviewer's own result is fixed, then the AI conclusion appears."""
    reviewers.require(person, "复核决定")
    d = _load(did)
    if not d["seen"]:
        raise DecisionError("先查看证据")
    if own not in _scenario(d["scenario"])["outcomes"]:
        raise DecisionError("结论不在允许的范围内")
    with db(SCHEMA) as c:
        if c.execute("SELECT 1 FROM reviews WHERE decision=? AND person=?", (did, person)).fetchone():
            raise DecisionError("你已经提交过判断")
        c.execute("INSERT INTO reviews VALUES(?,?,?,?,?,NULL,'',?,?)",
                  (new_id("REV"), did, "qa" if d["state"] == "final" else "review", person, own, time.time() - d["seen"], time.time()))
    return {"ai_result": d["ai_result"], "confidence": d["confidence"], "same": own == d["ai_result"]}


def finish(did: str, person: str, final: str, reason: str = "") -> None:
    """Third step. A different result from the AI, or a change of mind, needs a reason."""
    reviewers.require(person, "复核决定")
    d = _load(did)
    with db(SCHEMA) as c:
        r = c.execute("SELECT * FROM reviews WHERE decision=? AND person=? AND final IS NULL", (did, person)).fetchone()
        if not r:
            raise DecisionError("先提交自己的判断")
        if final not in _scenario(d["scenario"])["outcomes"]:
            raise DecisionError("结论不在允许的范围内")
        if (final != r["own"] or final != d["ai_result"]) and not reason.strip():
            raise DecisionError("修改 AI 结论或自己的判断时，必须写理由")
        c.execute("UPDATE reviews SET final=?, reason=? WHERE id=?", (final, reason, r["id"]))
        c.execute("UPDATE decisions SET seen=NULL WHERE id=?", (did,))  # the next person must look at the evidence too
        c.execute("DELETE FROM review_openers WHERE decision=?", (did,))
        if d["state"] != "final" or final != d["final"]:
            _takes_effect(c, did, final)
    emit("decision_reviewed", "decision", id=did, kind=r["kind"], user=person, changed=final != d["ai_result"], seconds=round(r["seconds"], 1),
         switched=final != r["own"])


def in_review(person: str) -> list[str]:
    """Decisions whose review this person began and did not finish, while the review is still needed. What they wrote so far takes no effect."""
    with db(SCHEMA) as c:
        return [r[0] for r in c.execute("SELECT decision FROM reviews r JOIN decisions d ON d.id=r.decision WHERE person=:p AND r.final IS NULL AND (d.state='pending' OR kind='qa') "
                                        "UNION SELECT decision FROM review_openers WHERE person=:p ORDER BY 1", {"p": person})]


def drop_reviews(did: str, reason: str) -> int:
    """Discard what people who left began on this decision, so that somebody else starts with the evidence. The review of a person who is here stays."""
    _load(did)
    with db(SCHEMA) as c:
        gone = [p for p in {r[0] for r in c.execute("SELECT person FROM reviews WHERE decision=:d AND final IS NULL UNION SELECT person FROM review_openers WHERE decision=:d", {"d": did})}
                if not reviewers.active(p)]
        for p in gone:
            c.execute("DELETE FROM reviews WHERE decision=? AND person=? AND final IS NULL", (did, p))
            c.execute("DELETE FROM review_openers WHERE decision=? AND person=?", (did, p))
        if gone and not c.execute("SELECT 1 FROM review_openers WHERE decision=?", (did,)).fetchone():
            c.execute("UPDATE decisions SET seen=NULL WHERE id=?", (did,))
    if not gone:
        raise DecisionError("这个决定没有离职人员留下的复核")
    emit("review_dropped", "decision", id=did, users=sorted(gone), reason=reason, account=reviewers.account())
    return len(gone)


def sample(sid: str, days: int = 30, rng: random.Random | None = None) -> list[str]:
    """Final decisions for a quality check, in A2 the reviewed ones: that shows whether the review works. Rounded up, so a small scenario also gets a check."""
    rate = SAMPLE[_scenario(sid)["autonomy"]]
    with db(SCHEMA) as c:
        ids = [r[0] for r in c.execute("SELECT id FROM decisions WHERE scenario=? AND state='final' AND seeded IS NULL AND at>? "
                                       "AND id NOT IN (SELECT decision FROM reviews WHERE kind='qa') ORDER BY id", (sid, time.time() - days * 86400))]
    return sorted((rng or random.SystemRandom()).sample(ids, min(len(ids), math.ceil(len(ids) * rate))))


def unreviewed(sid: str) -> list[str]:
    """Final decisions that no person reviewed before they took effect. A quality check afterwards does not count (BIZ-12)."""
    with db(SCHEMA) as c:
        return [r[0] for r in c.execute("SELECT id FROM decisions WHERE scenario=? AND state='final' AND seeded IS NULL "
                                        "AND id NOT IN (SELECT decision FROM reviews WHERE kind='review' AND final IS NOT NULL) ORDER BY id", (sid,))]


def psi(a: list, b: list, bins: int = 10) -> float:
    """Population stability index of b against a. Numbers are cut at the deciles of a."""
    if not a or not b:
        return 0.0
    if all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in a + b):
        cuts = sorted({sorted(a)[min(len(a) - 1, i * len(a) // bins)] for i in range(1, bins)})
        key = lambda x: sum(x >= c for c in cuts)
    else:
        key = str
    ca, cb = Counter(map(key, a)), Counter(map(key, b))
    p = lambda c, k, n: max(c[k] / n, 1e-4)
    pairs = [(p(ca, k, len(a)), p(cb, k, len(b))) for k in set(ca) | set(cb)]
    return sum((y - x) * math.log(y / x) for x, y in pairs)


def _knowledge_effect(sid: str, ds: list[dict]) -> dict[str, tuple[str, float]]:
    """Document → (version in use, PSI of the AI results against its earlier versions). It shows a coincidence in time, not a cause (DAT-12)."""
    with db(SCHEMA) as c:
        used = rows(c.execute("SELECT k.* FROM decision_knowledge k JOIN decisions d ON d.id=k.decision WHERE d.scenario=? AND k.version<>'' ORDER BY d.at, d.rowid", (sid,)))
    result, by = {d["id"]: d["ai_result"] for d in ds}, defaultdict(list)
    for u in used:
        if u["decision"] in result:
            by[u["doc"]].append((u["version"], result[u["decision"]]))
    out = {}
    for doc, seen in by.items():
        now = seen[-1][0]
        a, b = [r for v, r in seen if v != now], [r for v, r in seen if v == now]
        if len(a) >= 30 and len(b) >= 30:
            out[doc] = (now, psi(a, b))
    return out


def monitor(sid: str, window_days: float = 7, now: float | None = None) -> dict:
    """Recent window against everything before it (BIZ-13). PSI 0.1 and 0.25 are rules of thumb, not a standard."""
    s, now = _scenario(sid), now or time.time()
    with db(SCHEMA) as c:
        ds = [{**d, "input": json.loads(d["input"])} for d in rows(c.execute("SELECT * FROM decisions WHERE scenario=? AND seeded IS NULL", (sid,)))]
        rv = rows(c.execute("SELECT r.*, d.ai_result, d.seeded FROM reviews r JOIN decisions d ON d.id=r.decision WHERE d.scenario=? AND r.final IS NOT NULL", (sid,)))
    cut = now - window_days * 86400
    old, new = [d for d in ds if d["at"] <= cut], [d for d in ds if d["at"] > cut]
    out: dict = {"scenario": sid, "before": len(old), "recent": len(new), "warnings": []}
    if len(old) >= 30 and len(new) >= 30:
        values = lambda ds, f: [d["input"][f] for d in ds if f in d["input"]]
        drift = {f: psi(values(old, f), values(new, f)) for f in sorted({k for d in old for k in d["input"]})}
        drift["结论"] = psi([d["ai_result"] for d in old], [d["ai_result"] for d in new])
        out["psi"] = {k: round(v, 3) for k, v in drift.items()}
        out["warnings"] += [f"{k} 的分布变化明显（PSI {v:.2f}）" for k, v in drift.items() if v >= 0.25]
    else:
        out["warnings"].append("样本不足 30 条，不计算漂移")
    effect = _knowledge_effect(sid, ds)
    out["knowledge"] = {doc: round(v, 3) for doc, (_, v) in effect.items()}
    for doc, (version, v) in effect.items():
        if v >= 0.25:
            out["warnings"].append(f"知识源 {doc} 换到版本 {version} 之后，结论的分布变化明显（PSI {v:.2f}）")
            with db(SCHEMA) as c:
                first = c.execute("INSERT OR IGNORE INTO knowledge_shifts VALUES(?,?,?)", (sid, doc, version)).rowcount
            if first:
                emit("knowledge_shift", "decision", scenario=sid, doc=doc, version=version, psi=round(v, 3))
    real = [r for r in rv if not r["seeded"]]
    if real:
        out["agreement"] = round(sum(r["final"] == r["ai_result"] for r in real) / len(real), 3)
    seeds = [r for r in rv if r["seeded"]]
    if seeds:
        out["seed_catch_rate"] = round(sum(r["final"] == r["seeded"] for r in seeds) / len(seeds), 3)
        if out["seed_catch_rate"] < 0.8:
            out["warnings"].append("复核人没有发现足够多的种子错误，人工复核可能流于形式")
    if rv and sorted(r["seconds"] for r in rv)[len(rv) // 2] < 5:
        out["warnings"].append("复核用时的中位数低于 5 秒")
    if g := s.get("group_field"):
        good, by = s["outcomes"][0], defaultdict(list)
        for d in ds:
            if d["final"] and g in d["input"]:
                by[str(d["input"][g])].append(d["final"] == good)
        rates = {k: sum(v) / len(v) for k, v in by.items() if len(v) >= 20}
        out["groups"] = {k: round(v, 3) for k, v in rates.items()}
        if len(rates) > 1 and min(rates.values()) < 0.8 * max(rates.values()):
            out["warnings"].append("不同群体的通过率相差超过五分之一，需要人工分析原因")
    emit("decision_monitor", "decision", scenario=sid, warnings=out["warnings"])
    return out


def affected(sid: str, model: str | None = None, prompt: str | None = None, since: float = 0, until: float | None = None, knowledge: str | None = None) -> list[dict]:
    """All decisions of a faulty version, so each one can be corrected (BIZ-15).

    knowledge: document@version for one version, or a document id for all its versions. unversioned() lists the records that this filter cannot judge.
    """
    doc, version = knowledge.rpartition("@")[::2] if knowledge and "@" in knowledge else (knowledge, None)
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT id, subject, ai_result, final, route FROM decisions WHERE scenario=? AND seeded IS NULL AND (? IS NULL OR model=?) AND (? IS NULL OR prompt=?) AND at>=? AND at<=? "
                              "AND (? IS NULL OR id IN (SELECT decision FROM decision_knowledge WHERE doc=? AND (? IS NULL OR version=?))) ORDER BY at",
                              (sid, model, model, prompt, prompt, since, until or time.time(), doc, doc, version, version)))


def unversioned(sid: str) -> list[str]:
    """Decisions that affected() cannot judge: an earlier release recorded them without knowledge versions, or they used something of unknown origin."""
    with db(SCHEMA) as c:
        return [r[0] for r in c.execute("SELECT id FROM decisions WHERE scenario=? AND seeded IS NULL AND (id NOT IN (SELECT decision FROM decision_knowledge) "
                                        "OR id IN (SELECT decision FROM decision_knowledge WHERE doc=?)) ORDER BY at", (sid, UNKNOWN_SOURCE))]


def appeal(did: str, text: str) -> str:
    _load(did)
    aid = new_id("APL")
    with db(SCHEMA) as c:
        c.execute("INSERT INTO appeals VALUES(?,?,?,'open',NULL,?)", (aid, did, text, time.time()))
    emit("decision_appeal", "decision", id=aid, decision=did)
    return aid


def resolve_appeal(aid: str, person: str, final: str, reason: str) -> None:
    """By a person who had no part in the first review (BIZ-14)."""
    reviewers.require(person, "复核决定")
    with db(SCHEMA) as c:
        a = c.execute("SELECT * FROM appeals WHERE id=? AND state='open'", (aid,)).fetchone()
        if not a:
            raise DecisionError("申诉不存在或已处理")
        if c.execute("SELECT 1 FROM reviews WHERE decision=? AND person=?", (a["decision"], person)).fetchone():
            raise DecisionError("申诉必须由没有参与原决定的人处理")
        if not reason.strip() or final not in _scenario(_load(a["decision"])["scenario"])["outcomes"]:
            raise DecisionError("需要有效的结论和理由")
        c.execute("UPDATE appeals SET state='closed', outcome=? WHERE id=?", (final, aid))
        _takes_effect(c, a["decision"], final)
    emit("decision_appeal_closed", "decision", id=aid, user=person, final=final, reason=reason)


def pending() -> list[dict]:
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT id, scenario, at FROM decisions WHERE state='pending' ORDER BY at"))


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("define")
    x.add_argument("spec", type=Path), reviewers.by_option(x)
    s.add_parser("pending")
    x = s.add_parser("review", help="先看证据，写下自己的判断，再看 AI 结论")
    x.add_argument("id"), x.add_argument("--by", required=True)
    for n in ("sample", "monitor"):
        s.add_parser(n).add_argument("scenario")
    s.add_parser("promise", help="核对对外承诺的人工复核方式与实际的复核记录").add_argument("scenario")
    x = s.add_parser("trace", help="列出某个模型、提示或知识源版本的全部决定")
    x.add_argument("scenario"), x.add_argument("--model"), x.add_argument("--prompt"), x.add_argument("--knowledge", metavar="文档@版本", help="只写文档编号时，列出它的全部版本")
    x = s.add_parser("stop", help="熔断：全部转人工")
    x.add_argument("scenario"), x.add_argument("--by", required=True), x.add_argument("--reason", required=True)

    def go(a) -> int:
        if a.action == "define":
            reviewers.login_as(a.by)
            with config_files.naming(a.spec):
                define(config_files.mapping(a.spec))
        elif a.action == "pending":
            print("\n".join(f"{d['id']}  {d['scenario']}" for d in pending()) or "没有待复核的决定")
        elif a.action == "review":
            reviewers.login(a.by)
            c = open_case(a.id, a.by)
            print(yaml.safe_dump(c, allow_unicode=True, sort_keys=False))
            r = own_judgement(a.id, a.by, input("你的判断：").strip())
            print(f"AI 结论：{r['ai_result']}（置信度 {r['confidence']}）")
            finish(a.id, a.by, input("最终结论：").strip(), input("理由（与 AI 或自己的判断不同时必填）："))
        elif a.action == "sample":
            print("\n".join(sample(a.scenario)) or "没有需要抽查的决定")
        elif a.action == "monitor":
            r = monitor(a.scenario)
            print(json.dumps(r, ensure_ascii=False, indent=2))
            return 1 if r["warnings"] else 0
        elif a.action == "promise":
            promise, bad = _scenario(a.scenario).get("review_promise"), unreviewed(a.scenario)
            if not promise:
                print("没有登记对外承诺：在场景中写 review_promise（every、sampled 或 none）")
                return 1
            if promise == "every" and bad:
                print(f"对外承诺每笔都由人工复核后生效，但有 {len(bad)} 笔没有生效前的复核记录：{'、'.join(bad[:20])}")
                return 1
            print(f"对外承诺：{promise}。没有发现不一致")
        elif a.action == "trace":
            for d in affected(a.scenario, a.model, a.prompt, knowledge=a.knowledge):
                print(f"{d['id']}  {d['subject']}  AI {d['ai_result']} → {d['final']}")
            if a.knowledge and (old := unversioned(a.scenario)):
                print(f"另有 {len(old)} 条记录没有知识源版本，或来源未知，不能判断是否受影响：{'、'.join(old[:20])}")
                return 1
        else:
            reviewers.login(a.by)
            switch(a.scenario, False, a.by, a.reason)
        return 0
    p.set_defaults(fn=go)

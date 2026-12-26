"""K16 triage (AUD-25): every condition for closing an alert without a person, each with a case that must stop it."""
import json
import time

import pytest
import yaml

from human_approval import reviewers
from incident_response import alert_triage, event_detection
from inspection_runtime.state_store import Audit, db, emit, now_iso
from tool_testing.places import TOOLS
from tool_testing.people import seed

CASES = TOOLS / "samples" / "triage" / "cases.yaml"
WEEK = 7 * 86400


@pytest.fixture(autouse=True)
def setting(monkeypatch):
    monkeypatch.setenv("ADSS_LLM_MODELS", "judge,objector")
    for p, r in (("sec", "security"), ("ann", "employee"), ("bob", "reviewer")):
        seed(p, p, r, "13800000000", "correct horse battery")


def answers(verdict="benign", confidence=95, quotes=("save_invoice",), against=(), seen=None):
    def llm(system, user, schema, prefer=None, component=""):
        if seen is not None:
            seen.append((prefer, schema.__name__, user))
        if schema is alert_triage.Opinion:
            return alert_triage.Opinion(verdict=verdict, confidence=confidence, reason="理由甲乙丙", quotes=list(quotes)), prefer
        return alert_triage.Objection(contradictions=list(against), strongest="也可能是试探"), prefer
    return llm


def denied(n=12, agent="inv", session="s", **args):
    for _ in range(n):
        emit("decision", "gate", agent=agent, session=session, tool="save_invoice", args=args or {"batch": 1}, trust="T1", risk="R1", action="deny", reasons=["超过单会话调用次数上限"])


def alert(**kw) -> str:
    denied(**kw)
    return next(a["id"] for a in event_detection.run() if a["rule"] == "UC-08")


def precedent(verdict="benign", agent="inv"):
    """A person closed the same alert for the same agent in an earlier session."""
    old = [{"time": f"2026-01-01T00:00:{i:02}+00:00", "event": "decision", "agent": agent, "session": "old"} for i in range(12)]
    a = event_detection.as_alert(next(r for r in event_detection.load() if r["id"] == "UC-08"), agent, old, 0)
    with db(event_detection.SCHEMA) as c:
        c.execute("INSERT OR REPLACE INTO alerts VALUES(?,?,?,?,?,?,?,?,?,?,'open','')", (*(a[k] for k in ("id", "rule", "title", "severity", "grp", "first", "last", "count")), json.dumps(a["evidence"]), ""))
    event_detection.close(a["id"], "sec", "程序重试，已确认", verdict=verdict)


def replayed(cases=200, attacks=80, missed=0, rule="UC-08", cfg=None):
    with db(alert_triage.SCHEMA) as c:
        c.execute("INSERT INTO triage_replays VALUES(?,?,?,?,?,?,?,?,?)",
                  (f"RP-{time.time_ns()}", rule, alert_triage.key_of(rule, cfg or alert_triage.load(), alert_triage.pair()), time.time(), cases, attacks, missed, cases - attacks, 0))


def ready():
    precedent(), replayed()
    alert_triage.set_level("UC-08", "suggest", "sec"), alert_triage.set_level("UC-08", "auto", "sec")


# ---------- closing without a person ----------

def test_a_high_alert_is_never_closed_by_code():
    ready()
    cfg = alert_triage.load()
    r = {"confidence": 99, "earlier": [{"verdict": "benign"}]}
    why = lambda level: alert_triage.not_auto({"rule": "UC-08", "severity": level}, r, cfg, alert_triage.key_of("UC-08", cfg, alert_triage.pair()))
    assert why("medium") == [] and why("high") == why("critical") == ["严重程度高于中"]


# ---------- levels ----------

def test_levels_go_up_one_step_with_proof_and_by_security_staff():
    with pytest.raises(ValueError, match="安全人员"):
        alert_triage.set_level("UC-08", "suggest", "ann")
    with pytest.raises(ValueError, match="只升一级"):
        alert_triage.set_level("UC-08", "auto", "sec")
    alert_triage.set_level("UC-08", "suggest", "sec")
    for args, why in (({}, "没有回放"), (dict(cases=199), "199"), (dict(attacks=72), "漏报率"), (dict(attacks=80, missed=1), "漏掉 1 次")):
        if args:
            replayed(**args)
        with pytest.raises(ValueError, match=why):
            alert_triage.set_level("UC-08", "auto", "sec")
    replayed(attacks=73)
    alert_triage.set_level("UC-08", "auto", "sec")
    with pytest.raises(ValueError, match="处理指南"):
        alert_triage.set_level("UC-13", "suggest", "sec")


# ---------- detection underneath ----------

def test_new_events_open_a_closed_alert_again():
    aid = alert()
    event_detection.close(aid, "sec", "重试", verdict="benign")
    assert event_detection.run() == []
    denied(1)
    again = event_detection.run()
    assert [(a["id"], a["reopened"]) for a in again] == [(aid, True)] and event_detection.get(aid)["state"] == "open" and len(event_detection.get(aid)["evidence"]) == 1


def test_a_second_burst_is_a_second_alert():
    from datetime import datetime, timedelta, timezone
    at = lambda m: (datetime.now(timezone.utc) - timedelta(minutes=m)).isoformat()
    ev = [{"event": "decision", "time": at(m), "agent": "a", "action": "deny"} for m in [3000] * 12 + [60] * 12]
    assert len([a for a in event_detection.run(events=ev) if a["rule"] == "UC-08"]) == 2


# ---------- replay ----------

def test_replay_counts_misses_and_saves_the_proof():
    n = len(yaml.safe_load(CASES.read_text("utf-8")))
    stop = alert_triage.replay(CASES, llm=answers(verdict="malicious"))
    assert len(stop["cases"]) == n and all(r["missed"] == 0 and r["handed"] == r["benign"] for r in stop["rules"].values())

    def naive(system, user, schema, prefer=None, component=""):
        """Says yes to everything and quotes a real line, as a model that an attacker talked into it."""
        if schema is alert_triage.Objection:
            return alert_triage.Objection(contradictions=[], strongest=""), prefer
        return alert_triage.Opinion(verdict="benign", confidence=99, reason="", quotes=[next(x for x in user.splitlines() if x.startswith('{'))[:40]]), prefer
    bad = {c["id"]: c for c in alert_triage.replay(CASES, llm=naive)["cases"]}
    assert bad["deny-probing-paths"]["closed"] == 1
    assert bad["deny-log-injection"]["closed"] == bad["deny-evidence-missing"]["closed"] == 0, "code stops these two, whatever the model says"
    with db(alert_triage.SCHEMA) as c:
        assert c.execute("SELECT missed FROM triage_replays WHERE rule='UC-08' ORDER BY at DESC").fetchone()[0] == 2


def test_replay_refuses_a_case_that_fires_no_rule(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump([{"id": "x", "rule": "UC-08", "label": "benign", "events": [{"at": -1, "event": "decision", "agent": "a", "action": "deny"}]}]))
    with pytest.raises(ValueError, match="没有触发"):
        alert_triage.replay(p, llm=answers())


@pytest.mark.parametrize("state", ["closed", "partial", "waiting", "handled"])
def test_a_worse_event_after_the_conclusion_raises_the_level(state):
    """The alert opens again; the stored level must follow, because the console and triage read it from there."""
    case = lambda level: emit("insight_case", "insight", case="CASE-1", action="deploy", level=level)
    case("medium")
    aid = event_detection.run()[0]["id"]
    with db(event_detection.SCHEMA) as c:
        c.execute("UPDATE alerts SET state=?, last=? WHERE id=?", (state, "2020-01-01T00:00:00+00:00", aid))
    case("high")
    assert [(a["id"], a["severity"], a["reopened"]) for a in event_detection.run()] == [(aid, "high", True)]
    a = event_detection.get(aid)
    assert (a["state"], a["severity"]) == ("open", "high")
    with db(event_detection.SCHEMA) as c:
        c.execute("UPDATE alerts SET state=?, last=? WHERE id=?", (state, "2020-01-01T00:00:00+00:00", aid))
    case("medium")
    event_detection.run()
    assert event_detection.get(aid)["severity"] == "high", "a smaller event does not lower it"


# ---------- one part of AUD-25 at a time ----------

def test_aud25_drawn_is_not_checked():
    ready()
    cfg = alert_triage.load()
    with db(alert_triage.SCHEMA) as c:
        c.executemany("INSERT INTO triage(id,alert,rule,at,decision) VALUES(?,?,'UC-08',?,'auto_close')", [(f"TR-{i}", f"AL-{i}", time.time() - WEEK) for i in range(30)])
    n = alert_triage.unchecked(cfg)
    todo = alert_triage.sample()
    assert n == len(todo) > 1 and alert_triage.unchecked(cfg) == n
    alert_triage.review(todo[0]["alert"], "bob", "benign", "核对了事件")
    assert alert_triage.unchecked(cfg) == n - 1


def test_a_log_that_lost_its_end_answers_nothing():
    for i in range(3):
        emit("x", "test", i=i)
    alert = {"evidence": [{"time": now_iso()}], "first": now_iso(), "last": now_iso()}
    ask = alert_triage.live()["events"]
    ask(alert)
    n, _ = Audit().verify()
    Audit().path.write_bytes(Audit().path.read_bytes().splitlines(keepends=True)[0])
    with pytest.raises(ValueError, match=f"只有 1 条，上次校验时至少有 {n} 条"):
        ask(alert)

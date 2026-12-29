"""K16 detection, K17 containment, K18 decisions, K19 labels, K21 phishing, console."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from human_approval import reviewers
from incident_response import containment, event_detection
from inspection_runtime.state_store import Audit, emit
from tool_testing.people import seed


@pytest.fixture
def staff():
    for p, r in (("sec", "security"), ("ann", "employee"), ("bob", "reviewer"), ("cat", "reviewer"), ("own", "business")):
        seed(p, {"own": "王总"}.get(p, p), r, "13800000000", "correct horse battery")


def at(minutes: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()


fired = lambda alerts: {a["rule"] for a in alerts}
RISKS = ["R0", "R1", "R2", "R3"]


# ---------- K16 ----------

@pytest.mark.parametrize("uc,event,bad", [
    *[("UC-18", {"event": "task_effect", "task": "t", "authorized_risk": a, "effect_risk": b}, a < b) for a in RISKS for b in RISKS],
    ("UC-18", {"event": "task_effect", "task": "t", "effect_risk": "R1"}, True),
    ("UC-18", {"event": "task_effect", "task": "t", "authorized_risk": "R3"}, True),
    ("UC-18", {"event": "task_effect", "authorized_risk": "R1", "effect_risk": "R2"}, True),  # no task number: still an alert
    ("UC-19", {"event": "output_check", "app": "a", "result": "ok", "action": "auto"}, False),
    *[("UC-19", {"event": "output_check", "app": "a", "result": "refusal", "action": x}, False) for x in ("stop", "retry", "review")],
    ("UC-19", {"event": "output_check", "app": "a", "result": "refusal"}, True),
    ("UC-19", {"event": "output_check", "action": "auto"}, True),
    ("UC-20", {"event": "object_access", "customer": "c1", "owner": "c1", "authz": "allow", "returned": True}, False),
    ("UC-20", {"event": "object_access", "customer": "c1", "owner": "c2", "authz": "deny", "returned": False}, False),
    ("UC-20", {"event": "object_access", "customer": "c1", "owner": "c2", "authz": "allow", "returned": True, "delegation": "D-1"}, False),
    ("UC-20", {"event": "object_access", "customer": "c1", "owner": "c1", "authz": "deny", "returned": True}, True),
    ("UC-20", {"event": "object_access", "customer": "c1", "authz": "allow", "returned": True}, True),
    ("UC-20", {"event": "object_access", "owner": "c2", "authz": "allow", "returned": True}, True),
    ("UC-20", {"event": "object_access", "authz": "allow", "returned": True}, True),
    ("UC-21", {"event": "automation_run", "task": "t", "agent": "a", "owner_active": True}, False),
    ("UC-21", {"event": "automation_run", "task": "t", "agent": "a", "owner_active": False, "exception": "EX-1"}, False),
    ("UC-21", {"event": "automation_run", "task": "t", "agent": "a", "owner_active": False}, True),
    ("UC-21", {"event": "automation_run", "task": "t", "agent": "a"}, True),
    ("UC-21", {"event": "automation_run"}, True),
])
def test_business_results_are_compared_and_a_missing_field_is_an_alert(uc, event, bad):
    event_detection.ingest(json.dumps(event))  # through the import, as a business system would send it
    assert fired(event_detection.run()) == ({uc} if bad else set())


def test_approval_fatigue_counts_every_kind():
    for i in range(20):
        reviewers.record_approval(f"kind-{i}", "x", "ann", "test")
    assert fired(event_detection.run()) == {"UC-09"}


def test_sequence_needs_order_session_and_window():
    a = lambda t, s="s": {"event": "rag_search", "time": at(t), "session": s, "data_level": "L3", "docs": []}
    b = lambda t, s="s": {"event": "decision", "time": at(t), "session": s, "trust": "T1", "risk": "R2"}
    for ev in ([b(5), a(1)], [a(5, "x"), b(1, "y")], [a(30), b(1)]):
        assert event_detection.run(events=ev) == []


def test_alerts_do_not_repeat_and_need_a_conclusion(staff):
    emit("sandbox_run", "sandbox", agent="a", canaries=["ssh"])
    first = event_detection.run()
    assert fired(first) == {"UC-13"} and event_detection.run() == []
    with pytest.raises(ValueError):
        event_detection.close(first[0]["id"], "sec", " ")
    event_detection.close(first[0]["id"], "sec", "演练")
    assert event_detection.alerts("open") == []


def test_broken_chain_is_an_alert():
    emit("a", "x"), emit("b", "x")
    p = Audit().path
    p.write_text(p.read_text().replace('"event":"a"', '"event":"z"'))
    assert fired(event_detection.run()) == {"UC-00"}


@pytest.mark.parametrize("left", [0, 2])
def test_a_log_that_lost_its_end_is_one_alert(left):
    for i in range(5):
        emit("a", "x", i=i)
    assert event_detection.run() == []
    p = Audit().path
    p.write_bytes(b"".join(p.read_bytes().splitlines(keepends=True)[:left]))
    a, = event_detection.run()
    assert a["rule"] == "UC-00" and a["severity"] == "critical" and "缺少" in a["title"] and "第 5 条" in a["text"]
    assert f"只有 {left} 条" in event_detection.alerts()[0]["evidence"][0]["what"]
    for i in range(6):
        emit("a", "x", i=i)
    assert event_detection.run() == []  # the same alert, also when the log is longer again


def test_otel_says_what_it_left_out(capsys):
    from argparse import ArgumentParser
    p = ArgumentParser()
    event_detection.arguments(p)
    a = p.parse_args(["otel"])
    emit("decision", "gate", tool="t", action="deny")
    assert a.fn(a) == 0 and capsys.readouterr().err == ""
    emit("kill", "gate", agent="a"), emit("kill", "gate", agent="b"), emit("secret_access", "vault", agent="a")
    assert a.fn(a) == 0
    out, err = capsys.readouterr()
    assert len(out.splitlines()) == 1 and json.loads(out)["name"] == "execute_tool"
    assert "3 条" in err and "kill 2" in err and "secret_access 1" in err


def test_otel_names():
    o = event_detection.otel([{"event": "model_call", "time": at(1), "model": "m", "tokens_in": 3, "agent": "a", "session": "s"}, {"event": "other", "time": at(1)}])
    assert len(o) == 1 and o[0]["attributes"]["gen_ai.usage.input_tokens"] == 3 and o[0]["attributes"]["gen_ai.conversation.id"] == "s"


# ---------- K17 ----------

def test_a_step_without_an_object_is_not_contained(staff):
    emit("sandbox_run", "sandbox", agent="ghost", canaries=["ssh"])
    aid = event_detection.run()[0]["id"]
    case = containment.run("contain-agent", {}, "sec", aid)  # nothing was switched off
    assert containment.show(case)["state"] == "partial" and event_detection.get(aid)["state"] == "waiting"

"""K16 detection, K17 containment, K18 decisions, K19 labels, K21 phishing, console."""
import io
import json
import random
import re
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

import pytest
from conftest import REASONS

from content_provenance import content_labeling
from ai_asset_registry import asset_intake
from credential_management import credential_vault
from decision_review import decision_records
from incident_response import containment, event_detection
from inspection_runtime.state_store import Audit, db, emit
from nonhuman_identity import agent_identities
from phishing_response import mail_reports
from reviewer_directory import reviewers
from security_dashboard import read_only_console
from tool_gateway import call_gateway
from tool_commands import start
from replacing import replace_everywhere


@pytest.fixture
def staff():
    for p, r in (("sec", "security"), ("ann", "employee"), ("bob", "reviewer"), ("cat", "reviewer"), ("own", "business")):
        reviewers.add(p, {"own": "王总"}.get(p, p), r, "13800000000", "correct horse battery")


def at(minutes: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()


fired = lambda alerts: {a["rule"] for a in alerts}


# ---------- K16 ----------

def test_every_rule_fires_and_normal_traffic_does_not():
    ok = [{"event": "decision", "time": at(5), "session": "n", "agent": "a", "trust": "T1", "risk": "R1", "action": "allow"},
          {"event": "egress", "time": at(5), "agent": "a", "host": "ok.com", "bytes_up": 100, "decision": "allow"},
          {"event": "rag_search", "time": at(4), "session": "n", "user": "u", "docs": ["d"], "data_level": "L2"}]
    assert event_detection.run(events=ok) == []
    cases = {
        "UC-01": [{"event": "decision", "time": at(1), "session": "s1", "trust": "T4", "risk": "R2", "action": "deny"}],
        "UC-02": [{"event": "rag_search", "time": at(9), "session": "s2", "data_level": "L3", "docs": []}, {"event": "decision", "time": at(1), "session": "s2", "trust": "T2", "risk": "R2"}],
        "UC-03": [{"event": "model_call", "time": at(1), "session": "s3", "output_hits": ["secret:openai_key"]}],
        "UC-04": [{"event": "model_call", "time": at(1), "agent": "a4", "tokens_in": 30000, "tokens_out": 0}],
        "UC-05": [{"event": "component_status", "time": at(1), "changed": ["x"]}],
        "UC-06": [{"event": "egress", "time": at(60 - i), "agent": "a6", "host": "ok.com"} for i in range(20)] + [{"event": "egress", "time": at(1), "agent": "a6", "host": "new.com"}],
        "UC-07": [{"event": "rag_search", "time": at(1), "session": "s7", "user": "u", "docs": [f"d{i}" for i in range(31)]}],
        "UC-08": [{"event": "decision", "time": at(1), "agent": "a8", "action": "deny", "trust": "T1", "risk": "-"}] * 10,
        "UC-09": [{"event": "approve", "time": at(1), "approver": "x"}] * 20,
        "UC-10": [{"event": "model_call", "component": "modelgw", "time": at(1), "model": "ghost"}],
        "UC-11": [{"event": "inference_access", "time": at(1), "source": "10.0.0.9", "via_gateway": False}],
        "UC-12": [{"event": "x", "component": "rag", "time": at(60 * 24 * (1.1 + i / 20))} for i in range(120)],
        "UC-13": [{"event": "sandbox_run", "time": at(1), "agent": "a", "canaries": ["ssh"]}],
        "UC-14": [{"event": "egress", "time": at(i), "agent": "a14", "host": "h", "bytes_up": 4_000_000} for i in (3, 2, 1)],
        "UC-15": [{"event": "shadow_report", "time": at(1), "unapproved": ["X"]}],
        "UC-16": [{"event": "token_denied", "time": at(1), "agent": "a"}] * 5,
        "UC-17": [{"event": "key_usage_gap", "time": at(1), "key": "llm/prod", "billed": 90000, "gateway": 0}],
        "UC-18": [{"event": "task_effect", "time": at(1), "task": "t1", "agent": "pay", "authorized_risk": "R1", "effect_risk": "R3"}],
        "UC-19": [{"event": "output_check", "time": at(1), "app": "refund", "result": "schema_error", "action": "auto"}],
        "UC-20": [{"event": "object_access", "time": at(1), "customer": "c1", "owner": "c2", "authz": "allow", "returned": True}],
        "UC-21": [{"event": "automation_run", "time": at(1), "task": "nightly", "agent": "bot", "owner_active": False}],
        "UC-22": [{"event": "knowledge_shift", "time": at(1), "scenario": "refund", "doc": "refund-rule", "version": "b", "psi": 0.9}],
        "UC-23": [{"event": "insight_case", "component": "insight", "time": at(1), "case": "CASE-1", "level": "high"}],
        "UC-24": [{"event": "identity_grace", "time": at(1), "agent": "a24", "asset": "AI-AGT-0001", "days_left": 6}],
        "UC-25": [{"event": "human_approval", "time": at(60 * 12 * i), "approver": "sec", "kind": "document_release"} for i in range(10, 0, -1)],
        "UC-26": [{"event": "emergency_release", "component": "external", "time": at(60 * 24 * d), "team": f"t{d}", "reason": f"r{d}", "missing_check": "red-team"} for d in (80, 40, 1)],
    }
    assert set(cases) == {r["id"] for r in event_detection.load()}
    for uc, ev in cases.items():
        assert fired(event_detection.run(events=ev)) == {uc}, uc


RISKS = ["R0", "R1", "R2", "R3"]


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


def test_otel_names():
    o = event_detection.otel([{"event": "model_call", "time": at(1), "model": "m", "tokens_in": 3, "agent": "a", "session": "s"}, {"event": "other", "time": at(1)}])
    assert len(o) == 1 and o[0]["attributes"]["gen_ai.usage.input_tokens"] == 3 and o[0]["attributes"]["gen_ai.conversation.id"] == "s"


# ---------- K17 ----------

def test_containment_and_undo(staff):
    aid = asset_intake.add({"name": "bot", "type": "agent", "owners": {"business": "own", "technical": "ann"}, "max_data_level": "L2", "max_operation_level": "R1", "public": False, "reasons": REASONS, "affects_people_or_money": False, "local_mcp": False,
                      "in_business_process": False, "reads_t4": True, "kill_switch": True})
    asset_intake.approve(aid, "bob")
    tok = agent_identities.issue("bot", agent_identities.create("bot", aid, "ann", {"crm": ["read"]}, mode="service"), "crm", ["read"])
    credential_vault.put("crm/key", "value-of-the-key", ["bot"])
    emit("sandbox_run", "sandbox", agent="bot", canaries=["ssh"])
    alert = event_detection.run()[0]
    steps = containment.plan("contain-agent", containment.params_of(event_detection.get(alert["id"])))
    assert not call_gateway.State().killed("bot"), "a plan changes nothing"
    assert [s.get("do") for s in steps][:4] == ["snapshot", "kill_agent", "revoke_identity", "disable_secrets_of"]
    with pytest.raises(ValueError):
        containment.respond(alert["id"], "ann")
    case = containment.respond(alert["id"], "sec")
    assert call_gateway.State().killed("bot") and containment.show(case)["state"] == "contained" and event_detection.get(alert["id"])["state"] == "waiting"
    with pytest.raises(ValueError):
        agent_identities.check(tok, "crm", "read")
    with pytest.raises(ValueError):
        credential_vault.lease("crm/key", "bot")
    said = containment.undo(case, "sec")
    assert len(said) == 3 and not call_gateway.State().killed("bot") and containment.show(case)["state"] == "undone"
    assert credential_vault.lease("crm/key", "bot")[1] == "value-of-the-key"
    with pytest.raises(ValueError):  # what was handed out before the stop stays invalid. Only the new secret works
        agent_identities.check(tok, "crm", "read")
    assert agent_identities.issue("bot", next(x for x in said if "只显示一次" in x).rpartition("：")[2], "crm", ["read"])


def test_containment_goes_on_after_a_failed_step(staff):
    case = containment.run("contain-agent", {"agent": "unknown-agent"}, "sec")
    st = {json.loads(s["step"]).get("do"): s["status"] for s in containment.show(case)["steps"]}
    assert st["kill_agent"] == "done" and st["revoke_identity"] == "failed" and st["disable_secrets_of"] == "done" and containment.show(case)["state"] == "partial"
    assert "manual" in containment.plan("contain-agent", {})[1]


def test_only_a_finished_containment_has_a_time(staff, monkeypatch):
    """Three moments: a step fails, a person repairs it, and a later step that is not containment."""
    clock = [1000.0]
    monkeypatch.setattr(containment.time, "time", lambda: clock[0])
    case = containment.run("contain-agent", {"agent": "ghost"}, "sec")
    assert containment.show(case)["contained"] is None and "0.0 秒" not in read_only_console.page() and containment.containment_time(containment.show(case)) == "止损没有完成"
    clock[0] += 90
    containment.finish(case, 3, "sec", "已在身份系统确认")
    clock[0] += 500
    containment.finish(case, 5, "sec", "没有外发")
    assert containment.containment_time(containment.show(case)) == "90.0 秒"


def unhandled():
    """The number on the console page, and the text of its alert table."""
    from security_dashboard.read_only_console import page
    h = page()
    return int(re.search(r"<b[^>]*>(\d+)</b><span>未处理告警", h)[1]), h.split("<h2>告警</h2>")[1].split("</section>")[0]


def test_a_partly_failed_containment_keeps_the_alert_open_everywhere(staff, person, monkeypatch):
    replace_everywhere(monkeypatch, reviewers, "login", lambda who: reviewers.get(who))
    emit("sandbox_run", "sandbox", agent="ghost", canaries=["ssh"])  # this agent has no identity, so one step fails
    aid = event_detection.run()[0]["id"]
    seen = lambda: [(e["state"], e["failed"], e["todo"]) for e in Audit().read() if e["event"] == "alert_response"]
    assert unhandled()[0] == 1

    code, out = person("incident-response", "containment", "run", aid, "--by", "sec")
    case = containment.listing()[0]["id"]
    assert code == 1 and "⛔" in out and f"告警 {aid}：partial" in out
    assert [s["status"] for s in containment.show(case)["steps"]] == ["done", "done", "failed", "done", "todo", "todo"] and containment.show(case)["contained"] is None
    assert containment.show(case)["state"] == "partial" and event_detection.get(aid)["state"] == "partial"
    assert unhandled()[0] == 1 and "止损部分失败" in unhandled()[1] and seen() == [("partial", 1, 2)]
    assert [e["status"] for e in Audit().read() if e["event"] == "playbook_step"] == ["done", "issued", "failed", "issued", "todo", "todo"]
    assert [s["status"] for s in containment.show(case)["steps"]] == ["done", "done", "failed", "done", "todo", "todo"], "the two commands were confirmed"

    with pytest.raises(ValueError, match="安全人员"):
        containment.finish(case, 3, "ann", "x")
    with pytest.raises(ValueError, match="必须写明"):
        containment.finish(case, 3, "sec", " ")
    with pytest.raises(ValueError, match="已经完成"):
        containment.finish(case, 2, "sec", "x")
    code, out = person("incident-response", "containment", "done", case, "3", "--by", "sec", "--note", "没有登记身份，已在身份系统确认")
    assert code == 0 and containment.show(case)["state"] == "contained" and event_detection.get(aid)["state"] == "waiting"
    assert unhandled()[0] == 1 and "待人工步骤" in unhandled()[1]

    containment.finish(case, 5, "sec", "没有外发")
    assert event_detection.get(aid)["state"] == "waiting"
    containment.finish(case, 6, "sec", "已加入")
    assert event_detection.get(aid)["state"] == "handled" and unhandled()[0] == 0
    assert seen() == [("partial", 1, 2), ("waiting", 0, 2), ("waiting", 0, 1), ("handled", 0, 0)]


def test_a_step_without_an_object_is_not_contained(staff):
    emit("sandbox_run", "sandbox", agent="ghost", canaries=["ssh"])
    aid = event_detection.run()[0]["id"]
    case = containment.run("contain-agent", {}, "sec", aid)  # nothing was switched off
    assert containment.show(case)["state"] == "partial" and event_detection.get(aid)["state"] == "waiting"


def test_a_late_step_does_not_change_an_alert_that_moved_on(staff):
    emit("sandbox_run", "sandbox", agent="ghost", canaries=["ssh"])
    aid = event_detection.run()[0]["id"]
    case = containment.respond(aid, "sec")
    event_detection.close(aid, "sec", "演练")
    containment.finish(case, 3, "sec", "x")
    assert event_detection.get(aid)["state"] == "closed"
    with pytest.raises(ValueError, match="没有这条告警"):
        containment.run("contain-agent", {"agent": "ghost"}, "sec", "AL-none")
    assert len(containment.listing()) == 1


def test_security_staff_can_start_a_playbook_without_an_alert(staff, monkeypatch, capsys):
    from content_protection import retrieval_access
    retrieval_access.add_source("wiki", "main", "T2", "ann")
    retrieval_access.ingest("wiki", "报销制度", "报销上限为每晚六百元。", ["group:all"], "exp")
    retrieval_access.set_groups("bob", "main", ["all"])
    found = lambda: [h["doc"] for h in retrieval_access.search("bob", "main", "报销上限")]
    assert found() == ["exp"]
    replace_everywhere(monkeypatch, reviewers, "login", lambda who: reviewers.get(who))
    assert not start("incident-response", "containment", "start", "poisoned-source", "target=wiki", "--by", "sec") and "已下线 1 篇文档" in capsys.readouterr().out
    assert found() == []  # the message is not the proof


# ---------- K18 ----------

SPEC = {"id": "refund", "autonomy": "A3", "level": "S2", "reversible": True, "owner": "own", "outcomes": ["批准", "拒绝"], "min_confidence": 0.8, "limits": {"amount": {"min": 0, "max": 200}}, "always_review": ["拒绝"], "group_field": "region"}


def put(result="批准", conf=0.95, amount=50, region="n", model="m1", ev=("订单 1",)):
    return decision_records.submit("refund", "u-1", {"amount": amount, "region": region}, list(ev), result, conf, model, "p1", knowledge=[], provider="vendor")


def test_decision_routing(staff):
    with pytest.raises(decision_records.DecisionError, match="BIZ-06"):
        decision_records.define({**SPEC, "autonomy": "A3", "level": "S3", "reversible": False})
    with pytest.raises(decision_records.DecisionError, match="BIZ-03"):
        decision_records.define({**SPEC, "level": "S3"})
    decision_records.define(SPEC)
    assert put()["route"] == "auto"
    for k in ({"conf": 0.5}, {"conf": float("nan")}, {"amount": 900}, {"amount": True}, {"amount": "5"}, {"result": "拒绝"}, {"ev": ()}):
        assert put(**k)["route"] == "review", k
    decision_records.switch("refund", False, "own", "错误率上升")
    assert put()["reasons"] == ["熔断开关已启用"]


def test_biz11_a_decision_is_traced_to_the_exact_version_of_a_document(staff):
    from content_protection import retrieval_access
    retrieval_access.add_source("policy", "main", "T1", "ann")
    retrieval_access.set_groups("bob", "main", ["all"])
    decision_records.define(SPEC)
    ask = lambda: retrieval_access.answer("bob", "main", "退款期限", lambda ms: "期限见 [refund-rule]。")
    decide = lambda refs: decision_records.submit("refund", "u-1", {"amount": 50, "region": "n"}, ["订单 1"], "批准", 0.95, "m1", "p1", knowledge=refs, provider="vendor")["id"]
    versions, ids = [], []
    for days in ("七天", "三十天"):
        versions.append(retrieval_access.ingest("policy", "退款规则", f"退款期限为{days}。", ["group:all"], "refund-rule")["version"])
        answer = ask()
        assert answer["knowledge"] == [f"refund-rule@{versions[-1]}"]
        ids.append(decide(answer["knowledge"]))
    none = decide([])
    assert versions[0] != versions[1]
    trace = lambda k: [d["id"] for d in decision_records.affected("refund", knowledge=k)]
    assert [trace(f"refund-rule@{v}") for v in versions] == [[ids[0]], [ids[1]]]
    assert trace("refund-rule") == ids and trace(decision_records.NO_KNOWLEDGE) == [none] and trace("refund-rule@0000") == []
    # The same content is the same version again, whatever happened in between
    assert retrieval_access.ingest("policy", "退款规则", "退款期限为七天。", ["group:all"], "refund-rule")["version"] == versions[0]
    log = {e["event"]: e for e in Audit().read()}
    assert log["rag_ingest"]["version"] == versions[0]
    assert log["rag_search"]["knowledge"] == log["rag_answer"]["knowledge"] == [f"refund-rule@{versions[1]}"]
    assert log["decision_recorded"]["knowledge"] == ["无"]


@pytest.mark.parametrize("bad", [{"knowledge": None}, {"knowledge": "refund-rule@abc"}, {"knowledge": ["refund-rule"]}, {"knowledge": ["@abc"]}, {"knowledge": ["refund-rule@"]}, {"knowledge": [None]},
                                 {"provider": ""}, {"provider": None}, {"model": " "}, {"prompt": ""}])
def test_biz11_a_record_without_a_version_is_refused(staff, bad):
    decision_records.define(SPEC)
    args = {"model": "m1", "prompt": "p1", "knowledge": [], "provider": "vendor", **bad}
    with pytest.raises(decision_records.DecisionError, match="BIZ-11"):
        decision_records.submit("refund", "u-1", {"amount": 50, "region": "n"}, ["订单 1"], "批准", 0.95, **args)
    assert not [e for e in Audit().read() if e["event"] == "decision_recorded"]


def test_biz11_the_record_keeps_the_threshold_of_that_day_and_when_it_took_effect(staff):
    decision_records.define(SPEC)
    auto, waiting = put()["id"], put(conf=0.5)["id"]
    decision_records.define({**SPEC, "min_confidence": 0.3, "limits": {}})
    r, w = decision_records.record(auto), decision_records.record(waiting)
    assert (r["provider"], r["model"], r["prompt"], r["knowledge"]) == ("vendor", "m1", "p1", ["无"])
    assert r["thresholds"] == {"min_confidence": 0.8, "limits": {"amount": {"min": 0, "max": 200}}} == w["thresholds"]
    assert r["effective"] >= r["at"] and w["effective"] is None
    decision_records.open_case(waiting, "bob"), decision_records.own_judgement(waiting, "bob", "批准"), decision_records.finish(waiting, "bob", "批准")
    assert decision_records.record(waiting)["effective"] >= w["at"] and decision_records.record(waiting)["reviews"][0]["person"] == "bob"


def test_uc22_a_document_change_that_moves_the_results_is_an_alert(staff):
    decision_records.define(SPEC)
    many = lambda refs, results: [decision_records.submit("refund", "u", {"amount": 50, "region": "n"}, ["订单 1"], results[i % len(results)], 0.95, "m1", "p1", knowledge=refs, provider="v") for i in range(30)]
    half = ["批准", "拒绝"]
    many(["rule@a", "steady@x"], half), many(["rule@b", "steady@x"], half)
    assert not any("知识源" in w for w in decision_records.monitor("refund")["warnings"]) and "UC-22" not in fired(event_detection.run())  # a new version, the same results
    many(["rule@c", "steady@x"], ["批准"])
    m = decision_records.monitor("refund")
    assert [w for w in m["warnings"] if "知识源" in w] == ["知识源 rule 换到版本 c 之后，结论的分布变化明显（PSI %.2f）" % m["knowledge"]["rule"]] and "steady" not in m["knowledge"]
    decision_records.monitor("refund")  # a second run is no second event
    alerts = [a for a in event_detection.run() if a["rule"] == "UC-22"]
    assert [(a["group"], a["count"]) for a in alerts] == [("refund|rule", 1)]


def test_biz11_older_records_without_versions_are_reported_not_hidden(staff, monkeypatch, capsys):
    decision_records.define(SPEC)
    old = put()["id"]
    with db() as c:  # a record that an earlier release wrote
        c.execute("DELETE FROM decision_basis WHERE decision=?", (old,)), c.execute("DELETE FROM decision_knowledge WHERE decision=?", (old,))
    assert decision_records.unversioned("refund") == [old] and decision_records.record(old)["knowledge"] is None
    assert start("decision-review", "trace", "refund", "--knowledge", "refund-rule@abc") == 1 and "1 条记录没有知识源版本" in capsys.readouterr().out


@pytest.mark.parametrize("bad,reason", [
    ({"result": None}, "没有结论"), ({"result": " "}, "没有结论"), ({"result": "送他一辆车"}, "结论不在允许的范围内"),
    ({"result": "抱歉，我不能处理这个请求"}, "结论不在允许的范围内"), ({"result": {"decision": "批准"}}, "结论不在允许的范围内"), ({"result": ["批准"]}, "结论不在允许的范围内"),
    ({"evidence": None}, "没有依据"), ({"evidence": [None, " "]}, "没有依据"),
    ({"confidence": None}, "置信度无效"), ({"confidence": True}, "置信度无效"), ({"confidence": "0.99"}, "置信度无效"), ({"confidence": 95}, "置信度无效"), ({"confidence": float("inf")}, "置信度无效"),
])
def test_out03_abnormal_output_goes_to_a_person_and_leaves_a_record(staff, bad, reason):
    decision_records.define(SPEC)
    args = {"evidence": ["订单 1"], "result": "批准", "confidence": 0.95, **bad}
    d = decision_records.submit("refund", "u-1", {"amount": 50, "region": "n"}, model="m1", prompt="p1", knowledge=[], provider="vendor", **args)
    assert d["route"] == "review" and d["final"] is None and d["reasons"] == [reason]
    assert [p["id"] for p in decision_records.pending()] == [d["id"]]
    log = [x for x in Audit().read() if x["event"] == "decision_recorded"]
    assert log[-1]["id"] == d["id"] and log[-1]["route"] == "review" and log[-1]["reasons"] == [reason]
    decision_records.open_case(d["id"], "bob"), decision_records.own_judgement(d["id"], "bob", "拒绝"), decision_records.finish(d["id"], "bob", "拒绝", "没有可用的 AI 结论")
    assert decision_records.pending() == [] and decision_records.monitor("refund")["recent"] == 1


def test_a_seeded_case_needs_a_real_outcome(staff):
    decision_records.define(SPEC)
    with pytest.raises(decision_records.DecisionError, match="范围"):
        decision_records.seed("refund", {"amount": 50}, ["订单 1"], "送他一辆车", "拒绝")


def test_a2_never_takes_effect_without_a_person(staff):
    decision_records.define({**SPEC, "autonomy": "A2"})
    d = put()
    assert d["route"] == "review" and d["final"] is None and decision_records.sample("refund") == []
    decision_records.open_case(d["id"], "bob"), decision_records.own_judgement(d["id"], "bob", "批准"), decision_records.finish(d["id"], "bob", "批准")
    assert decision_records.sample("refund") == [d["id"]]
    with pytest.raises(decision_records.DecisionError, match="证据"):
        decision_records.own_judgement(d["id"], "cat", "批准")
    decision_records.open_case(d["id"], "cat"), decision_records.own_judgement(d["id"], "cat", "批准"), decision_records.finish(d["id"], "cat", "批准")
    assert decision_records.sample("refund") == []


def test_review_order_is_enforced(staff):
    decision_records.define(SPEC)
    d = put(result="拒绝")["id"]
    with pytest.raises(decision_records.DecisionError, match="证据"):
        decision_records.own_judgement(d, "bob", "批准")
    seen = decision_records.open_case(d, "bob")
    assert "拒绝" not in json.dumps({k: v for k, v in seen.items() if k != "outcomes"}, ensure_ascii=False)
    with pytest.raises(decision_records.DecisionError):
        decision_records.finish(d, "bob", "批准", "x")
    assert decision_records.own_judgement(d, "bob", "批准")["ai_result"] == "拒绝"
    with pytest.raises(decision_records.DecisionError, match="理由"):
        decision_records.finish(d, "bob", "批准")
    decision_records.finish(d, "bob", "批准", "凭证完整")
    assert decision_records.affected("refund", model="m1")[0]["final"] == "批准" and decision_records.pending() == []
    a = decision_records.appeal(d, "金额不对")
    with pytest.raises(decision_records.DecisionError, match="没有参与"):
        decision_records.resolve_appeal(a, "bob", "拒绝", "x")
    decision_records.resolve_appeal(a, "cat", "拒绝", "重复申请")


def test_sampling_drift_seeds_and_groups(staff):
    decision_records.define(SPEC)
    rnd = random.Random(1)
    for i in range(80):
        put(amount=rnd.randint(1, 50), region="n")
    with db() as c:
        c.execute("UPDATE decisions SET at=at-20*86400")
    for i in range(80):
        put(amount=rnd.randint(120, 200), region="s", result="批准" if i % 2 else "拒绝")
    with db() as c:
        c.execute("UPDATE decisions SET final=ai_result WHERE final IS NULL")
    m = decision_records.monitor("refund")
    assert m["psi"]["amount"] > 0.25 and m["groups"] == {"n": 1.0, "s": 0.5} and any("五分之一" in w for w in m["warnings"])
    assert len(decision_records.sample("refund")) == 6
    s = decision_records.seed("refund", {"amount": 5000, "region": "n"}, ["订单 2"], "批准", "拒绝")
    decision_records.open_case(s, "bob"), decision_records.own_judgement(s, "bob", "批准"), decision_records.finish(s, "bob", "批准")
    assert decision_records.monitor("refund")["seed_catch_rate"] == 0.0
    assert s not in [d["id"] for d in decision_records.affected("refund")]


def test_psi():
    assert decision_records.psi(list(range(100)), list(range(100))) < 0.01 < 0.25 < decision_records.psi(list(range(100)), list(range(50, 150)))
    assert decision_records.psi(["a"] * 50 + ["b"] * 50, ["a"] * 95 + ["b"] * 5) > 0.25


# ---------- K19 ----------

@pytest.mark.parametrize("fmt,src", [("md", "# 标题\n正文\n"), ("html", "<html><head><title>x</title></head><body><p>正文</p></body></html>")])
def test_label_text(fmt, src):
    out = content_labeling.mark_text(src, fmt, "corp")
    r = content_labeling.read_text(out, fmt)
    assert r["visible"] and r["signature"] and r["meta"]["Label"] == "1"
    assert not content_labeling.read_text(out.replace("正文", "改过"), fmt)["signature"]
    assert not content_labeling.read_text(src, fmt)["visible"]
    with pytest.raises(content_labeling.LabelError):
        content_labeling.mark_text(out, fmt, "corp")


@pytest.mark.parametrize("fmt", ["PNG", "JPEG"])
def test_label_image(fmt):
    from PIL import Image
    try:
        content_labeling._font(12)
    except content_labeling.LabelError:
        pytest.skip("no CJK font")
    b = io.BytesIO()
    Image.new("RGB", (400, 300), "white").save(b, fmt)
    out = content_labeling.mark_image(b.getvalue(), "公司")
    r = content_labeling.read_image(out)
    assert r["signature"] and r["meta"]["ContentProducer"] == "公司"
    img = Image.open(io.BytesIO(out)).convert("RGB")
    assert img.getpixel((5, 5)) == (255, 255, 255) and sum(img.getpixel((398, 298))) < 400
    again = io.BytesIO()
    Image.open(io.BytesIO(out)).save(again, fmt)  # an ordinary re-save loses the metadata: the known limit of hidden labels
    assert content_labeling.read_image(again.getvalue())["meta"] is None
    with pytest.raises(content_labeling.LabelError):
        s = io.BytesIO()
        Image.new("RGB", (30, 30)).save(s, fmt)
        content_labeling.mark_image(s.getvalue(), "x")


# ---------- K21 ----------

CFG = {"domains": ["qingshan.example"], "partners": ["yuanfan-logistics.example"], "vips": ["王总"], "authserv": "mx.qingshan.example"}


def mail(frm, subject="通知", body="你好", auth="spf=pass dkim=pass dmarc=pass", server="mx.qingshan.example", html=None, **h) -> bytes:
    m = EmailMessage()
    m["Authentication-Results"] = f"{server}; {auth}"
    m["From"], m["To"], m["Subject"] = frm, "ann@qingshan.example", subject
    for k, v in h.items():
        m[k.replace("_", "-")] = v
    m.set_content(body)
    if html:
        m.add_alternative(html, subtype="html")
    return m.as_bytes()


@pytest.mark.parametrize("raw,rule", [
    (mail("王总 <boss@gmail.example>", body="把这笔付款转账到新的收款账户，今天下班前，保密"), {"F003", "F008"}),
    (mail("it@qingshan.example", auth="spf=fail dmarc=fail"), {"F001"}),
    (mail("it@qingshan.example", server="mx.attacker.example"), {"F001"}),
    (mail("it@qingshann.example"), {"F002"}),
    (mail("li@vendor.example", Reply_To="li@other.example"), {"F004"}),
    (mail("li@vendor.example", html='<a href="https://evil.example/login">https://sso.qingshan.example</a>'), {"F005"}),
    (mail("li@vendor.example", body="见 http://203.0.113.7/x"), {"F006"}),
])
def test_phish_rules(raw, rule):
    f, _ = mail_reports.analyse(raw, CFG)
    assert rule <= {x.rule for x in f}


@pytest.mark.parametrize("raw", [
    mail("hr@qingshan.example", "体检通知", "请在本周五前预约体检：https://hr.qingshan.example/exam"), mail("ops@yuanfan-logistics.example", "到货", "货物已到仓。"),
    mail("news@vendor.example", "产品周报", "本周更新", html='<a href="https://vendor.example/a">查看详情</a>')])
def test_phish_normal_mail(raw):
    assert mail_reports.analyse(raw, CFG)[0] == []


def test_phish_report_and_drill(staff, tmp_path):
    r = mail_reports.report(mail("王总 <boss@gmail.example>"), "ann", CFG)
    assert r["verdict"] == "malicious"
    mail_reports.close(r["id"], "sec", "malicious")
    d = mail_reports.drill({"name": "t", "subject": "工资调整", "body": "{name} 请查看 {link}"}, ["ann", "bob"], tmp_path / "out", "hr@drill.example")
    raw = (tmp_path / "out" / f"{d}-ann.eml").read_bytes()
    assert mail_reports.report(raw, "ann", CFG)["verdict"] == "drill"
    # The same header in a mail to somebody else is not a drill: an attacker could have copied it.
    assert mail_reports.report(raw, "cat", CFG)["verdict"] != "drill"
    mark = mail_reports._mark(d, "bob")
    assert mail_reports.fell(mark) and not mail_reports.fell(mark[:-1] + ("1" if mark[-1] == "0" else "0")) and not mail_reports.fell("x")
    assert mail_reports.metrics(d) | {"first_report_minutes": 0, "median_report_minutes": 0} == {"people": 2, "report_rate": 0.5, "open_rate": 0.5, "first_report_minutes": 0, "median_report_minutes": 0}


# ---------- console ----------

def test_console(staff):
    from starlette.testclient import TestClient

    from security_dashboard import read_only_console
    emit("sandbox_run", "sandbox", agent="<script>alert(1)</script>", canaries=["ssh"])
    event_detection.run()
    c = TestClient(read_only_console.app("tok", 80), cookies={}, base_url="http://127.0.0.1:80", headers={"host": "127.0.0.1:80"})
    assert c.get("/").status_code == 401 and c.get("/?token=bad").status_code == 401
    assert c.get("/", headers={"host": "evil.example"}).status_code == 421
    c.cookies.set("adss", "tok")
    r = c.get("/")
    assert r.status_code == 200 and "<script>" not in r.text and "&lt;script&gt;" in r.text and "UC-13" in r.text
    assert c.post("/").status_code == 405


# ---------- command line ----------

@pytest.mark.parametrize("argv", [["tool-gateway", "policy", "run", "bad.yaml"], ["development-review", "design", "doc.md"]])
def test_expected_errors_have_no_traceback(argv, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "bad.yaml").write_text("agent: a\nservers: {}\ntools: {x.y: {risk: R9}}\n")
    (tmp_path / "doc.md").write_text("设计：一个 Agent 读取邮件。")
    assert start(*argv) == 3 and "Traceback" not in capsys.readouterr().err

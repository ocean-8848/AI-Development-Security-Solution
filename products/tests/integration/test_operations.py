"""K16 detection, K17 containment, K18 decisions, K19 labels, K21 phishing, console."""
import json
import re
from datetime import datetime, timedelta, timezone

import pytest

from ai_asset_registry import asset_intake
from credential_management import credential_vault
from decision_review import decision_records
from human_approval import reviewers
from incident_response import containment, event_detection
from inspection_runtime.state_store import Audit, emit
from nonhuman_identity import agent_identities
from security_dashboard import read_only_console
from tool_gateway import call_gateway
from tool_testing.answers import REASONS
from tool_testing.commands import start
from tool_testing.people import seed


@pytest.fixture
def staff():
    for p, r in (("sec", "security"), ("ann", "employee"), ("bob", "reviewer"), ("cat", "reviewer"), ("own", "business")):
        seed(p, {"own": "王总"}.get(p, p), r, "13800000000", "correct horse battery")


def at(minutes: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()


fired = lambda alerts: {a["rule"] for a in alerts}


# ---------- K16 ----------

def one_for_each_rule() -> dict[str, list[dict]]:
    return {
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
        "UC-25": [{"event": "human_approval", "time": at(60 * 12 * i), "approver": "sec", "kind": "install"} for i in range(10, 0, -1)],
        "UC-26": [{"event": "emergency_release", "component": "external", "time": at(60 * 24 * d), "team": f"t{d}", "reason": f"r{d}", "missing_check": "red-team"} for d in (80, 40, 1)],
        "UC-27": [{"event": "gateway_use", "time": at(60 - i), "subject": "员工-1", "network": "198.51.100.0/24"} for i in range(20)] + [{"event": "gateway_use", "time": at(1), "subject": "员工-1", "network": "203.0.113.0/24"}],
        "UC-28": [{"event": "gateway_use", "time": at(1), "subject": "员工-1", "tokens_in": 300_000, "tokens_out": 0}],
        "UC-29": [{"event": "model_call", "time": at(1), "subject": "员工-1", "outside": True, "decision": "deny"}],
        "UC-30": [{"event": "generated_code", "time": at(1), "agent": "cc", "rules": ["C007"], "in_calls": ["code"]}],
        "UC-31": [{"event": "human_approval", "time": at(60 * i), "approver": f"p{i % 4}", "approver_team": "boss", "kind": "package"} for i in range(20, 0, -1)],
        "UC-32": [{"event": "human_approval", "time": at(60 * 24 * i), "approver": f"p{i}", "subject": "x@1.0", "kind": "package"} for i in (30, 20, 1)],
        "UC-33": [{"event": "endpoint_risk", "component": "shadow", "time": at(1), "device": "M-1", "user": "wang", "asset": "mcp:npm:x@1.0.0", "severity": "high", "rules": ["REFUSED-PACKAGE"]}],
        "UC-34": [{"event": "gateway_bypass", "component": "shadow", "time": at(1), "device": "M-1", "user": "wang", "rule": "B001", "subject": "Codex → relay.example.net", "severity": "high"}],
        "UC-35": [{"event": "endpoint_silent", "component": "shadow", "time": at(1), "device": "M-1", "user": "wang", "reason": "停止上报"}],
        "UC-36": [{"event": "pipeline_audit", "component": "external", "time": at(1), "project": "group/app", "mr": 7, "conclusion": "blocked"}],
        "UC-37": [{"event": "mr_merged", "time": at(1), "project": "group/app", "mr": 7, "conclusion": "not_audited"}],
        "UC-38": [{"event": "result_undelivered", "time": at(1), "sink": "webhook"}],
        "UC-39": [{"event": "secret_disabled", "component": "secrets", "time": at(1), "secret": f"s{i}", "account": "501:zhang"} for i in range(5)],
        "UC-40": [{"event": "mr_audit", "component": "mraudit", "time": at(1), "project": "group/app", "mr": 7, "conclusion": "needs_person", "unfinished": True, "cause": "change"}],
        "UC-41": [{"event": "tool_action", "component": "hook", "time": at(i), "account": "zhang", "day": "2026-12-26", "action": "script", "asset": "make:x", "finding": "unclear"} for i in (3, 2, 1)],
        "UC-42": [{"event": "hook_disputed", "component": "hook", "time": at(1), "id": "HK-1", "about": "修改流水线"}],
        "UC-43": [{"event": "passphrase_reset", "component": "people", "time": at(1), "user": "boss", "by": "boss", "how": "recovery_code"}],
        "UC-44": [{"event": "task_identity_used", "component": "people", "time": at(1), "task": "nightly", "unexpected": ["机器"]}],
        "UC-45": [{"event": "endpoint_unread", "component": "shadow", "time": at(1), "device": "M-1", "user": "wang", "reason": "长期有位置没有读到"}],
        "UC-46": [{"event": "mr_audit", "component": "mraudit", "time": at(i), "project": "group/app", "mr": i, "conclusion": "incomplete", "unfinished": True, "cause": "model"} for i in (3, 2, 1)],
        "UC-47": [{"event": "mr_follow_up", "component": "mraudit", "time": at(1), "project": "group/app", "mr": 7, "state": "problem", "findings": 1}],
        "UC-48": [{"event": "mr_follow_up", "component": "mraudit", "time": at(1), "project": "group/app", "mr": 7, "state": "late"}],
        "UC-49": [{"event": "mr_objection", "component": "mraudit", "time": at(1), "project": "group/app", "mr": 7, "state": "late"}],
        "UC-50": [{"event": "human_approval", "time": at(60 * 24 * i), "approver": f"p{i}", "subject": "D-1", "kind": "document_release"} for i in (3, 2, 1)],
        "UC-51": [{"event": "content_policy", "component": "contentpolicy", "time": at(1), "agent": "a", "subject": "员工-1", "stage": "input", "action": "block"}] * 10,
        "UC-52": [{"event": "decision", "time": at(1), "session": "s52", "agent": "a", "trust": "T1", "risk": "R2", "action": "needs_approval", "after_refusal": "mail.send"}],
        "UC-53": [{"event": "decoy_contact", "component": "decoys", "time": at(1), "decoy": "old-reports", "step": "followed", "visitor": "10.1.2.3", "source": "10.1.2.3", "day": "2026-12-27", "level": "high"}],
        "UC-54": [{"event": "decoy_contact", "component": "decoys", "time": at(1), "decoy": "old-reports", "step": "silent", "visitor": "", "day": "2026-12-27", "level": "medium"}],
    }


def test_every_rule_fires_and_normal_traffic_does_not():
    ok = [{"event": "decision", "time": at(5), "session": "n", "agent": "a", "trust": "T1", "risk": "R1", "action": "allow"},
          {"event": "egress", "time": at(5), "agent": "a", "host": "ok.com", "bytes_up": 100, "decision": "allow"},
          {"event": "rag_search", "time": at(4), "session": "n", "user": "u", "docs": ["d"], "data_level": "L2"}]
    ok.append({"event": "task_identity_used", "component": "people", "time": at(3), "task": "nightly", "unexpected": []})
    assert event_detection.run(events=ok) == []
    cases = one_for_each_rule()
    assert set(cases) == {r["id"] for r in event_detection.load()}
    for uc, ev in cases.items():
        assert fired(event_detection.run(events=ev)) == {uc}, uc


def test_what_cannot_be_judged_is_one_alert_for_a_person_and_a_day():
    event = lambda n, **more: {"event": "intent", "component": "intent", "time": at(n), "subject": "员工-1", "day": "2026-12-26", "stage": "execute", "finding": "unclear", "verdict": "warn", "target": ""} | more
    ours = lambda ev: [a for a in event_detection.run(events=ev) if a["rule"] == "UC-41"]
    assert not ours([event(2), event(1)]), "two are no alert"
    assert not ours([event(n, verdict="allow") for n in range(9, 0, -1)]), "a plain git push, which the norms let through"
    assert not ours([event(n, subject=f"员工-{n}") for n in range(9, 0, -1)]), "nine people with one each"
    (a,) = ours([event(n) for n in range(30, 0, -1)])
    assert a["severity"] == "low" and a["count"] == 30, "thirty events are one alert"


@pytest.mark.parametrize("uc", sorted(one_for_each_rule()))
def test_every_alert_says_what_happened_who_and_the_next_command_and_has_a_playbook(staff, person, uc):
    """From the alert to its conclusion: the command in the text runs, and what it prints can be done."""
    event_detection.run(events=one_for_each_rule()[uc])
    a, = event_detection.alerts()
    text = event_detection.explain(a)
    assert a["title"] in text and " UTC" in text and "涉及" in text and text.endswith(f"下一步：incident-response containment plan {a['id']}")
    people = {str(e[k]) for e in a["evidence"] if isinstance(e, dict) for k in ("user", "approver", "account", "approver_team") if e.get(k)}
    assert not any(re.search(rf"(?<![\w-]){re.escape(p)}(?![\w-])", text) for p in people), "people have a pseudonym"
    code, out = person(*text.rpartition("下一步：")[2].split())
    assert code == 0 and "没有这个剧本" not in out and a["id"] in out
    name = containment.book_of(a)
    if containment.is_review(name):
        assert all(x in out for x in ("判断标准", "detection close", "detection improve", "关闭条件", "不停用任何对象"))
        with pytest.raises(ValueError, match="没有要停用的对象"):
            containment.respond(a["id"], "sec")
        assert not containment.listing()
    else:
        assert "【必要止损】" in out and f"containment run {a['id']}" in out


def test_an_alert_of_an_older_version_or_of_another_rule_file_has_a_playbook_too():
    for rule, book, want in (("UC-25", "", "review-approvals"), ("UC-00", "", "review-general"), ("X-1", "gone", "review-general"), ("UC-08", "contain-agent", "contain-agent")):
        assert containment.book_of({"rule": rule, "playbook": book}) == want


def test_every_command_in_a_playbook_exists():
    import json
    from tool_testing.places import TOOLS
    known = json.loads((TOOLS / "tests/contracts/commands.json").read_text("utf-8"))
    texts = [x["manual"] for name in containment.load() for x in containment.plan(name, {}) if "manual" in x]
    used = {c for t in texts for c in re.findall(r"\b((?:incident-response|development-review|ai-asset-registry|decision-review|content-protection|credential-management|component-trust) [a-z-]+(?: [a-z-]+)?)", t)}
    assert len(used) > 10 and not {c for c in used if c not in known}


def test_a_review_ends_with_a_reason_or_with_work_for_somebody(staff, person):
    event_detection.run(events=one_for_each_rule()["UC-26"])
    aid = event_detection.alerts()[0]["id"]
    with pytest.raises(ValueError, match="多少天"):
        event_detection.improve(aid, "sec", "own", "", 30)
    iid = event_detection.improve(aid, "sec", "own", "把红队检查放进发布流水线")
    assert event_detection.get(aid)["state"] == "closed" and iid in event_detection.get(aid)["note"]
    assert iid in person("incident-response", "detection", "improvements")[1]
    with pytest.raises(ValueError, match="已经有结论"):
        event_detection.improve(aid, "sec", "own", "x")
    event_detection.improved(iid, "sec", "流水线第 3 步，见测试")
    assert event_detection.improvements() == [] and event_detection.improvements(False)[0]["state"] == "done"


def test_the_dashboard_shows_the_next_step_of_each_alert(staff):
    event_detection.run(events=[e for uc in ("UC-08", "UC-37") for e in one_for_each_rule()[uc]])
    page = read_only_console.page()
    assert "<th>下一步</th>" in page
    for a in event_detection.alerts():
        assert f"incident-response containment plan {a['id']}" in page and a["title"] in page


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
    monkeypatch.setattr(reviewers, "login", lambda who: reviewers.get(who))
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
    monkeypatch.setattr(reviewers, "login", lambda who: reviewers.get(who))
    assert not start("incident-response", "containment", "start", "poisoned-source", "target=wiki", "--by", "sec") and "已下线 1 篇文档" in capsys.readouterr().out
    assert found() == []  # the message is not the proof


SPEC = {"id": "refund", "autonomy": "A3", "level": "S2", "reversible": True, "owner": "own", "outcomes": ["批准", "拒绝"], "min_confidence": 0.8, "limits": {"amount": {"min": 0, "max": 200}}, "always_review": ["拒绝"], "group_field": "region"}


# ---------- K18 ----------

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

@pytest.mark.parametrize("argv", [["tool-gateway", "mcp", "serve", "bad.yaml"], ["development-review", "design", "doc.md"]])
def test_expected_errors_have_no_traceback(argv, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "bad.yaml").write_text("agent: a\nservers: {}\ntools: {x.y: {risk: R9}}\n")
    (tmp_path / "doc.md").write_text("设计：一个 Agent 读取邮件。")
    assert start(*argv) == 3 and "Traceback" not in capsys.readouterr().err

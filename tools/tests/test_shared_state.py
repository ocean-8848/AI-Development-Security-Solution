"""One state directory, several components and several reasons: what one of them writes must not undo or change what another one relies on."""
import json
import sqlite3
import time

import pytest
from test_data import _messages, gw, kb  # noqa: F401 - fixtures
from test_governance import CARD
from test_violation_cases import norms, pick, play  # noqa: F401 - fixture
from test_shared_mcp_gateway import hub, login  # noqa: F401 - fixture
from test_stop_effect import bot, review, staff, step  # noqa: F401 - fixture

from ai_asset_registry import asset_intake
from content_protection import retrieval_access
from credential_management import credential_vault
from incident_response import containment, event_detection, violation_cases
from inspection_runtime.data_types import home
from inspection_runtime.state_store import Audit, db, emit
from model_gateway import model_routing
from nonhuman_identity import agent_identities
from reviewer_directory import reviewers
from security_policies import tool_call_policy
from tool_gateway import call_gateway, shared_mcp_gateway

events = lambda name: [e for e in Audit().read() if e["event"] == name]


# ---------- K17 and K33 have a table each ----------

# The two layouts as the versions before wrote them. Both were called "cases".
OLD_INTENT = "CREATE TABLE cases(id TEXT PRIMARY KEY, user TEXT, action TEXT, first REAL, last REAL, level TEXT, cues TEXT, events TEXT, opinion TEXT, judged TEXT, at REAL)"
OLD_CONTAINMENT = "CREATE TABLE cases(id TEXT PRIMARY KEY, playbook TEXT, alert TEXT, params TEXT, by_ TEXT, opened REAL, contained REAL, state TEXT)"


def old_database(table: str, *row) -> None:
    home().mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(home() / "adss.db")
    con.execute(table)
    con.execute(f"INSERT INTO cases VALUES({','.join('?' * len(row))})", row)
    con.commit()
    con.close()


def contain(staff_id="sec"):
    return containment.show(containment.run("contain-agent", {"agent": "a"}, staff_id))


@pytest.mark.parametrize("first", ["insight", "playbook"])
def test_both_kinds_of_cases_work_whoever_runs_first(staff, norms, first):  # noqa: F811
    play(norms, pick("直接部署成功"))
    look, stop = lambda: violation_cases.run(norms, use_model=False), contain
    for f in (look, stop) if first == "insight" else (stop, look):
        f()
    assert len(violation_cases.listing()) == 1 and len(containment.listing()) == 1


OLD_ROW = ("IC-old", "wang", "部署", 1.0, 2.0, "high", '["x"]', '["IN-1"]', "{}", "unavailable", 3.0)


def test_a_database_where_k33_ran_first_keeps_its_cases_and_lets_k17_work(staff):  # noqa: F811
    old_database(OLD_INTENT, *OLD_ROW)
    assert contain()["steps"]
    assert [(c["id"], c["user"], c["level"]) for c in violation_cases.listing()] == [("IC-old", "wang", "high")]
    assert len(containment.listing()) == 1


def test_a_database_where_k17_ran_first_keeps_its_cases_and_lets_k33_work(norms):  # noqa: F811
    old_database(OLD_CONTAINMENT, "CASE-old", "contain-agent", "", "{}", "sec", 1.0, 2.0, "contained")
    play(norms, pick("直接部署成功"))
    assert len(violation_cases.run(norms, use_model=False)) == 1
    assert [(c["id"], c["state"]) for c in containment.listing()] == [("CASE-old", "contained")]


def test_an_older_process_that_makes_the_table_again_loses_nothing(staff):  # noqa: F811
    violation_cases.listing()
    with db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS intent_cases(id TEXT PRIMARY KEY)")
    old_database(OLD_INTENT, *OLD_ROW)
    contain()
    assert [c["id"] for c in violation_cases.listing()] == ["IC-old"]


# ---------- a stop ends when its last reason ends ----------

def test_two_incidents_stop_one_agent_and_the_first_undo_opens_nothing(staff):  # noqa: F811
    _, secret = bot()
    credential_vault.put("crm/key", "value-of-the-key", ["bot"])
    a, b = (containment.run("contain-agent", {"agent": "bot"}, "sec") for _ in "ab")
    said = containment.undo(a, "sec")
    assert call_gateway.State().killed("bot") and any("仍" in x for x in said)
    with pytest.raises(ValueError):
        credential_vault.lease("crm/key", "bot")
    assert step(b, "kill_agent")["status"] == "done" and containment.verify(b, "sec")["state"] == "contained"
    containment.undo(b, "sec")
    assert not call_gateway.State().killed("bot") and credential_vault.lease("crm/key", "bot")


@pytest.mark.parametrize("order", ["person first", "case first"])
def test_a_stop_by_hand_and_one_of_a_case_are_two_reasons(staff, order):  # noqa: F811
    s = call_gateway.State()
    if order == "person first":
        s.kill("bot", "演练")
    case = containment.run("contain-agent", {"agent": "bot"}, "sec")
    if order == "case first":
        s.kill("bot", "演练")
    containment.undo(case, "sec")
    assert s.killed("bot") == "演练"
    assert s.resume("bot") == [] and not s.killed("bot")


def test_the_command_does_not_resume_what_a_case_stopped(staff, person):  # noqa: F811
    case = containment.run("contain-agent", {"agent": "bot"}, "sec")
    code, out = person("tool-gateway", "policy", "resume", "bot", types=["bot"])
    assert code == 1 and call_gateway.State().killed("bot") == case
    containment.undo(case, "sec")
    assert not call_gateway.State().killed("bot")


def test_two_incidents_stop_one_model(staff):  # noqa: F811
    a, b = (containment.run("bad-model", {"model": "m"}, "sec") for _ in "ab")
    containment.undo(b, "sec")
    assert "m" in model_routing.disabled_models()
    containment.undo(a, "sec")
    assert "m" not in model_routing.disabled_models()


def test_a_stop_of_an_older_version_is_a_reason_too(staff):  # noqa: F811
    """The older version wrote only the switch. The first command of this one must not take it for nothing."""
    call_gateway.State()
    with db() as c:
        c.execute("INSERT INTO gate_killed VALUES('bot','早先的演练')")
    case = containment.run("contain-agent", {"agent": "bot"}, "sec")
    containment.undo(case, "sec")
    assert call_gateway.State().killed("bot") == "早先的演练"
    assert call_gateway.State().resume("bot") == [] and not call_gateway.State().killed("bot")


def test_a_case_is_not_contained_any_more_when_somebody_switched_it_on(staff):  # noqa: F811
    bot()
    case = containment.run("contain-agent", {"agent": "bot"}, "sec")
    assert containment.show(case)["state"] == "contained"
    call_gateway.State().resume("bot", case)
    c = containment.verify(case, "sec")
    assert c["state"] == "partial" and c["contained"] is None and step(case, "kill_agent")["status"] == "issued"


def test_what_a_person_confirmed_is_not_judged_again_by_the_program(staff):  # noqa: F811
    bot()
    credential_vault.put("crm/key", "value-of-the-key", ["bot"])
    credential_vault.lease("crm/key", "bot")  # handed out: the program keeps saying that the value may still work
    case = containment.run("contain-agent", {"agent": "bot"}, "sec")
    s = step(case, "disable_secrets_of")
    assert s["status"] == "issued"
    containment.finish(case, s["n"], "sec", "已在提供方吊销")
    assert containment.verify(case, "sec")["state"] == "contained"


# ---------- a question changes nothing ----------

def test_asking_about_an_agent_that_runs_changes_nothing(person):
    e = call_gateway.Engine(tool_call_policy.Policy("a", {}, {"x": tool_call_policy.ToolPolicy("R3")}))
    rid = e.decide("x", {}).approval
    code, out = person("tool-gateway", "policy", "stop-status", "a")
    assert code == 1 and "没有对它生效的停止命令" in out and not events("kill_effect")
    assert [p[0] for p in e.state.pending()] == [rid] and e.state.resolve(rid, True)
    assert e.decide("x", {}).action == "allow_log"


# ---------- APP-17: a take-down lasts until a person releases ----------

NEW = "出差住宿的报销上限为每晚八百元。"
OLD = "出差住宿的报销上限为每晚六百元。"


def imports(text, did="exp", n=3):
    return [retrieval_access.ingest("wiki", "报销制度", text, ["group:all"], did)["state"] for _ in range(n)]


@pytest.mark.parametrize("text", [OLD, NEW])
@pytest.mark.parametrize("delete", [False, True])
def test_app17_no_number_of_imports_brings_a_document_back(kb, text, delete):  # noqa: F811
    retrieval_access.take_down("exp", "污染", delete=delete)
    assert imports(text) == ["quarantine"] * 3 and retrieval_access.online("exp") == [] and not retrieval_access.search("bob", "main", "报销上限")
    retrieval_access.release("exp", "ann")
    assert retrieval_access.online("exp") and imports(text) == ["online"] * 3


def test_app17_the_same_content_under_another_number_stays_down(kb):  # noqa: F811
    retrieval_access.take_down("exp", "污染")
    assert imports(OLD, "exp-2") == ["quarantine"] * 3
    assert imports("班车时刻表已更新。", "bus") == ["online"] * 3, "other documents of the source are not affected"


def test_app17_a_source_stays_down_when_it_is_registered_again(kb):  # noqa: F811
    retrieval_access.take_down("wiki", "整个来源不可信")
    retrieval_access.add_source("wiki", "main", "T2", "ann")
    assert imports(OLD) == ["quarantine"] * 3 and imports("班车时刻表已更新。", "bus") == ["quarantine"] * 3
    retrieval_access.release("wiki", "ann")
    assert imports("班车时刻表已更新。", "bus") == ["online"] * 3 and imports(OLD) == ["quarantine"] * 3


def test_app17_a_document_that_an_older_version_took_down_stays_down(kb):  # noqa: F811
    with db() as c:
        c.execute("UPDATE rag_docs SET state='offline', note='污染' WHERE id='exp'")
    assert imports(OLD) == ["quarantine"] * 3


# ---------- the level of this call decides which credential is enough ----------

RAISED = [({"reversible": None}, {}), ({"records_arg": "ids"}, {"ids": list(range(101))}), ({"production": True, "change": "delete"}, {}),
          ({"external": {"arg": "to", "not_match": r"[^@\s]+@example\.com"}}, {"to": "a@evil.example", "body": "身份证 11010519491231002X"})]


@pytest.mark.parametrize("facts,args", RAISED)
async def test_a_call_that_becomes_r3_never_goes_out_with_a_personal_token(hub, facts, args):  # noqa: F811
    tool = "jira.add_comment"
    shared_mcp_gateway.put_personal(hub.cat, "jira", "dev", "dev-jira-pat-abcdefghijklmnop")
    for k, v in facts.items():
        setattr(hub.cat.tools[tool], k, v)
    with pytest.raises(shared_mcp_gateway.HubError, match="令牌交换"):
        await hub.call(login("dev"), "cli", tool, args)
    assert hub.sent == [] and hub.state.pending() == [], "nobody is asked to confirm a call that cannot go out"
    assert events("hub_denied")[-1]["reason"] == "credential"


async def test_a_call_that_stays_r2_still_uses_the_personal_token(hub):  # noqa: F811
    shared_mcp_gateway.put_personal(hub.cat, "jira", "dev", "dev-jira-pat-abcdefghijklmnop")
    await hub.call(login("dev"), "cli", "jira.add_comment", {"body": "好"})
    assert len(hub.sent) == 1


async def test_an_exchanged_call_that_becomes_r3_needs_an_elevation(hub):  # noqa: F811
    """The gateway holds this scope all the time. That is enough for R2, not for the same tool with arguments that make it R3."""
    tool, args = "release.deploy_test", {"builds": list(range(101))}
    hub.cat.tools[tool].records_arg = "builds"

    async def go():
        with pytest.raises(shared_mcp_gateway.HubError, match="policy approve") as e:
            await hub.call(login("dev"), "cli", tool, args)
        call_gateway.State().resolve(str(e.value).split("tool-gateway policy approve ")[1].split("，")[0], True)
        return await hub.call(login("dev"), "cli", tool, args)
    with pytest.raises(shared_mcp_gateway.HubError, match="request-jit"):
        await go()
    assert hub.sent == []
    agent_identities.approve_jit(agent_identities.request_jit("mcp-hub", "https://release.corp.example", "release:deploy-test", "dev", "批量"), "sec")
    await go()
    assert len(hub.sent) == 1


@pytest.mark.parametrize("server,tool", [("jira", {"risk": "R2", "external": False, "change": "none"}), ("analytics", {"risk": "R1", "external": False, "writes": True})])
def test_a_catalog_with_an_undeclared_fact_is_judged_by_the_level_it_leads_to(tmp_path, server, tool):
    import yaml
    from test_shared_mcp_gateway import EXAMPLE
    raw = yaml.safe_load(EXAMPLE.read_text("utf-8"))
    raw["tools"][f"{server}.x"] = {"server": server, **tool}
    (tmp_path / "c.yaml").write_text(yaml.safe_dump(raw, allow_unicode=True), "utf-8")
    with pytest.raises(shared_mcp_gateway.HubError):
        shared_mcp_gateway.Catalog.load(tmp_path / "c.yaml")


# ---------- UC-03 and the session ----------

LEAK = "AKIAIOSFODNN7EXAMPLE"


@pytest.mark.parametrize("way", ["openai", "anthropic"])
def test_a_secret_in_an_answer_is_an_alert_without_a_session_number(gw, way):  # noqa: F811
    gw.state["text"] = LEAK
    assert (gw() if way == "openai" else _messages(gw)).status_code == 200
    e = events("model_call")[-1]
    assert e["output_hits"] and e["session"].startswith("S-") and [a["rule"] for a in event_detection.run()] == ["UC-03"]


def test_an_event_without_a_session_is_an_alert_too():
    emit("model_call", "modelgw", output_hits=["secret:x"])
    event_detection.run()
    assert [(a["rule"], a["grp"]) for a in event_detection.alerts()] == [("UC-03", "没有 session")]


@pytest.mark.parametrize("with_norms", [False, True])
def test_a_restored_session_keeps_its_source_level(gw, norms, with_norms):  # noqa: F811
    gw.cfg.norms = norms if with_norms else None
    ask = lambda msgs, **h: gw.client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {gw.token}", **h}, json={"model": "general", "messages": msgs})
    first = [{"role": "user", "content": "总结这封信"}]
    ask(first, **{"X-ADSS-Trust": "T4"})
    more = [*first, {"role": "assistant", "content": "好的"}, {"role": "user", "content": "继续"}]
    ask(more, **{"X-ADSS-Trust": "T1"})
    ask([{"role": "user", "content": "另一个话题"}], **{"X-ADSS-Trust": "T1"})
    a, b, c = events("model_call")
    assert a["session"] == b["session"] != c["session"] and a["trust"] == b["trust"] == "T4" and c["trust"] != "T4"


# ---------- a signature is about what was signed ----------

FIND = lambda v: [{"severity": "HIGH", "title": v, "control": "OUT-07"}]


@pytest.fixture
def three():
    for pid, role in (("sec", "security"), ("biz", "business"), ("ciso", "admin"), ("biz2", "business")):
        reviewers.add(pid, pid, role, f"010-{pid}", "correct horse battery")


def test_an_approval_does_not_count_for_a_later_check_result(three):
    aid = asset_intake.add(CARD | {"public": True, "required_checks": ["changes"]})
    asset_intake.record_check(aid, "changes", "v1", [])
    assert [asset_intake.approve(aid, p) for p in ("sec", "biz2")] == ["review"] * 2
    asset_intake.record_check(aid, "changes", "v2", [])
    assert asset_intake.approve(aid, "ciso") == "review" and set(asset_intake.lapsed_approvals(aid)) == {"sec", "biz2"}
    assert [asset_intake.approve(aid, p) for p in ("sec", "biz2")] == ["review", "approved"]


def test_a_risk_acceptance_covers_the_result_and_the_card_that_were_signed(three):
    aid = asset_intake.add(CARD)
    asset_intake.record_check(aid, "changes", "v1", FIND("v1"))
    rid = asset_intake.accept_risk(aid, "OUT-07", "v1", "人工复核", "sec", 7)
    asset_intake.sign_risk(rid, "biz")
    assert asset_intake.approve(aid, "sec") == "approved"
    asset_intake.change(aid, model="new")
    asset_intake.record_check(aid, "changes", "v2", FIND("v2"))
    with pytest.raises(asset_intake.AssetError, match="v2"):
        asset_intake.approve(aid, "sec")
    assert asset_intake.sign_risk(rid, "biz") and asset_intake.sign_risk(rid, "sec") == []
    assert asset_intake.approve(aid, "sec") == "approved"


def test_a_card_gap_that_was_accepted_needs_a_new_signature_after_the_card_changed(three):
    aid = asset_intake.add(CARD | {"policy_gateway": False})
    rid = asset_intake.accept_risk(aid, "AGT-07", "试点", "人工复核", "biz", 30)
    asset_intake.sign_risk(rid, "sec")
    assert asset_intake.approve(aid, "sec") == "approved"
    asset_intake.change(aid, model="new")
    with pytest.raises(asset_intake.AssetError, match="AGT-07"):
        asset_intake.approve(aid, "sec")


def test_nobody_approves_what_changed_after_it_was_shown(three):
    aid = asset_intake.add(CARD)
    shown = asset_intake.basis(aid)
    asset_intake.change(aid, model="new")
    with pytest.raises(asset_intake.AssetError, match="重新查看"):
        asset_intake.approve(aid, "sec", shown)


# ---------- one name for a person in everything that K33 writes ----------

def test_no_intent_event_names_the_person(norms):  # noqa: F811
    play(norms, pick("直接部署成功"), "wang.xiaoming")
    play(norms, pick("被拦截后换平台"), "li.lei")
    violation_cases.run(norms, use_model=False)
    mine = [e for e in Audit().read() if e["event"].startswith(("intent", "insight"))]
    assert {"intent", "intent_result", "insight_case"} <= {e["event"] for e in mine}
    assert not any(name in json.dumps(mine, ensure_ascii=False) for name in ("wang.xiaoming", "li.lei"))


def test_errors_of_the_recorder_do_not_name_the_person_either(gw, norms, monkeypatch):  # noqa: F811
    from model_gateway import conversation_sessions
    gw.cfg.norms = norms
    monkeypatch.setattr(conversation_sessions, "record", lambda *a, **k: 1 / 0)
    gw()
    e = events("intent_error")[0]
    assert "user" not in e and e["subject"].startswith("员工-")


# ---------- UC-10 judges the day of the call ----------

def test_a_review_that_is_due_later_does_not_rewrite_the_calls_before_it(gw):  # noqa: F811
    gw.state["returns"] = "cloud/a-1"
    gw()
    assert events("model_call")[-1]["model_validity"] == "valid"
    review(asset_intake.get("cloud/a-1")["id"], 1)
    assert event_detection.run() == []


def test_a_call_that_was_not_valid_stays_one_after_a_later_approval(gw):  # noqa: F811
    gw.cfg.require_registered = False
    aid = asset_intake.get("cloud/a-1")["id"]
    asset_intake.change(aid, purpose="换了用途")
    gw.state["returns"] = "cloud/a-1"
    gw()
    asset_intake.approve(aid, "sec")
    assert [a["rule"] for a in event_detection.run()] == ["UC-10"]


def test_a_call_of_an_older_version_counts_only_for_a_model_nobody_registered(gw):  # noqa: F811
    for m in ("cloud/a-1", "ghost"):
        emit("model_call", "modelgw", model=m)
    review(asset_intake.get("cloud/a-1")["id"], 30)
    event_detection.run()
    assert [a["grp"] for a in event_detection.alerts() if a["rule"] == "UC-10"] == ["ghost"]

"""K12 risk summary: what is said about an agent, with every reason, and that it changes nothing."""
import json
import time

import pytest

from ai_asset_registry import asset_intake
from human_approval import reviewers
from incident_response import agent_risk, event_detection
from inspection_runtime.state_store import Audit, db, emit, now_iso
from nonhuman_identity import agent_identities
from tool_testing.answers import REASONS
from tool_testing.people import seed

CARD = {"type": "agent", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L2", "max_operation_level": "R1", "public": False, "reasons": REASONS, "affects_people_or_money": False,
        "in_business_process": False, "local_mcp": False, "reads_t4": False, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}
CRM = "https://crm"


@pytest.fixture
def staff():
    for pid, role in (("dev", "employee"), ("biz", "business"), ("sec", "security"), ("ciso", "admin")):
        seed(pid, pid, role, "010-0000", "correct horse battery")


def make(name, grants, mode="obo", owner="dev", **card):
    """Some of these cards have gaps on purpose: they are approved while the identity is made."""
    aid = asset_intake.add({**CARD, "name": name})
    asset_intake.approve(aid, "sec")
    with db() as c:
        c.execute("UPDATE assets SET state='approved', next_review='2999-01-01' WHERE id=?", (aid,))
    secret = agent_identities.create(name, aid, owner, grants, mode)
    if card:
        with db() as c:
            c.execute("UPDATE assets SET card=? WHERE id=?", (json.dumps(asset_intake.get(aid)["card"] | card), aid))
    return secret


# ---------- the risk summary ----------

def alert(agent, rule="RULE-A", severity="medium", n=1, state="open", component="gate"):
    for i in range(n):
        e = {"time": now_iso(), "event": "x", "agent": agent, "component": component}
        a = event_detection.as_alert({"id": rule, "title": "t", "severity": severity}, f"{agent}{i}", [e], time.time())
        with db(event_detection.SCHEMA) as c:
            c.execute("INSERT INTO alerts VALUES(?,?,?,?,?,?,?,?,?,?,?,'')", (a["id"], rule, "t", severity, a["grp"], a["first"], a["last"], 1, json.dumps([e]), "", state))
    return a["id"]


def one(agent):
    return agent_risk.report(agent)["agents"][0]


def test_configuration_alone_is_never_more_than_medium(staff):
    make("wide", {f"https://s{i}": ["order:delete"] for i in range(6)}, public=True, max_data_level="L4", max_operation_level="R3", reads_t4=True, kill_switch=False)
    r = one("wide")
    assert "high" in [x["level"] for x in r["exposure"]] and (r["level"], r["runtime"]) == ("medium", [])
    assert "只有配置问题" in r["why"]
    alert("wide")  # one medium alert on top of it
    assert one("wide")["level"] == "high"


def test_repeats_of_one_alert_count_once(staff):
    make("quiet", {CRM: ["order:read"]})
    assert one("quiet")["level"] == "low" and one("quiet")["exposure"] == one("quiet")["reach"] == []
    alert("quiet", severity="low", n=30)
    r = one("quiet")
    assert r["level"] == "low" and len(r["runtime"]) == 1 and "30 条告警，只算一次" in r["runtime"][0]["text"]
    alert("quiet", rule="RULE-B", n=30)
    assert one("quiet")["level"] == "medium" and len(one("quiet")["runtime"]) == 2  # small reach: a medium alert stays medium


def test_what_a_person_concluded_counts(staff):
    make("q", {CRM: ["order:read"]})
    aid = alert("q")
    event_detection.close(aid, "sec", "测试", verdict="benign")
    assert one("q")["runtime"] == []
    event_detection.close(aid, "sec", "确认", verdict="malicious")
    assert one("q")["level"] == "high" and "人工确认" in one("q")["runtime"][0]["text"]
    with db() as c:
        c.execute("UPDATE alert_verdicts SET at=at-?", (31 * 86400,))
    assert one("q")["level"] == "low"
    alert("q", rule="RULE-C", severity="critical", state="handled")
    assert one("q")["level"] == "low" and "还没有结论" in one("q")["runtime"][0]["text"]


def test_alerts_go_to_the_right_agent_and_none_is_lost(staff):
    make("hub", {CRM: ["order:read"]}), make("hub:x", {CRM: ["order:read"]}), make("hubby", {CRM: ["order:read"]})
    alert("hub:ann", severity="high"), alert("hub:x", rule="RULE-D"), alert("ghost\x1b[2J", rule="RULE-E", component="external")
    r = agent_risk.report()
    got = {x["agent"]: [y["rule"] for y in x["runtime"]] for x in r["agents"]}
    assert got == {"hub": ["RULE-A"], "hub:x": ["RULE-D"], "hubby": []} and r["unregistered"] == ["ghost\x1b[2J"]
    assert r["agents"][0]["agent"] == "hub"  # the worst first


def test_the_report_changes_nothing_and_says_what_it_does_not_know(staff, person):
    s = make("q", {CRM: ["order:write"]}, "service")
    alert("q", severity="critical"), alert("ghost\x1b[2J", rule="RULE-E")
    before = len(Audit().read())
    code, out = person("incident-response", "agent-risk")
    assert code == 0 and "[高] q" in out and "能修改数据" in out and "没有登记身份" in out and "\x1b" not in out and "不代表安全" in out
    assert len(Audit().read()) == before and agent_identities.issue("q", s, CRM, ["order:write"])  # high, and still working
    assert json.loads(person("incident-response", "agent-risk", "q", "--json")[1])["agents"][0]["level"] == "high"
    assert person("incident-response", "agent-risk", "nobody")[0] == 3


def test_exposure_reads_the_card_and_the_owner(staff):
    make("q", {CRM: ["order:read"]}, policy_gateway=False, max_operation_level="R2", reads_t4=True)
    aid = asset_intake.get("q")["id"]
    assert any("AGT-07" in x["text"] and x["level"] == "high" for x in one("q")["exposure"])
    asset_intake.accept_risk(aid, "AGT-07", "x", "只读", "biz", 30)
    assert any("风险已接受" in x["text"] and x["level"] == "low" for x in one("q")["exposure"])
    reviewers.deactivate("dev", "ciso", lambda who: [])
    assert any("负责人已离开" in x["text"] for x in one("q")["exposure"])
    asset_intake.set_state(aid, "retired", "sec")
    assert any("retired" in x["text"] for x in one("q")["exposure"])
    with db() as c:
        c.execute("DELETE FROM assets")
    assert any("没有" in x["text"] for x in one("q")["exposure"])


def test_with_real_detection_rules(staff):
    make("q", {CRM: ["order:read"]})
    emit("sandbox_run", "sandbox", agent="q", canaries=["ssh"])
    assert event_detection.run() and one("q")["level"] == "high"

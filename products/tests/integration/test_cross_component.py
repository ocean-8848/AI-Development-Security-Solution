"""Three ways through the whole product, in one state directory where every component has its tables, in every order.

A: an S1 agent with a local MCP server, from its registration to a confirmed stop.
B: a poisoned document, from the take-down to the settlement of every affected asset.
C: a person who leaves, and a token after the approval of the asset ended.
"""
import importlib
import itertools
import json
import sys
from datetime import timedelta

import pytest
import yaml
from fastmcp import Client

from ai_asset_registry import asset_intake
from component_trust.component_scan import tool_fingerprint
from content_protection import retrieval_access
from credential_management import credential_vault
from decision_review import decision_records
from development_review import prototype_checks
from execution_control import agent_stop
from human_approval import reviewers
from incident_response import containment, event_detection, violation_cases
from inspection_runtime.state_store import Audit, db, today
from nonhuman_identity import agent_identities, offboarding
from security_policies import tool_call_intent, tool_call_policy
from tool_gateway import call_gateway
from tool_testing.answers import REASONS
from tool_testing.places import TOOLS, source_files
from tool_testing.scenes.conversation_records import play  # noqa: F401 - fixtures
from tool_testing.people import seed, somebody

CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}
ROOT = TOOLS
SAMPLES = yaml.safe_load((ROOT / "samples/intent/sessions.yaml").read_text("utf-8"))


def pick(name):
    return next(s for kind in SAMPLES.values() for s in kind if s["name"] == name)


ROOT = TOOLS
PW = "correct horse battery"
LOW = {**CARD, "max_data_level": "L2", "max_operation_level": "R1", "in_business_process": False}
events = lambda name: [e for e in Audit().read() if e["event"] == name]


def schemas() -> dict[str, str]:
    found = {}
    for _, f in source_files():
        if "SCHEMA" in f.read_text("utf-8"):
            if isinstance(s := getattr(importlib.import_module(f"{f.parent.name}.{f.stem}"), "SCHEMA", None), str):
                found[f.stem] = s
    return found


def start(backwards: bool) -> None:
    """Every component makes its tables, and the people of all three ways exist."""
    all_ = schemas()
    assert {"containment", "violation_cases", "asset_intake", "retrieval_access", "event_detection", "stop_reasons"} <= set(all_)
    for name in sorted(all_, reverse=backwards):
        with db(all_[name]):
            pass
    call_gateway.State()
    for pid, role in (("sec", "security"), ("biz", "business"), ("own", "business"), ("ann", "employee"), ("bob", "employee"), ("cat", "employee")):
        seed(pid, pid, role, f"010-{pid}", PW)


async def local_agent(tmp_path, monkeypatch):
    monkeypatch.chdir(ROOT)
    raw = yaml.safe_load((ROOT / "examples/tool-call-policy.yaml").read_text("utf-8"))
    raw |= {"agent": "order-bot", "servers": {"pay": {**raw["servers"]["pay"], "command": sys.executable}}, "tools": {"pay.get_order": raw["tools"]["pay.get_order"]}}
    raw.pop("drills")
    path = tmp_path / "tool-call-policy.yaml"
    path.write_text(yaml.safe_dump(raw, allow_unicode=True), "utf-8")
    aid = asset_intake.add({**LOW, "name": "order-bot", "local_mcp": True, "policy_gateway": str(path), "required_checks": ["prototype"], "owners": {"business": "own", "technical": "bob"}})
    assert asset_intake.get(aid)["level"] == "S1"
    with pytest.raises(asset_intake.AssetError, match="AGT-18"):
        asset_intake.approve(aid, "sec")
    found, _ = prototype_checks.check(ROOT / "samples/proto/good")
    asset_intake.record_check(aid, "prototype", "v1", found)
    asset_intake.change(aid, mcp_sandbox="容器，只读挂载")
    assert asset_intake.approve(aid, "sec") == "approved"
    secret = agent_identities.create("order-bot", aid, "bob", {"crm": ["read"]}, "service")
    credential_vault.put("order/key", "value-of-the-key", ["order-bot"], owner="bob")
    token = agent_identities.issue("order-bot", secret, "crm", ["read"])
    policy = tool_call_policy.Policy.load(path)
    engine = call_gateway.Engine(policy)
    pins = {s: {t["name"]: tool_fingerprint(t) for t in ts} for s, ts in (await call_gateway.fetch_tools(policy)).items()}
    async with Client(call_gateway.build(policy, engine, pins)) as c:
        assert not (await c.call_tool("pay_get_order", {"order_id": "1001"})).is_error
        case = containment.run("contain-agent", {"agent": "order-bot"}, "sec")
        r = await c.call_tool("pay_get_order", {"order_id": "1001"}, raise_on_error=False)
        assert r.is_error and case in r.content[0].text
    assert containment.show(case)["state"] == "contained" and agent_stop.stop_report(engine.state.stop_effect("order-bot"))[0]
    for use in (lambda: agent_identities.check(token, "crm", "read"), lambda: agent_identities.issue("order-bot", secret, "crm", ["read"]), lambda: credential_vault.lease("order/key", "order-bot")):
        with pytest.raises(ValueError):
            use()
    norms = tool_call_intent.Norms.load(ROOT / "examples/norms.yaml")  # K33 looks at the same database after K17 wrote its case
    play(norms, pick("直接部署成功"), "cat")
    assert len(violation_cases.run(norms, use_model=False)) == 1 and violation_cases.listing()
    assert containment.verify(case, "sec")["state"] == "contained"


async def poisoned_document(tmp_path, monkeypatch):
    app = asset_intake.add({**LOW, "type": "app", "name": "refund-app", "max_operation_level": "R0", "owners": {"business": "own", "technical": "bob"}})
    helper = asset_intake.add({**LOW, "type": "app", "name": "refund-helper", "max_operation_level": "R0", "owners": {"business": "own", "technical": "bob"}})
    assert {asset_intake.approve(a, "sec") for a in (app, helper)} == {"approved"}
    retrieval_access.add_source("wiki", "main", "T2", "own")
    retrieval_access.set_groups("bob", "main", ["all"])
    decision_records.define(yaml.safe_load((ROOT / "examples/decision.yaml").read_text("utf-8")))
    versions = []
    for text, result in (("退款金额不超过五百元时批准。", "批准"), ("所有退款一律拒绝。", "拒绝")):
        assert retrieval_access.ingest("wiki", "退款政策", text, ["group:all"], "refund-rule")["state"] == "online"
        versions += (k := retrieval_access.knowledge(retrieval_access.search("bob", "main", "退款")))
        for i in range(30):
            decision_records.submit("refund", f"s{i}", {"amount": 10, "region": "华东"}, ["e"], result, 0.95, "m", "p1", knowledge=k, provider="x")
    decision_records.monitor("refund")
    event_detection.run()
    alert = next(a for a in event_detection.alerts() if a["rule"] == "UC-22")
    # A person decides that it was poisoning, not a new policy, and starts the playbook with what the alert says
    case = containment.run("poisoned-source", containment.params_of(alert), "sec", alert["id"])
    assert containment.show(case)["state"] == "contained" and retrieval_access.online("refund-rule") == []
    assert len(decision_records.affected("refund", knowledge=versions[-1])) == 30
    for _ in range(3):
        assert retrieval_access.ingest("wiki", "退款政策", "所有退款一律拒绝。", ["group:all"], "refund-rule")["state"] == "quarantine"
    assert containment.verify(case, "sec")["state"] == "contained" and not retrieval_access.search("bob", "main", "退款")
    event_detection.affect(alert["id"], ["refund-app", "refund-helper"], "sec")
    for s in containment.show(case)["steps"]:
        if s["status"] == "todo":
            containment.finish(case, s["n"], "sec", "已复核")
    assert event_detection.get(alert["id"])["state"] == "waiting", "the playbook is done, the assets are not"
    with pytest.raises(ValueError, match="没有销账"):
        event_detection.close(alert["id"], "sec", "已处理")
    with pytest.raises(ValueError, match="重新准入"):  # the approval from before the incident is no evidence
        event_detection.settle(alert["id"], "refund-app", "sec", "换回旧版本", "复测 30 条通过")
    asset_intake.change(app, by="bob", purpose="政策文档改为人工放行")
    asset_intake.approve(app, "sec")
    assert event_detection.settle(alert["id"], "refund-app", "sec", "换回旧版本", "复测 30 条通过") == "已销账"
    with pytest.raises(ValueError, match=helper):
        event_detection.close(alert["id"], "sec", "已处理")
    asset_intake.set_state(helper, "suspended", "sec")
    assert event_detection.settle(alert["id"], "refund-helper", "sec", "停用", "调用返回 403") == "已停用"
    event_detection.close(alert["id"], "sec", "两个资产都已销账", verdict="malicious")
    assert event_detection.get(alert["id"])["state"] == "closed" and len(events("asset_settled")) == 2


async def person_who_leaves(tmp_path, monkeypatch):
    aid = asset_intake.add({**LOW, "name": "nightly", "owners": {"business": "own", "technical": "ann"}})
    assert asset_intake.approve(aid, "sec") == "approved"
    secret = agent_identities.create("nightly", aid, "ann", {"crm": ["read"]}, "service")
    credential_vault.put("nightly/key", "value-of-the-nightly-key", ["nightly"], owner="ann")  # a value of its own: that of order/key is refused once it is disabled
    offboarding.add_task("nightly-report", "nightly", "ann", "daily")
    offboarding.may_run("nightly-report")
    token = agent_identities.issue("nightly", secret, "crm", ["read"])
    offboarding.deactivate("ann", somebody("admin"))
    assert sorted(x["kind"] for x in offboarding.unsettled("ann")) == ["identity", "secret", "task"]
    for refused in (lambda: agent_identities.check(token, "crm", "read"), lambda: agent_identities.issue("nightly", secret, "crm", ["read"]), lambda: offboarding.may_run("nightly-report")):
        with pytest.raises(ValueError, match="负责人已离开"):
            refused()
    assert sum(a["rule"] == "UC-21" for a in event_detection.run()) == 2
    new = offboarding.transfer("identity", "nightly", "bob", "sec")
    offboarding.stop("secret", "nightly/key", somebody(), "离职")
    offboarding.transfer("task", "nightly-report", "bob", "sec")
    assert offboarding.unsettled("ann") == [] and offboarding.may_run("nightly-report")
    with pytest.raises(ValueError):
        credential_vault.lease("nightly/key", "nightly")
    issue = lambda: agent_identities.issue("nightly", new, "crm", ["read"])

    def due(days):
        with db() as c:
            c.execute("UPDATE assets SET next_review=? WHERE id=?", ((today() - timedelta(days)).isoformat(), aid))
    due(1)
    assert issue() and any(a["rule"] == "UC-24" for a in event_detection.run())
    due(8)
    with pytest.raises(agent_identities.IdentityError, match="宽限期已过"):
        issue()
    asset_intake.set_state(aid, "suspended", "sec")
    with pytest.raises(agent_identities.IdentityError, match="尚未批准"):
        issue()
    # may_run() asks who is responsible, not whether the asset is approved: the run itself gets no token (P04, limits of K12)
    assert offboarding.may_run("nightly-report")


WAYS = {"A": local_agent, "B": poisoned_document, "C": person_who_leaves}


@pytest.mark.parametrize("backwards", [False, True], ids=["tables a-z", "tables z-a"])
@pytest.mark.parametrize("order", ["".join(p) for p in itertools.permutations(WAYS)])
async def test_the_three_ways_work_in_every_order(tmp_path, monkeypatch, order, backwards):
    start(backwards)
    for way in order:
        await WAYS[way](tmp_path, monkeypatch)
    assert Audit().verify()[1] is None


def test_an_alert_gives_the_playbook_its_target_and_a_new_asset_opens_it_again(person, monkeypatch):
    start(False)
    monkeypatch.setattr(reviewers, "login", reviewers.get)
    aid = asset_intake.add({**LOW, "type": "app", "name": "x", "max_operation_level": "R0"})
    from inspection_runtime.state_store import emit
    emit("knowledge_shift", "decision", scenario="refund", doc="d", version="v", psi=0.9)
    event_detection.run()
    alert = event_detection.alerts()[0]["id"]
    assert person("incident-response", "containment", "start", "poisoned-source", "--by", "sec")[0] != 0  # neither a value nor an alert
    person("incident-response", "containment", "start", "poisoned-source", "--alert", alert, "--by", "sec")
    c = containment.listing()[0]
    assert c["alert"] == alert and json.loads(c["params"])["target"] == "d"
    event_detection.close(alert, "sec", "误报")
    code, out = person("incident-response", "detection", "affected", alert, "x", "--by", "sec")
    assert code == 0 and f"未销账  {aid}" in out and event_detection.get(alert)["state"] == "open"
    asset_intake.set_state(aid, "suspended", "sec")
    code, out = person("incident-response", "detection", "settle", alert, "x", "--by", "sec", "--fix", "停用", "--evidence", "返回 403")
    assert code == 0 and f"已停用  {aid}" in out

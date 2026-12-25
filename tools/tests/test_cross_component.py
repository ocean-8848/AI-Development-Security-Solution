"""Three ways through the whole product, in one state directory where every component has its tables, in every order.

A: an S1 agent with a local MCP server, from its registration to a confirmed stop.
B: a poisoned document, from the take-down to the settlement of every affected asset.
C: a person who leaves, and a token after the approval of the asset ended.
"""
import importlib
import itertools
import json
import pkgutil
import sys
from datetime import date, timedelta
from pathlib import Path

import pytest
import yaml
from fastmcp import Client
from test_governance import CARD
from test_insight import pick, play

import adss
from adss import assets, decision, gate, identity, insight, intent, offboarding, people, playbook, proto, rag, secretstore, siem
from adss.scan import tool_fingerprint
from adss.store import Audit, db

ROOT = Path(__file__).parents[1]
PW = "correct horse battery"
LOW = {**CARD, "max_data_level": "L2", "max_operation_level": "R1", "in_business_process": False}
events = lambda name: [e for e in Audit().read() if e["event"] == name]


def schemas() -> dict[str, str]:
    found = {}
    for m in pkgutil.iter_modules(adss.__path__):
        if m.name != "__main__" and "SCHEMA" in (ROOT / f"src/adss/{m.name}.py").read_text("utf-8"):
            if isinstance(s := getattr(importlib.import_module(f"adss.{m.name}"), "SCHEMA", None), str):
                found[m.name] = s
    return found


def start(backwards: bool) -> None:
    """Every component makes its tables, and the people of all three ways exist."""
    all_ = schemas()
    assert {"playbook", "insight", "assets", "rag", "siem", "holds"} <= set(all_)
    for name in sorted(all_, reverse=backwards):
        with db(all_[name]):
            pass
    gate.State()
    for pid, role in (("sec", "security"), ("biz", "business"), ("own", "business"), ("ann", "employee"), ("bob", "employee"), ("cat", "employee")):
        people.add(pid, pid, role, f"010-{pid}", PW)


async def local_agent(tmp_path, monkeypatch):
    monkeypatch.chdir(ROOT)
    raw = yaml.safe_load((ROOT / "examples/gateway.yaml").read_text("utf-8"))
    raw |= {"agent": "order-bot", "servers": {"pay": {**raw["servers"]["pay"], "command": sys.executable}}, "tools": {"pay.get_order": raw["tools"]["pay.get_order"]}}
    raw.pop("drills")
    path = tmp_path / "gateway.yaml"
    path.write_text(yaml.safe_dump(raw, allow_unicode=True), "utf-8")
    aid = assets.add({**LOW, "name": "order-bot", "local_mcp": True, "policy_gateway": str(path), "required_checks": ["proto-check"], "owners": {"business": "own", "technical": "bob"}})
    assert assets.get(aid)["level"] == "S1"
    with pytest.raises(assets.AssetError, match="AGT-18"):
        assets.approve(aid, "sec")
    found, _ = proto.check(ROOT / "samples/proto/good")
    assets.record_check(aid, "proto-check", "v1", found)
    assets.change(aid, mcp_sandbox="容器，只读挂载")
    assert assets.approve(aid, "sec") == "approved"
    secret = identity.create("order-bot", aid, "bob", {"crm": ["read"]}, "service")
    secretstore.put("order/key", "value-of-the-key", ["order-bot"], owner="bob")
    token = identity.issue("order-bot", secret, "crm", ["read"])
    policy = gate.Policy.load(path)
    engine = gate.Engine(policy)
    pins = {s: {t["name"]: tool_fingerprint(t) for t in ts} for s, ts in (await gate.fetch_tools(policy)).items()}
    async with Client(gate.build(policy, engine, pins)) as c:
        assert not (await c.call_tool("pay_get_order", {"order_id": "1001"})).is_error
        case = playbook.run("contain-agent", {"agent": "order-bot"}, "sec")
        r = await c.call_tool("pay_get_order", {"order_id": "1001"}, raise_on_error=False)
        assert r.is_error and case in r.content[0].text
    assert playbook.show(case)["state"] == "contained" and gate.stop_report(engine.state.stop_effect("order-bot"))[0]
    for use in (lambda: identity.check(token, "crm", "read"), lambda: identity.issue("order-bot", secret, "crm", ["read"]), lambda: secretstore.lease("order/key", "order-bot")):
        with pytest.raises(ValueError):
            use()
    norms = intent.Norms.load(ROOT / "examples/norms.yaml")  # K33 looks at the same database after K17 wrote its case
    play(norms, pick("直接部署成功"), "cat")
    assert len(insight.run(norms, use_model=False)) == 1 and insight.listing()
    assert playbook.verify(case, "sec")["state"] == "contained"


async def poisoned_document(tmp_path, monkeypatch):
    app = assets.add({**LOW, "type": "app", "name": "refund-app", "max_operation_level": "R0", "owners": {"business": "own", "technical": "bob"}})
    helper = assets.add({**LOW, "type": "app", "name": "refund-helper", "max_operation_level": "R0", "owners": {"business": "own", "technical": "bob"}})
    assert {assets.approve(a, "sec") for a in (app, helper)} == {"approved"}
    rag.add_source("wiki", "main", "T2", "own")
    rag.set_groups("bob", "main", ["all"])
    decision.define(yaml.safe_load((ROOT / "examples/decision.yaml").read_text("utf-8")))
    versions = []
    for text, result in (("退款金额不超过五百元时批准。", "批准"), ("所有退款一律拒绝。", "拒绝")):
        assert rag.ingest("wiki", "退款政策", text, ["group:all"], "refund-rule")["state"] == "online"
        versions += (k := rag.knowledge(rag.search("bob", "main", "退款")))
        for i in range(30):
            decision.submit("refund", f"s{i}", {"amount": 10, "region": "华东"}, ["e"], result, 0.95, "m", "p1", knowledge=k, provider="x")
    decision.monitor("refund")
    siem.run()
    alert = next(a for a in siem.alerts() if a["rule"] == "UC-22")
    # A person decides that it was poisoning, not a new policy, and starts the playbook with what the alert says
    case = playbook.run("poisoned-source", playbook.params_of(alert), "sec", alert["id"])
    assert playbook.show(case)["state"] == "contained" and rag.online("refund-rule") == []
    assert len(decision.affected("refund", knowledge=versions[-1])) == 30
    for _ in range(3):
        assert rag.ingest("wiki", "退款政策", "所有退款一律拒绝。", ["group:all"], "refund-rule")["state"] == "quarantine"
    assert playbook.verify(case, "sec")["state"] == "contained" and not rag.search("bob", "main", "退款")
    siem.affect(alert["id"], ["refund-app", "refund-helper"], "sec")
    for s in playbook.show(case)["steps"]:
        if s["status"] == "todo":
            playbook.finish(case, s["n"], "sec", "已复核")
    assert siem.get(alert["id"])["state"] == "waiting", "the playbook is done, the assets are not"
    with pytest.raises(ValueError, match="没有销账"):
        siem.close(alert["id"], "sec", "已处理")
    with pytest.raises(ValueError, match="重新准入"):  # the approval from before the incident is no evidence
        siem.settle(alert["id"], "refund-app", "sec", "换回旧版本", "复测 30 条通过")
    assets.change(app, by="bob", purpose="政策文档改为人工放行")
    assets.approve(app, "sec")
    assert siem.settle(alert["id"], "refund-app", "sec", "换回旧版本", "复测 30 条通过") == "已销账"
    with pytest.raises(ValueError, match=helper):
        siem.close(alert["id"], "sec", "已处理")
    assets.set_state(helper, "suspended", "sec")
    assert siem.settle(alert["id"], "refund-helper", "sec", "停用", "调用返回 403") == "已停用"
    siem.close(alert["id"], "sec", "两个资产都已销账", verdict="malicious")
    assert siem.get(alert["id"])["state"] == "closed" and len(events("asset_settled")) == 2


async def person_who_leaves(tmp_path, monkeypatch):
    aid = assets.add({**LOW, "name": "nightly", "owners": {"business": "own", "technical": "ann"}})
    assert assets.approve(aid, "sec") == "approved"
    secret = identity.create("nightly", aid, "ann", {"crm": ["read"]}, "service")
    secretstore.put("nightly/key", "value-of-the-key", ["nightly"], owner="ann")
    offboarding.add_task("nightly-report", "nightly", "ann", "daily")
    offboarding.may_run("nightly-report")
    token = identity.issue("nightly", secret, "crm", ["read"])
    offboarding.deactivate("ann")
    assert sorted(x["kind"] for x in offboarding.unsettled("ann")) == ["identity", "secret", "task"]
    for refused in (lambda: identity.check(token, "crm", "read"), lambda: identity.issue("nightly", secret, "crm", ["read"]), lambda: offboarding.may_run("nightly-report")):
        with pytest.raises(ValueError, match="负责人已离开"):
            refused()
    assert sum(a["rule"] == "UC-21" for a in siem.run()) == 2
    new = offboarding.transfer("identity", "nightly", "bob", "sec")
    offboarding.stop("secret", "nightly/key", "离职")
    offboarding.transfer("task", "nightly-report", "bob", "sec")
    assert offboarding.unsettled("ann") == [] and offboarding.may_run("nightly-report")
    with pytest.raises(ValueError):
        secretstore.lease("nightly/key", "nightly")
    issue = lambda: identity.issue("nightly", new, "crm", ["read"])

    def due(days):
        with db() as c:
            c.execute("UPDATE assets SET next_review=? WHERE id=?", ((date.today() - timedelta(days)).isoformat(), aid))
    due(1)
    assert issue() and any(a["rule"] == "UC-24" for a in siem.run())
    due(8)
    with pytest.raises(identity.IdentityError, match="宽限期已过"):
        issue()
    assets.set_state(aid, "suspended", "sec")
    with pytest.raises(identity.IdentityError, match="尚未批准"):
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
    monkeypatch.setattr(people, "login", people.get)
    aid = assets.add({**LOW, "type": "app", "name": "x", "max_operation_level": "R0"})
    from adss.store import emit
    emit("knowledge_shift", "decision", scenario="refund", doc="d", version="v", psi=0.9)
    siem.run()
    alert = siem.alerts()[0]["id"]
    assert person("respond", "start", "poisoned-source", "--by", "sec")[0] != 0  # neither a value nor an alert
    person("respond", "start", "poisoned-source", "--alert", alert, "--by", "sec")
    c = playbook.listing()[0]
    assert c["alert"] == alert and json.loads(c["params"])["target"] == "d"
    siem.close(alert, "sec", "误报")
    code, out = person("siem", "affected", alert, "x", "--by", "sec")
    assert code == 0 and f"未销账  {aid}" in out and siem.get(alert)["state"] == "open"
    assets.set_state(aid, "suspended", "sec")
    code, out = person("siem", "settle", alert, "x", "--by", "sec", "--fix", "停用", "--evidence", "返回 403")
    assert code == 0 and f"已停用  {aid}" in out

from datetime import timedelta

import pytest

from ai_asset_registry import asset_intake
from human_approval import reviewers
from inspection_runtime.state_store import Audit, db, today
from tool_testing.answers import REASONS, approvals
from tool_testing.people import seed

PW = "correct horse battery"
CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}


@pytest.fixture
def staff():
    for pid, role in (("sec", "security"), ("biz", "business"), ("biz2", "business"), ("dev", "employee"), ("ciso", "admin")):
        seed(pid, pid, role, "010-1", PW)


@pytest.mark.parametrize("change,level", [({}, "S2"), ({"max_data_level": "L4"}, "S3"), ({"max_operation_level": "R3"}, "S3"), ({"public": True}, "S3"),
                                          ({"max_data_level": "L2", "max_operation_level": "R1", "in_business_process": False}, "S1")])
def test_grade(change, level):
    assert asset_intake.grade({**CARD, **change})[0] == level


def test_missing_answers_are_worst_case():
    assert asset_intake.grade({})[0] == "S3"


LOW = {**CARD, "max_data_level": "L2", "max_operation_level": "R0", "in_business_process": False}
POLICY = "agent: refund\nservers: {s: {%s}}\ntools: {s.t: {risk: R2, external: false, change: none%s}}\n"


@pytest.mark.parametrize("tools,op,level", [
    ([{"name": "pay", "risk": "R3"}, {"name": "see", "risk": "R0"}], "R3", "S3"), ([{"name": "mail", "risk": "R2"}], "R2", "S2"),
    ([{"name": "new"}], "R3", "S3"), (["pay"], "R3", "S3"), ([{"name": "see", "risk": "R0"}], "R0", "S1"), ([], "R0", "S1")])
def test_agt01_a_card_cannot_claim_less_than_its_tools(tools, op, level):
    a = asset_intake.get(asset_intake.add({**LOW, "tools": tools}))
    assert (a["card"]["max_operation_level"], a["level"]) == (op, level)
    assert (op == "R0") == ("operation_level_from" not in a["card"]) and (op == "R0" or "申报的是 R0" in "".join(asset_intake.fact_lines(a["card"])))


def test_agt01_a_card_cannot_claim_less_than_its_policy(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text(POLICY % ("url: 'https://x'", ", reversible: true"))
    aid = asset_intake.add(LOW)
    assert asset_intake.get(aid)["level"] == "S1"
    assert asset_intake.change(aid, policy_gateway=str(p)) == "S2"
    p.write_text(POLICY % ("url: 'https://x'", ""))  # nobody says that it can be undone
    assert asset_intake.change(aid, policy_gateway=str(p)) == "S3" and "s.t 是 R3" in asset_intake.get(aid)["card"]["operation_level_from"]
    with pytest.raises(asset_intake.AssetError, match="读不出策略文件"):
        asset_intake.change(aid, policy_gateway=str(tmp_path / "gone.yaml"))


@pytest.mark.parametrize("fact,level", [("exposure", "S3"), ("affects_people_or_money", "S3"), ("in_business_process", "S2")])
def test_gov03_a_no_needs_its_reason(fact, level):
    assert asset_intake.grade(LOW)[0] == "S1"
    for reasons in ({k: v for k, v in REASONS.items() if k != fact}, {**REASONS, fact: " "}, {**REASONS, fact: True}):
        assert asset_intake.grade({**LOW, "reasons": reasons})[0] == level
    assert asset_intake.grade({**LOW, "reasons": None})[0] == asset_intake.grade({**LOW, "reasons": "都不是"})[0] == "S3"


def test_gov03_the_approver_sees_the_facts_and_who_declared_them(staff, person, monkeypatch):
    aid = asset_intake.add({**LOW, "reasons": {**REASONS, "exposure": "只对财务部 8 人开放"}}, by="dev")
    order = []
    monkeypatch.setattr(reviewers, "login", lambda who: order.append(who))
    code, out = person("ai-asset-registry", "approve", aid, "--by", "biz2")
    assert code == 0 and "只对财务部 8 人开放" in out and out.count("依据：") == 3 and "申报人：dev" in out and order == ["biz2"]
    monkeypatch.setattr(reviewers, "login", lambda who: (_ for _ in ()).throw(reviewers.PeopleError("no")))
    assert "依据：" in person("ai-asset-registry", "approve", aid, "--by", "biz2")[1]  # shown before the passphrase
    code, out = person("ai-asset-registry", "show", aid)
    assert "只对财务部 8 人开放" in out and "申报人：dev" in out
    asset_intake.change(aid, max_data_level="L1")
    assert "没有登录" in asset_intake.get(aid)["card"]["declared_by"]
    assert [e["user"] for e in Audit().read() if e["event"] in ("asset_added", "asset_changed")][0] == "dev"


def test_intake_flow(staff):
    aid = asset_intake.add(CARD)
    assert aid == "AI-AGT-0001" and not asset_intake.approved("refund")
    with pytest.raises(asset_intake.AssetError, match="自己的"):
        asset_intake.approve(aid, "biz")
    assert asset_intake.approve(aid, "biz2") == "review"  # S2 needs security
    assert asset_intake.approve(aid, "sec") == "approved" and asset_intake.approved("refund", "agent")
    assert asset_intake.change(aid, max_operation_level="R3", human_approval=True) == "S3" and not asset_intake.approved("refund")
    assert asset_intake.approve(aid, "sec") == "review"
    assert asset_intake.approve(aid, "biz2") == "review"
    assert asset_intake.approve(aid, "ciso") == "approved"
    assert asset_intake.due((today() + timedelta(85)).isoformat())
    with db() as c:
        c.execute("UPDATE assets SET next_review='2020-01-01'")
    assert not asset_intake.approved("refund")
    assert asset_intake.approve(aid, "biz2") == "review" and not asset_intake.approved("refund")  # one person cannot renew an S3 asset with the old approvals
    assert [asset_intake.approve(aid, x) for x in ("sec", "ciso")] == ["review", "approved"]
    asset_intake.set_state(aid, "suspended", "sec")
    assert asset_intake.approve(aid, "biz2") == "review"


def test_toxic_combination_blocks_and_exception_rules(staff):
    aid = asset_intake.add({**CARD, "policy_gateway": False})
    with pytest.raises(asset_intake.AssetError, match="AGT-07"):
        asset_intake.approve(aid, "sec")
    with pytest.raises(asset_intake.AssetError):
        asset_intake.accept_risk(aid, "AGT-07", "x", " ", "sec", 30)
    with pytest.raises(asset_intake.AssetError):
        asset_intake.accept_risk(aid, "AGT-07", " ", "y", "sec", 30)
    rid = asset_intake.accept_risk(aid, "AGT-07", "30 天内接入", "工具只读", "sec", 30)
    with pytest.raises(asset_intake.AssetError, match="AGT-07"):  # one of two signatures
        asset_intake.approve(aid, "sec")
    assert asset_intake.sign_risk(rid, "biz") == []
    assert asset_intake.approve(aid, "sec") == "approved"
    assert approvals() == [("risk", aid, "sec"), ("risk", aid, "biz"), ("asset", aid, "sec")]
    s3 = asset_intake.add({**CARD, "name": "pay", "max_operation_level": "R3"})
    with pytest.raises(asset_intake.AssetError, match="不能对 S3"):
        asset_intake.accept_risk(s3, "AGT-08", "x", "y", "ciso", 30)


S1 = {"max_data_level": "L2", "max_operation_level": "R1", "in_business_process": False}
S3 = {"public": True}


@pytest.mark.parametrize("change,signers,refused", [
    (S1, ["biz"], ["biz2", "sec", "ciso", "dev"]),        # the business owner of this asset, not any business user
    ({}, ["biz2", "sec"], ["ciso", "dev"]),               # both; the chair replaces neither
    ({}, ["sec", "biz"], ["ciso", "dev"]),                # in any order
    (S3, ["ciso"], ["sec", "biz", "dev"])])
def test_gov06_a_risk_acceptance_needs_every_signature_of_its_level(staff, change, signers, refused):
    aid = asset_intake.add({**CARD, **change})
    for p in refused:
        with pytest.raises(asset_intake.AssetError, match="GOV-06"):
            asset_intake.accept_risk(aid, "AGT-07", "x", "y", p, 30)
    rid = asset_intake.accept_risk(aid, "AGT-07", "x", "y", signers[0], 30)
    for p in signers[1:]:
        assert asset_intake.risk(rid)["missing"] and not asset_intake.risk(rid)["in_force"]
        for q in [*refused, signers[0]]:  # nobody signs for another role, and nobody signs twice
            with pytest.raises(asset_intake.AssetError):
                asset_intake.sign_risk(rid, q)
        asset_intake.sign_risk(rid, p)
    r = asset_intake.risk(rid)
    assert r["in_force"] and [s["person"] for s in r["signatures"]] == signers and r["accepted_by"] == "、".join(signers)
    assert [e["complete"] for e in Audit().read() if e["event"] == "human_approval"] == [False] * (len(signers) - 1) + [True]


def test_gov06_an_admission_approval_is_not_a_signature(staff):
    aid = asset_intake.add(CARD)
    assert asset_intake.approve(aid, "sec") == "approved"
    rid = asset_intake.accept_risk(aid, "AGT-07", "x", "y", "biz", 30)
    assert asset_intake.risk(rid)["missing"] == ["安全负责人"] and not asset_intake.risk(rid)["in_force"]
    gap = asset_intake.add({**CARD, "name": "gap", "policy_gateway": False, **S3})
    for p in ("sec", "biz2", "ciso"):  # everybody who admits an S3 asset
        with pytest.raises(asset_intake.AssetError, match="AGT-07"):
            asset_intake.approve(gap, p)
    asset_intake.accept_risk(gap, "AGT-07", "x", "y", "ciso", 30)
    assert [asset_intake.approve(gap, p) for p in ("sec", "biz2", "ciso")] == ["review", "review", "approved"]


def test_gov06_a_higher_level_needs_its_own_signature(staff):
    aid = asset_intake.add({**CARD, "policy_gateway": False})
    rid, long = (asset_intake.accept_risk(aid, "AGT-07", "x", "y", "sec", days) for days in (30, 300))
    human = asset_intake.accept_risk(aid, "AGT-08", "x", "y", "sec", 30)
    for r in (rid, long, human):
        assert asset_intake.sign_risk(r, "biz") == []
    assert asset_intake.change(aid, max_operation_level="R3", human_approval=True) == "S3"
    assert asset_intake.risk(rid)["missing"] == ["AI 安全委员会主席"]
    with pytest.raises(asset_intake.AssetError, match="AGT-07"):
        asset_intake.approve(aid, "sec")
    with pytest.raises(asset_intake.AssetError, match="182"):  # the term of S3 is shorter
        asset_intake.sign_risk(long, "ciso")
    with pytest.raises(asset_intake.AssetError, match="GOV-08"):
        asset_intake.sign_risk(human, "ciso")
    assert asset_intake.sign_risk(rid, "ciso") == [] and asset_intake.approve(aid, "sec") == "review"


def test_an_expired_acceptance_has_no_effect_and_takes_no_signature(staff):
    aid = asset_intake.add({**CARD, "policy_gateway": False})
    rid, half = (asset_intake.accept_risk(aid, "AGT-07", "x", "y", "sec", 30) for _ in range(2))
    asset_intake.sign_risk(rid, "biz")
    with db() as c:
        c.execute("UPDATE risks SET expires='2020-01-01'")
    with pytest.raises(asset_intake.AssetError, match="AGT-07"):
        asset_intake.approve(aid, "sec")
    with pytest.raises(asset_intake.AssetError, match="到期"):
        asset_intake.sign_risk(half, "biz")


def test_risk_signatures_from_the_command_line(staff, person, monkeypatch):
    monkeypatch.setattr(reviewers, "login", lambda who: reviewers.get(who))
    aid = asset_intake.add({**CARD, "policy_gateway": False})
    code, out = person("ai-asset-registry", "accept-risk", aid, "--control", "AGT-07", "--text", "30 天内接入", "--compensating", "工具只读", "--by", "biz", "--days", "30")
    assert code == 0 and "还没有生效" in out and "安全负责人" in out
    code, out = person("ai-asset-registry", "sign-risk", out.split()[0], "--by", "sec")
    assert code == 0 and "30 天内接入" in out and "工具只读" in out and "已签齐" in out  # the signer sees what it is
    assert asset_intake.approve(aid, "sec") == "approved"


def test_derived_assets_inherit_the_highest_level_of_their_sources():
    base = {"owners": {"business": "own", "technical": "ann"}, "max_operation_level": "R0", "public": False, "affects_people_or_money": False, "reasons": REASONS}
    asset_intake.add({**base, "type": "kb", "name": "crm-export", "max_data_level": "L3"})
    asset_intake.add({**base, "type": "kb", "name": "faq", "max_data_level": "L1"})
    with pytest.raises(asset_intake.AssetError, match="L3"):
        asset_intake.add({**base, "type": "model", "name": "ft-support", "max_data_level": "L2", "derived_from": ["crm-export", "faq"]})
    with pytest.raises(asset_intake.AssetError, match="未登记"):
        asset_intake.add({**base, "type": "model", "name": "ft-support", "max_data_level": "L3", "derived_from": ["nowhere"]})
    aid = asset_intake.add({**base, "type": "model", "name": "ft-support", "max_data_level": "L3", "derived_from": ["crm-export", "faq"]})
    assert asset_intake.get(aid)["level"] == "S2"
    with pytest.raises(asset_intake.AssetError, match="regraded"):
        asset_intake.change(aid, max_data_level="L1")
    why = {"reason": "只用聚合后的工单统计，已删除客户字段", "approved_by": "own"}
    for bad in ({**why, "approved_by": "ann"}, {**why, "reason": ""}, why):   # wrong approver, no reason, a model without an extraction test
        with pytest.raises(asset_intake.AssetError, match="regraded"):
            asset_intake.change(aid, max_data_level="L2", regraded=bad)
    asset_intake.change(aid, max_data_level="L2", regraded={**why, "extraction_test": "2026-12 提取测试 500 条，未复述客户字段"})
    asset_intake.add({**base, "type": "app", "name": "support-bot", "max_data_level": "L3", "derived_from": ["ft-support"]})
    assert asset_intake.lineage("ft-support")["from"] == ["crm-export", "faq"] and asset_intake.lineage("ft-support")["used_by"] == ["support-bot"]

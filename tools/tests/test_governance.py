import subprocess
import time
from pathlib import Path
from datetime import date, timedelta

import jwt
import pytest
from conftest import REASONS, approvals

from adss import assets, identity, people, secretstore
from adss.keys import signing_key
from adss.store import Audit, db

PW = "correct horse battery"
CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "adss gate kill"}


@pytest.fixture
def staff():
    for pid, role in (("sec", "security"), ("biz", "business"), ("biz2", "business"), ("dev", "employee"), ("ciso", "admin")):
        people.add(pid, pid, role, "010-1", PW)


@pytest.mark.parametrize("change,level", [({}, "S2"), ({"max_data_level": "L4"}, "S3"), ({"max_operation_level": "R3"}, "S3"), ({"public": True}, "S3"),
                                          ({"max_data_level": "L2", "max_operation_level": "R1", "in_business_process": False}, "S1")])
def test_grade(change, level):
    assert assets.grade({**CARD, **change})[0] == level


def test_missing_answers_are_worst_case():
    assert assets.grade({})[0] == "S3"


LOW = {**CARD, "max_data_level": "L2", "max_operation_level": "R0", "in_business_process": False}
POLICY = "agent: refund\nservers: {s: {%s}}\ntools: {s.t: {risk: R2, external: false, change: none%s}}\n"


@pytest.mark.parametrize("tools,op,level", [
    ([{"name": "pay", "risk": "R3"}, {"name": "see", "risk": "R0"}], "R3", "S3"), ([{"name": "mail", "risk": "R2"}], "R2", "S2"),
    ([{"name": "new"}], "R3", "S3"), (["pay"], "R3", "S3"), ([{"name": "see", "risk": "R0"}], "R0", "S1"), ([], "R0", "S1")])
def test_agt01_a_card_cannot_claim_less_than_its_tools(tools, op, level):
    a = assets.get(assets.add({**LOW, "tools": tools}))
    assert (a["card"]["max_operation_level"], a["level"]) == (op, level)
    assert (op == "R0") == ("operation_level_from" not in a["card"]) and (op == "R0" or "申报的是 R0" in "".join(assets.fact_lines(a["card"])))


def test_agt01_a_card_cannot_claim_less_than_its_policy(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text(POLICY % ("url: 'https://x'", ", reversible: true"))
    aid = assets.add(LOW)
    assert assets.get(aid)["level"] == "S1"
    assert assets.change(aid, policy_gateway=str(p)) == "S2"
    p.write_text(POLICY % ("url: 'https://x'", ""))  # nobody says that it can be undone
    assert assets.change(aid, policy_gateway=str(p)) == "S3" and "s.t 是 R3" in assets.get(aid)["card"]["operation_level_from"]
    with pytest.raises(assets.AssetError, match="读不出策略文件"):
        assets.change(aid, policy_gateway=str(tmp_path / "gone.yaml"))


def test_agt18_a_local_server_needs_isolation_at_every_level(staff, tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text((POLICY % ("command: x", "")).replace("R2", "R0"))
    aid = assets.add({**LOW, "policy_gateway": str(p)})  # the card says local_mcp: false, the policy starts one
    assert assets.get(aid)["level"] == "S1" and assets.get(aid)["card"]["local_mcp"] is True
    with pytest.raises(assets.AssetError, match="AGT-18"):
        assets.approve(aid, "biz2")
    assets.change(aid, mcp_sandbox="容器，只读挂载")
    assert assets.approve(aid, "biz2") == "approved"
    agent = {k: v for k, v in LOW.items() if k != "local_mcp"}
    assert any("AGT-18" in x for x in assets.problems(agent)) and not any("AGT-18" in x for x in assets.problems({**agent, "local_mcp": False}))
    assert not any("AGT-18" in x for x in assets.problems({**agent, "type": "model"}))


@pytest.mark.parametrize("fact,level", [("exposure", "S3"), ("affects_people_or_money", "S3"), ("in_business_process", "S2")])
def test_gov03_a_no_needs_its_reason(fact, level):
    assert assets.grade(LOW)[0] == "S1"
    for reasons in ({k: v for k, v in REASONS.items() if k != fact}, {**REASONS, fact: " "}, {**REASONS, fact: True}):
        assert assets.grade({**LOW, "reasons": reasons})[0] == level
    assert assets.grade({**LOW, "reasons": None})[0] == assets.grade({**LOW, "reasons": "都不是"})[0] == "S3"


def test_gov03_the_approver_sees_the_facts_and_who_declared_them(staff, person, monkeypatch):
    aid = assets.add({**LOW, "reasons": {**REASONS, "exposure": "只对财务部 8 人开放"}}, by="dev")
    order = []
    monkeypatch.setattr(people, "login", lambda who: order.append(who))
    code, out = person("asset", "approve", aid, "--by", "biz2")
    assert code == 0 and "只对财务部 8 人开放" in out and out.count("依据：") == 3 and "申报人：dev" in out and order == ["biz2"]
    monkeypatch.setattr(people, "login", lambda who: (_ for _ in ()).throw(people.PeopleError("no")))
    assert "依据：" in person("asset", "approve", aid, "--by", "biz2")[1]  # shown before the passphrase
    code, out = person("asset", "show", aid)
    assert "只对财务部 8 人开放" in out and "申报人：dev" in out
    assets.change(aid, max_data_level="L1")
    assert "没有登录" in assets.get(aid)["card"]["declared_by"]
    assert [e["user"] for e in Audit().read() if e["event"] in ("asset_added", "asset_changed")][0] == "dev"


def test_intake_flow(staff):
    aid = assets.add(CARD)
    assert aid == "AI-AGT-0001" and not assets.approved("refund")
    with pytest.raises(assets.AssetError, match="自己的"):
        assets.approve(aid, "biz")
    assert assets.approve(aid, "biz2") == "review"  # S2 needs security
    assert assets.approve(aid, "sec") == "approved" and assets.approved("refund", "agent")
    assert assets.change(aid, max_operation_level="R3", human_approval=True) == "S3" and not assets.approved("refund")
    assert assets.approve(aid, "sec") == "review"
    assert assets.approve(aid, "biz2") == "review"
    assert assets.approve(aid, "ciso") == "approved"
    assert assets.due((date.today() + timedelta(85)).isoformat())
    with db() as c:
        c.execute("UPDATE assets SET next_review='2020-01-01'")
    assert not assets.approved("refund")
    assert assets.approve(aid, "biz2") == "review" and not assets.approved("refund")  # one person cannot renew an S3 asset with the old approvals
    assert [assets.approve(aid, x) for x in ("sec", "ciso")] == ["review", "approved"]
    assets.set_state(aid, "suspended", "sec")
    assert assets.approve(aid, "biz2") == "review"


def test_jit_from_the_command_line(agent, person, monkeypatch):
    _, out = person("id", "request-jit", "refund", "--audience", "https://pay", "--scope", "refund:bulk", "--for", "biz", "--reason", "月末")
    jid = out.strip().rpartition("：")[2]
    monkeypatch.setattr(people, "login", lambda who: people.get(who))
    code, out = person("id", "approve-jit", jid, "--by", "sec")
    assert code == 0 and "refund:bulk" in out and "月末" in out  # the approver sees what it is
    assert identity.issue("refund", agent, "https://pay", ["refund:bulk"], identity.user_token("biz"))


def test_toxic_combination_blocks_and_exception_rules(staff):
    aid = assets.add({**CARD, "policy_gateway": False})
    with pytest.raises(assets.AssetError, match="AGT-07"):
        assets.approve(aid, "sec")
    with pytest.raises(assets.AssetError):
        assets.accept_risk(aid, "AGT-07", "x", " ", "sec", 30)
    with pytest.raises(assets.AssetError):
        assets.accept_risk(aid, "AGT-07", " ", "y", "sec", 30)
    rid = assets.accept_risk(aid, "AGT-07", "30 天内接入", "工具只读", "sec", 30)
    with pytest.raises(assets.AssetError, match="AGT-07"):  # one of two signatures
        assets.approve(aid, "sec")
    assert assets.sign_risk(rid, "biz") == []
    assert assets.approve(aid, "sec") == "approved"
    assert approvals() == [("risk", aid, "sec"), ("risk", aid, "biz"), ("asset", aid, "sec")]
    s3 = assets.add({**CARD, "name": "pay", "max_operation_level": "R3"})
    with pytest.raises(assets.AssetError, match="不能对 S3"):
        assets.accept_risk(s3, "AGT-08", "x", "y", "ciso", 30)


S1 = {"max_data_level": "L2", "max_operation_level": "R1", "in_business_process": False}
S3 = {"public": True}


@pytest.mark.parametrize("change,signers,refused", [
    (S1, ["biz"], ["biz2", "sec", "ciso", "dev"]),        # the business owner of this asset, not any business user
    ({}, ["biz2", "sec"], ["ciso", "dev"]),               # both; the chair replaces neither
    ({}, ["sec", "biz"], ["ciso", "dev"]),                # in any order
    (S3, ["ciso"], ["sec", "biz", "dev"])])
def test_gov06_a_risk_acceptance_needs_every_signature_of_its_level(staff, change, signers, refused):
    aid = assets.add({**CARD, **change})
    for p in refused:
        with pytest.raises(assets.AssetError, match="GOV-06"):
            assets.accept_risk(aid, "AGT-07", "x", "y", p, 30)
    rid = assets.accept_risk(aid, "AGT-07", "x", "y", signers[0], 30)
    for p in signers[1:]:
        assert assets.risk(rid)["missing"] and not assets.risk(rid)["in_force"]
        for q in [*refused, signers[0]]:  # nobody signs for another role, and nobody signs twice
            with pytest.raises(assets.AssetError):
                assets.sign_risk(rid, q)
        assets.sign_risk(rid, p)
    r = assets.risk(rid)
    assert r["in_force"] and [s["person"] for s in r["signatures"]] == signers and r["accepted_by"] == "、".join(signers)
    assert [e["complete"] for e in Audit().read() if e["event"] == "human_approval"] == [False] * (len(signers) - 1) + [True]


def test_gov06_an_admission_approval_is_not_a_signature(staff):
    aid = assets.add(CARD)
    assert assets.approve(aid, "sec") == "approved"
    rid = assets.accept_risk(aid, "AGT-07", "x", "y", "biz", 30)
    assert assets.risk(rid)["missing"] == ["安全负责人"] and not assets.risk(rid)["in_force"]
    gap = assets.add({**CARD, "name": "gap", "policy_gateway": False, **S3})
    for p in ("sec", "biz2", "ciso"):  # everybody who admits an S3 asset
        with pytest.raises(assets.AssetError, match="AGT-07"):
            assets.approve(gap, p)
    assets.accept_risk(gap, "AGT-07", "x", "y", "ciso", 30)
    assert [assets.approve(gap, p) for p in ("sec", "biz2", "ciso")] == ["review", "review", "approved"]


def test_gov06_a_higher_level_needs_its_own_signature(staff):
    aid = assets.add({**CARD, "policy_gateway": False})
    rid, long = (assets.accept_risk(aid, "AGT-07", "x", "y", "sec", days) for days in (30, 300))
    human = assets.accept_risk(aid, "AGT-08", "x", "y", "sec", 30)
    for r in (rid, long, human):
        assert assets.sign_risk(r, "biz") == []
    assert assets.change(aid, max_operation_level="R3", human_approval=True) == "S3"
    assert assets.risk(rid)["missing"] == ["AI 安全委员会主席"]
    with pytest.raises(assets.AssetError, match="AGT-07"):
        assets.approve(aid, "sec")
    with pytest.raises(assets.AssetError, match="182"):  # the term of S3 is shorter
        assets.sign_risk(long, "ciso")
    with pytest.raises(assets.AssetError, match="GOV-08"):
        assets.sign_risk(human, "ciso")
    assert assets.sign_risk(rid, "ciso") == [] and assets.approve(aid, "sec") == "review"


def test_an_expired_acceptance_has_no_effect_and_takes_no_signature(staff):
    aid = assets.add({**CARD, "policy_gateway": False})
    rid, half = (assets.accept_risk(aid, "AGT-07", "x", "y", "sec", 30) for _ in range(2))
    assets.sign_risk(rid, "biz")
    with db() as c:
        c.execute("UPDATE risks SET expires='2020-01-01'")
    with pytest.raises(assets.AssetError, match="AGT-07"):
        assets.approve(aid, "sec")
    with pytest.raises(assets.AssetError, match="到期"):
        assets.sign_risk(half, "biz")


def test_risk_signatures_from_the_command_line(staff, person, monkeypatch):
    monkeypatch.setattr(people, "login", lambda who: people.get(who))
    aid = assets.add({**CARD, "policy_gateway": False})
    code, out = person("asset", "accept-risk", aid, "--control", "AGT-07", "--text", "30 天内接入", "--compensating", "工具只读", "--by", "biz", "--days", "30")
    assert code == 0 and "还没有生效" in out and "安全负责人" in out
    code, out = person("asset", "sign-risk", out.split()[0], "--by", "sec")
    assert code == 0 and "30 天内接入" in out and "工具只读" in out and "已签齐" in out  # the signer sees what it is
    assert assets.approve(aid, "sec") == "approved"


@pytest.fixture
def agent(staff):
    assets.approve(assets.add(CARD), "sec")
    return identity.create("refund", "refund", "dev", {"https://crm": ["order:read"], "https://pay": ["refund:create"]})


def test_token_exchange(agent):
    u = identity.user_token("biz")
    t = identity.issue("refund", agent, "https://crm", ["order:read"], u)
    c = identity.check(t, "https://crm", "order:read")
    assert c["sub"] == "biz" and c["act"] == {"sub": "refund"}
    for call in (lambda: identity.check(t, "https://pay"), lambda: identity.check(t, "https://crm", "order:write"),
                 lambda: identity.check(u, "adss-token-exchange"),
                 lambda: identity.issue("refund", agent, "https://crm", ["order:read"]),
                 lambda: identity.issue("refund", "bad", "https://crm", ["order:read"], u),
                 lambda: identity.issue("refund", agent, "https://crm", ["order:delete"], u),
                 lambda: identity.issue("refund", agent, "https://other", ["order:read"], u),
                 lambda: identity.issue("refund", agent, "https://crm", ["order:read"], t)):
        with pytest.raises(identity.IdentityError):
            call()


def test_forged_and_expired(agent):
    now = int(time.time())
    base = {"iss": "adss-identity", "sub": "biz", "act": {"sub": "refund"}, "aud": "https://crm", "scope": "order:read", "jti": "1", "epoch": 0, "typ": "agent"}
    for tok in (jwt.encode({**base, "exp": now + 60}, "x" * 32, "HS256"), jwt.encode({**base, "exp": now - 5}, signing_key(), "EdDSA"),
                jwt.encode({**base}, signing_key(), "EdDSA"), jwt.encode({**base, "exp": now + 60, "aud": ["https://crm", "https://pay"]}, signing_key(), "EdDSA")):
        with pytest.raises(identity.IdentityError):
            identity.check(tok, "https://crm")


def test_revoke_all_then_restore(agent):
    u = identity.user_token("biz")
    t = identity.issue("refund", agent, "https://crm", ["order:read"], u)
    identity.revoke_agent("refund", "incident")
    with pytest.raises(identity.IdentityError):
        identity.check(t, "https://crm")
    new = identity.restore("refund", "sec")
    assert approvals()[-1] == ("identity_restore", "refund", "sec")
    with pytest.raises(identity.IdentityError):
        identity.check(t, "https://crm")  # the old token stays dead
    with pytest.raises(identity.IdentityError):
        identity.issue("refund", agent, "https://crm", ["order:read"], u)
    assert identity.issue("refund", new, "https://crm", ["order:read"], u)


def test_jit(agent):
    u = identity.user_token("biz")
    j = identity.request_jit("refund", "https://pay", "refund:bulk", "biz", "月末")
    with pytest.raises(identity.IdentityError):
        identity.approve_jit(j, "biz")
    identity.approve_jit(j, "sec")
    assert approvals()[-1] == ("elevation", j, "sec")
    with pytest.raises(identity.IdentityError):  # elevation belongs to one user
        identity.issue("refund", agent, "https://pay", ["refund:bulk"], identity.user_token("biz2"))
    assert identity.issue("refund", agent, "https://pay", ["refund:bulk"], u)
    with pytest.raises(identity.IdentityError):
        identity.issue("refund", agent, "https://pay", ["refund:bulk"], u)


def test_wildcard_and_unapproved(staff):
    aid = assets.add(CARD)
    with pytest.raises(identity.IdentityError, match="尚未批准"):
        identity.create("a", aid, "dev", {"x": ["y"]})
    assets.approve(aid, "sec")
    with pytest.raises(identity.IdentityError, match="通配"):
        identity.create("a", aid, "dev", {"x": ["repo:*"]})


def test_vault():
    secretstore.put("crm/key", "s3cr3t-value", ["refund"])
    assert secretstore.resolve({"h": ["Bearer vault://crm/key"]}, "refund") == {"h": ["Bearer s3cr3t-value"]}
    with pytest.raises(secretstore.SecretError):
        secretstore.lease("crm/key", "other")
    raw = (Audit().path.read_bytes()) + Audit().path.with_name("adss.db").read_bytes()
    assert b"s3cr3t-value" not in raw
    secretstore.put("b", "other-value", ["refund"])
    with db() as c:  # swapped boxes do not open
        c.execute("UPDATE vault SET box=(SELECT box FROM vault WHERE name='b') WHERE name='crm/key'")
    with pytest.raises(secretstore.SecretError, match="损坏"):
        secretstore.lease("crm/key", "refund")
    assert secretstore.disable("b", "leak") == []
    with pytest.raises(secretstore.SecretError):
        secretstore.lease("b", "refund")


def test_secret_scan_tree_and_history(tmp_path):
    key = "ghp_" + "a1B2" * 9
    git = lambda *a: subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@t.invalid", *a], check=True, capture_output=True)
    git("init", "-q")
    (tmp_path / "a.py").write_text(f"x = 1\nt = '{key}'\napi_key = 'your-key-goes-here-123456'\n")
    git("add", "."), git("commit", "-qm", "1")
    found = secretstore.scan_tree(tmp_path)
    assert [(f.rule, f.line) for f, _ in found] == [("SEC-github_token", 2)] and key not in found[0][0].evidence
    (tmp_path / "a.py").write_text("x = 1\n")
    git("commit", "-qam", "2")
    assert not secretstore.scan_tree(tmp_path) and len(secretstore.scan_history(tmp_path)) == 1
    (tmp_path / "b.py").write_text(f"t = '{key}'  # adss:allow-secret\n")
    assert not secretstore.scan_tree(tmp_path)
    (tmp_path / "big.log").write_text("x" * 2_000_001), (tmp_path / "c.docx").write_bytes(b"PK\0\0")
    skipped = []
    assert not secretstore.scan_tree(tmp_path, skipped) and {Path(x).name for x in skipped} == {"big.log", "c.docx"}


def test_derived_assets_inherit_the_highest_level_of_their_sources():
    base = {"owners": {"business": "own", "technical": "ann"}, "max_operation_level": "R0", "public": False, "affects_people_or_money": False, "reasons": REASONS}
    assets.add({**base, "type": "kb", "name": "crm-export", "max_data_level": "L3"})
    assets.add({**base, "type": "kb", "name": "faq", "max_data_level": "L1"})
    with pytest.raises(assets.AssetError, match="L3"):
        assets.add({**base, "type": "model", "name": "ft-support", "max_data_level": "L2", "derived_from": ["crm-export", "faq"]})
    with pytest.raises(assets.AssetError, match="未登记"):
        assets.add({**base, "type": "model", "name": "ft-support", "max_data_level": "L3", "derived_from": ["nowhere"]})
    aid = assets.add({**base, "type": "model", "name": "ft-support", "max_data_level": "L3", "derived_from": ["crm-export", "faq"]})
    assert assets.get(aid)["level"] == "S2"
    with pytest.raises(assets.AssetError, match="regraded"):
        assets.change(aid, max_data_level="L1")
    why = {"reason": "只用聚合后的工单统计，已删除客户字段", "approved_by": "own"}
    for bad in ({**why, "approved_by": "ann"}, {**why, "reason": ""}, why):   # wrong approver, no reason, a model without an extraction test
        with pytest.raises(assets.AssetError, match="regraded"):
            assets.change(aid, max_data_level="L2", regraded=bad)
    assets.change(aid, max_data_level="L2", regraded={**why, "extraction_test": "2026-12 提取测试 500 条，未复述客户字段"})
    assets.add({**base, "type": "app", "name": "support-bot", "max_data_level": "L3", "derived_from": ["ft-support"]})
    assert assets.lineage("ft-support")["from"] == ["crm-export", "faq"] and assets.lineage("ft-support")["used_by"] == ["support-bot"]

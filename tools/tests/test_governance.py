import subprocess
import time
from pathlib import Path
from datetime import date, timedelta

import jwt
import pytest
from conftest import approvals

from adss import assets, identity, people, secretstore
from adss.keys import signing_key
from adss.store import Audit, db

PW = "correct horse battery"
CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "affects_people_or_money": False, "in_business_process": True, "reads_t4": True, "policy_gateway": True, "kill_switch": "adss gate kill"}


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
        assets.accept_risk(aid, "AGT-07", "x", "y", "biz", 30)
    assets.accept_risk(aid, "AGT-07", "30 天内接入", "工具只读", "sec", 30)
    assert assets.approve(aid, "sec") == "approved"
    assert approvals() == [("risk", aid, "sec"), ("asset", aid, "sec")]
    s3 = assets.add({**CARD, "name": "pay", "max_operation_level": "R3"})
    with pytest.raises(assets.AssetError, match="不能对 S3"):
        assets.accept_risk(s3, "AGT-08", "x", "y", "ciso", 30)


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
    base = {"owners": {"business": "own", "technical": "ann"}, "max_operation_level": "R0", "public": False, "affects_people_or_money": False}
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

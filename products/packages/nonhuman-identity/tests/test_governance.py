import time

import jwt
import pytest

from ai_asset_registry import asset_intake
from human_approval import reviewers
from inspection_runtime.local_keys import signing_key
from nonhuman_identity import agent_identities
from tool_testing.answers import REASONS, approvals
from tool_testing.people import seed

PW = "correct horse battery"
CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}


@pytest.fixture
def staff():
    for pid, role in (("sec", "security"), ("biz", "business"), ("biz2", "business"), ("dev", "employee"), ("ciso", "admin")):
        seed(pid, pid, role, "010-1", PW)


LOW = {**CARD, "max_data_level": "L2", "max_operation_level": "R0", "in_business_process": False}
POLICY = "agent: refund\nservers: {s: {%s}}\ntools: {s.t: {risk: R2, external: false, change: none%s}}\n"


def test_agt18_a_local_server_needs_isolation_at_every_level(staff, tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text((POLICY % ("command: x", "")).replace("R2", "R0"))
    aid = asset_intake.add({**LOW, "policy_gateway": str(p)})  # the card says local_mcp: false, the policy starts one
    assert asset_intake.get(aid)["level"] == "S1" and asset_intake.get(aid)["card"]["local_mcp"] is True
    with pytest.raises(asset_intake.AssetError, match="AGT-18"):
        asset_intake.approve(aid, "biz2")
    asset_intake.change(aid, mcp_sandbox="容器，只读挂载")
    assert asset_intake.approve(aid, "biz2") == "approved"
    agent = {k: v for k, v in LOW.items() if k != "local_mcp"}
    assert any("AGT-18" in x for x in asset_intake.problems(agent)) and not any("AGT-18" in x for x in asset_intake.problems({**agent, "local_mcp": False}))
    assert not any("AGT-18" in x for x in asset_intake.problems({**agent, "type": "model"}))


def test_jit_from_the_command_line(agent, person, monkeypatch):
    _, out = person("nonhuman-identity", "agent", "request-jit", "refund", "--audience", "https://pay", "--scope", "refund:bulk", "--for", "biz", "--reason", "月末")
    jid = out.strip().rpartition("：")[2]
    monkeypatch.setattr(reviewers, "login", lambda who: reviewers.get(who))
    code, out = person("nonhuman-identity", "agent", "approve-jit", jid, "--by", "sec")
    assert code == 0 and "refund:bulk" in out and "月末" in out  # the approver sees what it is
    assert agent_identities.issue("refund", agent, "https://pay", ["refund:bulk"], agent_identities.user_token("biz"))


@pytest.fixture
def agent(staff):
    asset_intake.approve(asset_intake.add(CARD), "sec")
    return agent_identities.create("refund", "refund", "dev", {"https://crm": ["order:read"], "https://pay": ["refund:create"]})


def test_token_exchange(agent):
    u = agent_identities.user_token("biz")
    t = agent_identities.issue("refund", agent, "https://crm", ["order:read"], u)
    c = agent_identities.check(t, "https://crm", "order:read")
    assert c["sub"] == "biz" and c["act"] == {"sub": "refund"}
    for call in (lambda: agent_identities.check(t, "https://pay"), lambda: agent_identities.check(t, "https://crm", "order:write"),
                 lambda: agent_identities.check(u, "adss-token-exchange"),
                 lambda: agent_identities.issue("refund", agent, "https://crm", ["order:read"]),
                 lambda: agent_identities.issue("refund", "bad", "https://crm", ["order:read"], u),
                 lambda: agent_identities.issue("refund", agent, "https://crm", ["order:delete"], u),
                 lambda: agent_identities.issue("refund", agent, "https://other", ["order:read"], u),
                 lambda: agent_identities.issue("refund", agent, "https://crm", ["order:read"], t)):
        with pytest.raises(agent_identities.IdentityError):
            call()


def test_forged_and_expired(agent):
    now = int(time.time())
    base = {"iss": "adss-identity", "sub": "biz", "act": {"sub": "refund"}, "aud": "https://crm", "scope": "order:read", "jti": "1", "epoch": 0, "typ": "agent"}
    for tok in (jwt.encode({**base, "exp": now + 60}, "x" * 32, "HS256"), jwt.encode({**base, "exp": now - 5}, signing_key(), "EdDSA"),
                jwt.encode({**base}, signing_key(), "EdDSA"), jwt.encode({**base, "exp": now + 60, "aud": ["https://crm", "https://pay"]}, signing_key(), "EdDSA")):
        with pytest.raises(agent_identities.IdentityError):
            agent_identities.check(tok, "https://crm")


def test_revoke_all_then_restore(agent):
    u = agent_identities.user_token("biz")
    t = agent_identities.issue("refund", agent, "https://crm", ["order:read"], u)
    agent_identities.revoke_agent("refund", "incident")
    with pytest.raises(agent_identities.IdentityError):
        agent_identities.check(t, "https://crm")
    _, new = agent_identities.restore("refund", "sec")
    assert approvals()[-1] == ("identity_restore", "refund", "sec")
    with pytest.raises(agent_identities.IdentityError):
        agent_identities.check(t, "https://crm")  # the old token stays dead
    with pytest.raises(agent_identities.IdentityError):
        agent_identities.issue("refund", agent, "https://crm", ["order:read"], u)
    assert agent_identities.issue("refund", new, "https://crm", ["order:read"], u)


def test_jit(agent):
    u = agent_identities.user_token("biz")
    j = agent_identities.request_jit("refund", "https://pay", "refund:bulk", "biz", "月末")
    with pytest.raises(agent_identities.IdentityError):
        agent_identities.approve_jit(j, "biz")
    agent_identities.approve_jit(j, "sec")
    assert approvals()[-1] == ("elevation", j, "sec")
    with pytest.raises(agent_identities.IdentityError):  # elevation belongs to one user
        agent_identities.issue("refund", agent, "https://pay", ["refund:bulk"], agent_identities.user_token("biz2"))
    assert agent_identities.issue("refund", agent, "https://pay", ["refund:bulk"], u)
    with pytest.raises(agent_identities.IdentityError):
        agent_identities.issue("refund", agent, "https://pay", ["refund:bulk"], u)


def test_wildcard_and_unapproved(staff):
    aid = asset_intake.add(CARD)
    with pytest.raises(agent_identities.IdentityError, match="尚未批准"):
        agent_identities.create("a", aid, "dev", {"x": ["y"]})
    asset_intake.approve(aid, "sec")
    with pytest.raises(agent_identities.IdentityError, match="通配"):
        agent_identities.create("a", aid, "dev", {"x": ["repo:*"]})

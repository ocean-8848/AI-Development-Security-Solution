"""K12: work that one agent hands to another, agents that the emergency stop holds or whose owner left, and rights of the agent and the person together."""
import time

import jwt
import pytest

from ai_asset_registry import asset_intake
from execution_control.agent_stop import StopControl
from human_approval import reviewers
from inspection_runtime.local_keys import signing_key
from inspection_runtime.state_store import Audit, db
from nonhuman_identity import agent_identities, person_rights
from nonhuman_identity.agent_identities import IdentityError
from tool_testing.people import seed
from tool_testing.scenes.nonhuman_identity import CARD

CRM = "https://crm"


@pytest.fixture
def staff():
    for pid, role in (("dev", "employee"), ("ann", "employee"), ("new", "employee"), ("biz", "business"), ("own", "business"), ("sec", "security"), ("ciso", "admin")):
        seed(pid, pid, role, "010-0000", "correct horse battery")


def make(name, grants, mode="obo", owner="dev"):
    aid = asset_intake.add({**CARD, "name": name, "owners": {"business": "own", "technical": "ann"}})
    assert asset_intake.approve(aid, "sec") == "approved"
    return agent_identities.create(name, aid, owner, grants, mode)


def leaves(pid):
    reviewers.deactivate(pid, "ciso", lambda who: [])


@pytest.fixture
def abc(staff):
    """Agents a, b, c, d. Each may read and write orders; only b may delete."""
    s = {n: make(n, {CRM: ["order:read", "order:write", *(["order:delete"] if n == "b" else [])], "https://pay": ["order:read"]}) for n in "abcd"}

    def hand(src, to, scopes, token, **kw):
        return agent_identities.delegate(src, s[src], to, kw.pop("aud", CRM), scopes, token, **kw)

    def get(agent, scopes, token, **kw):
        return agent_identities.issue(agent, s[agent], kw.pop("aud", CRM), scopes, token, **kw)
    return s, hand, get


def refused(match, f, *a, **kw):
    with pytest.raises(IdentityError, match=match):
        f(*a, **kw)


# ---------- the chain ----------

def test_chain_keeps_the_person_and_every_agent(abc):
    _, hand, get = abc
    h1 = hand("a", "b", ["order:read", "order:write"], agent_identities.user_token("biz"))
    h2 = hand("b", "c", ["order:read"], h1)
    t = agent_identities.check(get("c", ["order:read"], h2), CRM, "order:read")
    assert t["sub"] == "biz"
    assert t["act"] == {"sub": "c", "act": {"sub": "b", "epoch": 0, "act": {"sub": "a", "epoch": 0}}}
    e = Audit().read()[-1]
    assert (e["event"], e["user"], e["chain"], e["parent"]) == ("token_issued", "biz", ["a", "b", "c"], jwt.decode(h2, options={"verify_signature": False})["jti"])


def test_rights_only_shrink(abc):
    _, hand, get = abc
    u = agent_identities.user_token("biz")
    h = hand("a", "b", ["order:read"], u)
    refused("范围超出", get, "b", ["order:write"], h)     # b may write on its own, but a handed over reading only
    refused("范围超出", hand, "b", "c", ["order:write"], h)
    refused("范围超出", hand, "a", "b", ["order:delete"], u)  # b may delete, a may not: no borrowing upwards
    refused("范围超出", get, "b", ["order:read"], h, aud="https://pay")  # another resource
    refused("范围必须", hand, "a", "b", [], u)  # nothing is handed over by default
    assert get("b", ["order:delete"], u)  # b on its own, asked by the person directly


def test_an_elevation_cannot_be_handed_on(abc):
    _, hand, get = abc
    jid = agent_identities.request_jit("a", CRM, "order:refund", "biz", "x")
    agent_identities.approve_jit(jid, "sec")
    refused("范围超出", hand, "a", "b", ["order:refund"], agent_identities.user_token("biz"))
    assert get("a", ["order:refund"], agent_identities.user_token("biz"))


def test_lifetime_never_grows(abc):
    _, hand, get = abc
    exp = lambda t: jwt.decode(t, options={"verify_signature": False})["exp"]
    u = agent_identities.user_token("biz", ttl=100)
    h1 = hand("a", "b", ["order:read"], u, ttl=3600)
    h2 = hand("b", "c", ["order:read"], h1, ttl=3600)
    assert exp(u) == exp(h1) == exp(h2) == exp(get("c", ["order:read"], h2, ttl=3600))


def test_depth_and_loops(abc, monkeypatch):
    s, hand, get = abc
    u = agent_identities.user_token("biz")
    h2 = hand("b", "c", ["order:read"], hand("a", "b", ["order:read"], u))
    refused("最多 3 个", hand, "c", "d", ["order:read"], h2)
    refused("循环", hand, "c", "a", ["order:read"], h2)
    refused("循环", hand, "a", "a", ["order:read"], u)
    monkeypatch.setattr(agent_identities, "MAX_CHAIN", 2)  # the limit also holds for what was signed before
    refused("最多 2 个", get, "c", ["order:read"], h2)


def test_a_handoff_is_only_for_its_receiver(abc):
    s, hand, get = abc
    h = hand("a", "b", ["order:read"], agent_identities.user_token("biz"))
    refused("不是给这个 Agent", get, "c", ["order:read"], h)
    refused("凭证错误", agent_identities.issue, "b", "stolen", CRM, ["order:read"], h)
    refused("类型", agent_identities.check, h, agent_identities.EXCHANGE)   # a resource never takes a hand-off
    refused("无效", agent_identities.check, h, CRM)
    odd = make("odd", {agent_identities.EXCHANGE: ["order:read"]})  # not even one that was issued for the exchange itself
    odd = agent_identities.issue("odd", odd, agent_identities.EXCHANGE, ["order:read"], agent_identities.user_token("biz"))
    refused("类型", get, "b", ["order:read"], odd)
    refused("无效", get, "b", ["order:read"], get("a", ["order:read"], agent_identities.user_token("biz")))  # an access token is not a hand-off


@pytest.mark.parametrize("stop", ["revoke", "restore", "kill", "kill all", "owner", "person"])
@pytest.mark.parametrize("who", ["a", "b"])
def test_one_stopped_link_stops_the_chain(abc, stop, who):
    s, hand, get = abc
    h1 = hand("a", "b", ["order:read"], agent_identities.user_token("biz"))
    h2 = hand("b", "c", ["order:read"], h1)
    t = get("c", ["order:read"], h2)
    assert agent_identities.check(t, CRM)
    if stop in ("revoke", "restore"):
        agent_identities.revoke_agent(who, "x")
        if stop == "restore":  # the agent is back, the old chain is not
            _, s[who] = agent_identities.restore(who, "sec")
    elif stop.startswith("kill"):
        StopControl().kill("*" if stop == "kill all" else who, "x")
    elif stop == "owner":
        with db() as c:
            c.execute("UPDATE agents SET owner='gone' WHERE id=?", (who,))
    else:
        leaves("biz")
    refused("吊销|停用|停止", agent_identities.check, t, CRM)
    refused("吊销|停用|停止", get, "c", ["order:read"], h2)
    refused("吊销|停用|停止", hand, "b", "d", ["order:read"], h1)


def test_the_kill_switch_ends_with_resume(abc):
    _, _, get = abc
    t = get("a", ["order:read"], agent_identities.user_token("biz"))
    StopControl().kill("a", "x")
    refused("紧急停止", get, "a", ["order:read"], agent_identities.user_token("biz"))
    with db():  # `spend` checks a token inside its own transaction
        refused("紧急停止", agent_identities.check, t, CRM, strict=True)
    refused("紧急停止", person_rights.authorise, t, "order:read", CRM, user_rights=lambda p: ["order:read"])
    StopControl().resume("a", "sec")
    assert agent_identities.check(t, CRM, strict=True)


def test_broken_chains_are_refused(abc):
    s, _, get = abc
    base = {"iss": agent_identities.ISSUER, "sub": "biz", "sub_kind": "user", "aud": CRM, "scope": "order:read", "jti": "1", "epoch": 0, "typ": "agent", "exp": time.time() + 60}
    bad = [None, {}, {"sub": 1}, {"sub": "a", "act": None}, {"sub": "a", "act": "b"}, {"sub": "a", "act": {"sub": "b"}}, {"sub": "a", "act": {"epoch": 0}},
           {"sub": "a", "act": {"sub": "b", "epoch": True}}]
    for act in bad:
        refused("不完整", agent_identities.check, jwt.encode({**base, "act": act}, signing_key(), "EdDSA"), CRM)
        h = {**base, "typ": "handoff", "aud": agent_identities.EXCHANGE, "may_act": {"sub": "c", "epoch": 0}, "resource": CRM, "act": act}
        refused("不完整", get, "c", ["order:read"], jwt.encode(h, signing_key(), "EdDSA"))
    good = {**base, "act": {"sub": "a"}}
    assert agent_identities.check(jwt.encode(good, signing_key(), "EdDSA"), CRM)
    for k, v in {"resource": None, "scope": None, "may_act": None}.items():
        h = {**good, "typ": "handoff", "aud": agent_identities.EXCHANGE, "may_act": {"sub": "c", "epoch": 0}, "resource": CRM, k: v}
        refused("不完整|不是给", get, "c", ["order:read"], jwt.encode(h, signing_key(), "EdDSA"))


def test_a_chain_without_a_person(staff):
    job = make("job", {CRM: ["order:read"]}, "service")
    helper, obo = make("helper", {CRM: ["order:read"]}, "service"), make("obo", {CRM: ["order:read"]})
    t = agent_identities.check(agent_identities.issue("helper", helper, CRM, ["order:read"], agent_identities.delegate("job", job, "helper", CRM, ["order:read"])), CRM)
    assert (t["sub"], t["sub_kind"], t["act"]["act"]["sub"]) == ("job", "agent", "job")
    refused("需要用户令牌", agent_identities.issue, "obo", obo, CRM, ["order:read"], agent_identities.delegate("job", job, "obo", CRM, ["order:read"]))
    refused("需要用户令牌", agent_identities.delegate, "obo", obo, "job", CRM, ["order:read"])


def test_a_person_with_the_name_of_an_agent_is_still_a_person(staff):
    seed("bot", "bot", "employee", "1", "correct horse battery")
    t = agent_identities.issue("bot", make("bot", {CRM: ["order:read"]}), CRM, ["order:read"], agent_identities.user_token("bot"))
    leaves("bot")
    refused("用户已停用", agent_identities.check, t, CRM)


def test_a_resource_can_name_every_agent_it_accepts(abc):
    _, hand, get = abc
    t = get("b", ["order:read"], hand("a", "b", ["order:read"], agent_identities.user_token("biz")))
    assert agent_identities.check(t, CRM, agents={"a", "b"})
    refused("不允许的 Agent：a", agent_identities.check, t, CRM, agents={"b"})


# ---------- both must be allowed ----------

def test_agent_and_person_must_both_have_the_right(staff):
    hub = "shared-mcp"
    s = make("coder", {hub: ["jira.read", "release.deploy"]})
    tok = lambda *r, u="dev": agent_identities.issue("coder", s, hub, list(r), agent_identities.user_token(u))
    person_rights.grant_user("role:employee", hub, ["jira.read", "jira.write"], "sec")
    ok = person_rights.authorise(tok("jira.read", "release.deploy"), "jira.read", hub, "dev")
    assert (ok["user"], ok["agent"], ok["chain"]) == ("dev", "coder", ["coder"])
    refused("用户 dev 没有权限", person_rights.authorise, tok("jira.read", "release.deploy"), "release.deploy", hub)
    refused("Agent coder 没有权限", person_rights.authorise, tok("jira.read"), "jira.write", hub)
    refused("用户 biz 没有权限", person_rights.authorise, tok("jira.read", u="biz"), "jira.read", hub)
    refused("不是同一个人", person_rights.authorise, tok("jira.read"), "jira.read", hub, "biz")
    refused("没有 Agent 令牌", person_rights.authorise, None, "jira.read", hub)
    refused("无效", person_rights.authorise, agent_identities.user_token("dev"), "jira.read", hub)
    person_rights.grant_user("role:employee", hub, ["jira.read"], "sec", remove=True)
    refused("用户 dev 没有权限", person_rights.authorise, tok("jira.read"), "jira.read", hub)


def test_a_resource_can_bring_its_own_role_table(staff):
    s = make("coder", {"shared-mcp": ["jira.read"]})
    t = agent_identities.issue("coder", s, "shared-mcp", ["jira.read"], agent_identities.user_token("dev"))
    assert person_rights.authorise(t, "jira.read", "shared-mcp", user_rights=lambda p: ["jira.read"] if p["role"] == "employee" else [])
    for have in ([], None, "jira.read.all"):  # a text would match a part of a name
        refused("没有权限", person_rights.authorise, t, "jira.read", "shared-mcp", user_rights=lambda p, h=have: h)


def test_a_service_token_has_no_person_to_allow_it(staff):
    s = make("job", {CRM: ["order:read"]}, "service")
    refused("不代表任何用户", person_rights.authorise, agent_identities.issue("job", s, CRM, ["order:read"]), "order:read", CRM, user_rights=lambda p: ["order:read"])


def test_who_may_grant_to_people(staff):
    for who, by in (("dev", "biz"), ("sec", "sec"), ("role:security", "sec"), ("role:boss", "sec"), ("nobody", "sec")):
        with pytest.raises(ValueError):
            person_rights.grant_user(who, CRM, ["order:read"], by)
    refused("通配", person_rights.grant_user, "dev", CRM, ["order:*"], "sec")


def test_the_calling_agent_stays_in_the_chain_of_a_gateway(abc):
    s, _, get = abc
    hub = "shared-mcp"
    gw = make("mcp-hub", {CRM: ["order:read"]})
    coder = make("coder", {hub: ["crm.read"]})
    via = agent_identities.issue("coder", coder, hub, ["crm.read"], agent_identities.user_token("biz"))
    login = agent_identities.user_token("biz", audience=hub)
    down = agent_identities.issue("mcp-hub", gw, CRM, ["order:read"], login, subject_audience=hub, via=via)
    assert agent_identities.check(down, CRM)["act"] == {"sub": "mcp-hub", "act": {"sub": "coder", "epoch": 0}}
    refused("同一个人", agent_identities.issue, "mcp-hub", gw, CRM, ["order:read"], agent_identities.user_token("dev", audience=hub), subject_audience=hub, via=via)
    refused("无效", agent_identities.issue, "mcp-hub", gw, CRM, ["order:read"], login, subject_audience=hub, via=login[:-4] + "AAAA")
    agent_identities.revoke_agent("coder", "x")
    refused("停用", agent_identities.check, down, CRM)


def test_a_person_right_is_given_and_taken_back_with_a_command(staff, person, monkeypatch):
    monkeypatch.setattr(reviewers, "login", reviewers.get)
    go = lambda *argv: person("nonhuman-identity", "person-rights", *argv)
    assert go("grant", "role:employee", "--audience", CRM, "--scope", "order:read", "--by", "sec")[0] == 0
    assert "role:employee" in go("list")[1] and person_rights.user_scopes(reviewers.get("dev"), CRM) == {"order:read"}
    assert go("remove", "role:employee", "--audience", CRM, "--scope", "order:read", "--by", "sec")[0] == 0 and person_rights.listing() == []
    assert [e["event"] for e in Audit().read() if e.get("event") in ("human_approval", "person_right_removed") and "scopes" in e] == ["human_approval", "person_right_removed"]


# ---------- the asset, the owner ----------

def test_what_was_handed_on_ends_with_the_approval_of_the_asset(abc):
    _, hand, get = abc
    h = hand("a", "b", ["order:read"], agent_identities.user_token("biz"))
    asset_intake.change(asset_intake.get("a")["id"], by="ann", purpose="another purpose")
    refused("尚未批准", get, "b", ["order:read"], h)
    refused("尚未批准", hand, "a", "b", ["order:read"], agent_identities.user_token("biz"))


def test_a_token_ends_when_the_exception_for_an_absent_owner_ends(staff):
    s = make("job", {CRM: ["order:read"]}, "service")
    leaves("dev")
    refused("负责人已离开", agent_identities.issue, "job", s, CRM, ["order:read"])
    refused("负责人已离开", agent_identities.request_jit, "job", CRM, "order:write", "job", "x")
    reviewers.accept_absent_owner("identity", "job", "dev", "sec", 1, "handover next week")
    end = int(time.time()) + 100
    with db() as c:
        c.execute("UPDATE owner_exceptions SET until=?", (end + 0.5,))
    t = agent_identities.issue("job", s, CRM, ["order:read"], ttl=3600)
    assert agent_identities.check(t, CRM)["exp"] == end and Audit().read()[-1]["owner_stops"] == end


def test_an_inactive_identity_is_counted_as_a_denied_token(staff):
    s = make("job", {CRM: ["order:read"]}, "service")
    agent_identities.revoke_agent("job", "x")
    refused("停用", agent_identities.issue, "job", s, CRM, ["order:read"])
    assert Audit().read()[-1]["reason"] == "inactive"  # UC-16 counts these


def test_who_may_hand_an_identity_over(staff):
    from nonhuman_identity import offboarding
    make("job", {CRM: ["order:read"]}, "service")
    for to, by, why in (("new", "biz", "安全角色"), ("sec", "sec", "自己"), ("dev", "sec", "已经是负责人"), ("nobody", "sec", "通讯录")):
        with pytest.raises(ValueError, match=why):
            offboarding.transfer("identity", "job", to, by)
    assert agent_identities.listing()[0]["owner"] == "dev"


# ---------- the emergency stop for a token that is used inside a transaction ----------

def test_a_stopped_agent_gets_and_uses_no_token_inside_a_transaction(staff):
    s = make("job", {CRM: ["order:read"]}, "service")
    t = agent_identities.issue("job", s, CRM, ["order:read"])
    StopControl().kill("job", "test")
    with db():  # StopControl() itself refuses to start here
        refused("紧急停止", agent_identities.check, t, CRM, strict=True)
        refused("紧急停止", agent_identities.issue, "job", s, CRM, ["order:read"])
    StopControl().resume("job", "sec")
    with db():
        assert agent_identities.check(t, CRM, strict=True)["sub"] == "job"

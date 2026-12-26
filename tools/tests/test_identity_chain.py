"""K12: delegation chains, agents whose owner left, rights of the agent and the person together, and the risk summary."""
import json
import time
from datetime import date, datetime, timedelta

import jwt
import pytest

from adss import agentrisk, assets, gate, identity, people, siem
from adss.identity import IdentityError
from adss.keys import signing_key
from adss.store import Audit, db, emit, now_iso

CARD = {"type": "agent", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L2", "max_operation_level": "R1",
        "public": False, "affects_people_or_money": False, "in_business_process": False, "reads_t4": False, "kill_switch": True}
CRM = "https://crm"


@pytest.fixture
def staff():
    for pid, role in (("dev", "employee"), ("new", "employee"), ("biz", "business"), ("sec", "security"), ("ciso", "admin")):
        people.add(pid, pid, role, "010-0000", "correct horse battery")


def make(name, grants, mode="obo", owner="dev", **card):
    aid = assets.add({**CARD, "name": name, **card})
    if not assets.problems({**CARD, **card}):
        for p in ("sec", "ciso", "biz"):
            if assets.get(aid)["state"] != "approved" and p not in CARD["owners"].values():
                assets.approve(aid, p)
    with db() as c:
        c.execute("UPDATE assets SET state='approved', next_review='2999-01-01' WHERE id=?", (aid,))
    return identity.create(name, aid, owner, grants, mode)


@pytest.fixture
def abc(staff):
    """Agents a, b, c, d. Each may read and write orders; only b may delete."""
    s = {n: make(n, {CRM: ["order:read", "order:write", *(["order:delete"] if n == "b" else [])], "https://pay": ["order:read"]}) for n in "abcd"}

    def hand(src, to, scopes, token, **kw):
        return identity.delegate(src, s[src], to, kw.pop("aud", CRM), scopes, token, **kw)

    def get(agent, scopes, token, **kw):
        return identity.issue(agent, s[agent], kw.pop("aud", CRM), scopes, token, **kw)
    return s, hand, get


def refused(match, f, *a, **kw):
    with pytest.raises(IdentityError, match=match):
        f(*a, **kw)


# ---------- the chain ----------

def test_chain_keeps_the_person_and_every_agent(abc):
    _, hand, get = abc
    h1 = hand("a", "b", ["order:read", "order:write"], identity.user_token("biz"))
    h2 = hand("b", "c", ["order:read"], h1)
    t = identity.check(get("c", ["order:read"], h2), CRM, "order:read")
    assert t["sub"] == "biz"
    assert t["act"] == {"sub": "c", "act": {"sub": "b", "epoch": 0, "act": {"sub": "a", "epoch": 0}}}
    e = Audit().read()[-1]
    assert (e["event"], e["user"], e["chain"], e["parent"]) == ("token_issued", "biz", ["a", "b", "c"], jwt.decode(h2, options={"verify_signature": False})["jti"])


def test_rights_only_shrink(abc):
    _, hand, get = abc
    u = identity.user_token("biz")
    h = hand("a", "b", ["order:read"], u)
    refused("范围超出", get, "b", ["order:write"], h)     # b may write on its own, but a handed over reading only
    refused("范围超出", hand, "b", "c", ["order:write"], h)
    refused("范围超出", hand, "a", "b", ["order:delete"], u)  # b may delete, a may not: no borrowing upwards
    refused("范围超出", get, "b", ["order:read"], h, aud="https://pay")  # another resource
    refused("范围必须", hand, "a", "b", [], u)  # nothing is handed over by default
    assert get("b", ["order:delete"], u)  # b on its own, asked by the person directly


def test_an_elevation_cannot_be_handed_on(abc):
    _, hand, get = abc
    jid = identity.request_jit("a", CRM, "order:refund", "biz", "x")
    identity.approve_jit(jid, "sec")
    refused("范围超出", hand, "a", "b", ["order:refund"], identity.user_token("biz"))
    assert get("a", ["order:refund"], identity.user_token("biz"))


def test_lifetime_never_grows(abc):
    _, hand, get = abc
    exp = lambda t: jwt.decode(t, options={"verify_signature": False})["exp"]
    u = identity.user_token("biz", ttl=100)
    h1 = hand("a", "b", ["order:read"], u, ttl=3600)
    h2 = hand("b", "c", ["order:read"], h1, ttl=3600)
    assert exp(u) == exp(h1) == exp(h2) == exp(get("c", ["order:read"], h2, ttl=3600))


def test_depth_and_loops(abc, monkeypatch):
    s, hand, get = abc
    u = identity.user_token("biz")
    h2 = hand("b", "c", ["order:read"], hand("a", "b", ["order:read"], u))
    refused("最多 3 个", hand, "c", "d", ["order:read"], h2)
    refused("循环", hand, "c", "a", ["order:read"], h2)
    refused("循环", hand, "a", "a", ["order:read"], u)
    monkeypatch.setattr(identity, "MAX_CHAIN", 2)  # the limit also holds for what was signed before
    refused("最多 2 个", get, "c", ["order:read"], h2)


def test_a_handoff_is_only_for_its_receiver(abc):
    s, hand, get = abc
    h = hand("a", "b", ["order:read"], identity.user_token("biz"))
    refused("不是给这个 Agent", get, "c", ["order:read"], h)
    refused("凭证错误", identity.issue, "b", "stolen", CRM, ["order:read"], h)
    refused("类型", identity.check, h, identity.EXCHANGE)   # a resource never takes a hand-off
    refused("无效", identity.check, h, CRM)
    odd = make("odd", {identity.EXCHANGE: ["order:read"]})  # not even one that was issued for the exchange itself
    odd = identity.issue("odd", odd, identity.EXCHANGE, ["order:read"], identity.user_token("biz"))
    refused("类型", get, "b", ["order:read"], odd)
    refused("无效", get, "b", ["order:read"], get("a", ["order:read"], identity.user_token("biz")))  # an access token is not a hand-off


@pytest.mark.parametrize("stop", ["revoke", "restore", "kill", "kill all", "owner", "person"])
@pytest.mark.parametrize("who", ["a", "b"])
def test_one_stopped_link_stops_the_chain(abc, stop, who):
    s, hand, get = abc
    h1 = hand("a", "b", ["order:read"], identity.user_token("biz"))
    h2 = hand("b", "c", ["order:read"], h1)
    t = get("c", ["order:read"], h2)
    assert identity.check(t, CRM)
    if stop in ("revoke", "restore"):
        identity.revoke_agent(who, "x")
        if stop == "restore":  # the agent is back, the old chain is not
            s[who] = identity.restore(who, "sec")
    elif stop.startswith("kill"):
        gate.State().kill("*" if stop == "kill all" else who, "x")
    elif stop == "owner":
        with db() as c:
            c.execute("UPDATE agents SET owner='gone' WHERE id=?", (who,))
    else:
        people.deactivate("biz")
    refused("吊销|停用|停止", identity.check, t, CRM)
    refused("吊销|停用|停止", get, "c", ["order:read"], h2)
    refused("吊销|停用|停止", hand, "b", "d", ["order:read"], h1)


def test_the_kill_switch_ends_with_resume(abc):
    _, _, get = abc
    t = get("a", ["order:read"], identity.user_token("biz"))
    gate.State().kill("a", "x")
    refused("紧急停止", get, "a", ["order:read"], identity.user_token("biz"))
    with db():  # `spend` checks a token inside its own transaction
        refused("紧急停止", identity.check, t, CRM, strict=True)
    refused("紧急停止", identity.authorise, t, "order:read", CRM, user_rights=lambda p: ["order:read"])
    gate.State().resume("a")
    assert identity.check(t, CRM, strict=True)


def test_broken_chains_are_refused(abc):
    s, _, get = abc
    base = {"iss": identity.ISSUER, "sub": "biz", "sub_kind": "user", "aud": CRM, "scope": "order:read", "jti": "1", "epoch": 0, "typ": "agent", "exp": time.time() + 60}
    bad = [None, {}, {"sub": 1}, {"sub": "a", "act": None}, {"sub": "a", "act": "b"}, {"sub": "a", "act": {"sub": "b"}}, {"sub": "a", "act": {"epoch": 0}},
           {"sub": "a", "act": {"sub": "b", "epoch": True}}]
    for act in bad:
        refused("不完整", identity.check, jwt.encode({**base, "act": act}, signing_key(), "EdDSA"), CRM)
        h = {**base, "typ": "handoff", "aud": identity.EXCHANGE, "may_act": {"sub": "c", "epoch": 0}, "resource": CRM, "act": act}
        refused("不完整", get, "c", ["order:read"], jwt.encode(h, signing_key(), "EdDSA"))
    good = {**base, "act": {"sub": "a"}}
    assert identity.check(jwt.encode(good, signing_key(), "EdDSA"), CRM)
    for k, v in {"resource": None, "scope": None, "may_act": None}.items():
        h = {**good, "typ": "handoff", "aud": identity.EXCHANGE, "may_act": {"sub": "c", "epoch": 0}, "resource": CRM, k: v}
        refused("不完整|不是给", get, "c", ["order:read"], jwt.encode(h, signing_key(), "EdDSA"))


def test_a_chain_without_a_person(staff):
    job = make("job", {CRM: ["order:read"]}, "service")
    helper, obo = make("helper", {CRM: ["order:read"]}, "service"), make("obo", {CRM: ["order:read"]})
    t = identity.check(identity.issue("helper", helper, CRM, ["order:read"], identity.delegate("job", job, "helper", CRM, ["order:read"])), CRM)
    assert (t["sub"], t["sub_kind"], t["act"]["act"]["sub"]) == ("job", "agent", "job")
    refused("需要用户令牌", identity.issue, "obo", obo, CRM, ["order:read"], identity.delegate("job", job, "obo", CRM, ["order:read"]))
    refused("需要用户令牌", identity.delegate, "obo", obo, "job", CRM, ["order:read"])


def test_a_person_with_the_name_of_an_agent_is_still_a_person(staff):
    people.add("bot", "bot", "employee", "1", "correct horse battery")
    t = identity.issue("bot", make("bot", {CRM: ["order:read"]}), CRM, ["order:read"], identity.user_token("bot"))
    people.deactivate("bot")
    refused("用户已停用", identity.check, t, CRM)


def test_a_resource_can_name_every_agent_it_accepts(abc):
    _, hand, get = abc
    t = get("b", ["order:read"], hand("a", "b", ["order:read"], identity.user_token("biz")))
    assert identity.check(t, CRM, agents={"a", "b"})
    refused("不允许的 Agent：a", identity.check, t, CRM, agents={"b"})


# ---------- the owner left ----------

def left(pid, days_ago):
    people.deactivate(pid)
    with db() as c:
        c.execute("UPDATE people_left SET at=? WHERE id=?", (time.time() - days_ago * 86400, pid))


def test_an_agent_stops_the_day_after_its_owner_left(staff, person, monkeypatch):
    s = make("job", {CRM: ["order:read"]}, "service")
    monkeypatch.setattr(people, "login", lambda who: people.get(who))
    _, out = person("people", "deactivate", "dev", "--by", "ciso")
    midnight = datetime.combine(date.today() + timedelta(1), datetime.min.time())
    assert "job" in out and f"{midnight:%Y-%m-%d %H:%M}" in out  # said on the day itself
    t = identity.issue("job", s, CRM, ["order:read"], ttl=3600)
    assert identity.check(t, CRM)["exp"] <= midnight.timestamp()
    assert "起停用" in identity.stale()[0]["why"] and Audit().read()[-1]["owner_stops"] == int(midnight.timestamp())
    left("dev", 1)
    refused("负责人已离开", identity.check, t, CRM)
    refused("负责人已离开", identity.issue, "job", s, CRM, ["order:read"])
    assert Audit().read()[-1]["reason"] == "inactive"  # UC-16 counts these
    refused("负责人已离开", identity.request_jit, "job", CRM, "order:write", "job", "x")
    assert "身份已停用" in identity.listing()[0]["owner_note"]


def test_a_token_ends_when_the_period_of_the_owner_ends(staff, monkeypatch):
    s, stops = make("job", {CRM: ["order:read"]}, "service"), int(time.time()) + 100
    monkeypatch.setattr(identity, "_owner_stops", lambda owner: stops)
    assert identity.check(identity.issue("job", s, CRM, ["order:read"], ttl=3600), CRM)["exp"] == stops


def test_grace_is_set_by_an_authorised_person(staff, person, monkeypatch):
    s = make("job", {CRM: ["order:read"]}, "service")
    left("dev", 2)
    refused("负责人已离开", identity.issue, "job", s, CRM, ["order:read"])
    monkeypatch.setattr(people, "login", lambda who: people.get(who))
    assert person("id", "owner-grace", "5")[0] == 3 and person("id", "owner-grace", "5", "--by", "biz")[0] == 3
    code, out = person("id", "owner-grace", "5", "--by", "sec")
    assert code == 0 and "IAM-23" in out
    assert identity.issue("job", s, CRM, ["order:read"])
    people.deactivate("dev")  # again: does not start a new period
    left_before = people.left_at("dev")
    assert left_before < time.time() - 86400
    for bad in (-1, 31, True, 1.5):
        refused("宽限期", identity.owner_grace, bad, "sec")
    with db() as c:
        c.execute("DELETE FROM people_left")  # left before this version: nobody knows when, so no grace
    refused("负责人已离开", identity.issue, "job", s, CRM, ["order:read"])


def test_transfer(staff, person, monkeypatch):
    s = make("job", {CRM: ["order:read"]}, "service")
    left("dev", 1)
    monkeypatch.setattr(people, "login", lambda who: people.get(who))
    for to, by in (("new", "biz"), ("sec", "sec"), ("dev", "sec"), ("nobody", "sec"), ("new", "dev")):
        with pytest.raises(ValueError):
            identity.transfer("job", to, by)
    with pytest.raises(IdentityError):
        identity.transfer("none", "new", "sec")
    code, out = person("id", "transfer", "job", "--to", "new", "--by", "sec")
    assert code == 0 and "dev → new" in out and "id restore" in out  # the old owner may know the secret
    assert identity.issue("job", s, CRM, ["order:read"])
    e = [x for x in Audit().read() if x["event"] == "human_approval"][-1]
    assert (e["kind"], e["owner_before"], e["owner"], e["approver"]) == ("identity_transfer", "dev", "new", "sec")
    refused("已经是负责人", identity.transfer, "job", "new", "sec")


def test_transfer_needs_the_person_at_a_terminal(staff, person):
    make("job", {CRM: ["order:read"]}, "service")
    assert person("id", "transfer", "job", "--to", "new", "--by", "sec", tty=False)[0] == 3
    assert identity.listing()[0]["owner"] == "dev"


# ---------- both must be allowed ----------

def test_agent_and_person_must_both_have_the_right(staff):
    hub = "adss-mcp-hub"
    s = make("coder", {hub: ["jira.read", "release.deploy"]})
    tok = lambda *r, u="dev": identity.issue("coder", s, hub, list(r), identity.user_token(u))
    identity.grant_user("role:employee", hub, ["jira.read", "jira.write"], "sec")
    ok = identity.authorise(tok("jira.read", "release.deploy"), "jira.read", hub, "dev")
    assert (ok["user"], ok["agent"], ok["chain"]) == ("dev", "coder", ["coder"])
    refused("用户 dev 没有权限", identity.authorise, tok("jira.read", "release.deploy"), "release.deploy", hub)
    refused("Agent coder 没有权限", identity.authorise, tok("jira.read"), "jira.write", hub)
    refused("用户 biz 没有权限", identity.authorise, tok("jira.read", u="biz"), "jira.read", hub)
    refused("不是同一个人", identity.authorise, tok("jira.read"), "jira.read", hub, "biz")
    refused("没有 Agent 令牌", identity.authorise, None, "jira.read", hub)
    refused("无效", identity.authorise, identity.user_token("dev"), "jira.read", hub)
    identity.grant_user("role:employee", hub, ["jira.read"], "sec", remove=True)
    refused("用户 dev 没有权限", identity.authorise, tok("jira.read"), "jira.read", hub)


def test_a_resource_can_bring_its_own_role_table(staff):
    s = make("coder", {"adss-mcp-hub": ["jira.read"]})
    t = identity.issue("coder", s, "adss-mcp-hub", ["jira.read"], identity.user_token("dev"))
    assert identity.authorise(t, "jira.read", "adss-mcp-hub", user_rights=lambda p: ["jira.read"] if p["role"] == "employee" else [])
    for have in ([], None, "jira.read.all"):  # a text would match a part of a name
        refused("没有权限", identity.authorise, t, "jira.read", "adss-mcp-hub", user_rights=lambda p, h=have: h)


def test_a_service_token_has_no_person_to_allow_it(staff):
    s = make("job", {CRM: ["order:read"]}, "service")
    refused("不代表任何用户", identity.authorise, identity.issue("job", s, CRM, ["order:read"]), "order:read", CRM, user_rights=lambda p: ["order:read"])


def test_who_may_grant_to_people(staff):
    for who, by in (("dev", "biz"), ("sec", "sec"), ("role:security", "sec"), ("role:boss", "sec"), ("nobody", "sec")):
        with pytest.raises(ValueError):
            identity.grant_user(who, CRM, ["order:read"], by)
    refused("通配", identity.grant_user, "dev", CRM, ["order:*"], "sec")


def test_the_calling_agent_stays_in_the_chain_of_a_gateway(abc):
    s, _, get = abc
    hub = "adss-mcp-hub"
    gw = make("mcp-hub", {CRM: ["order:read"]})
    coder = make("coder", {hub: ["crm.read"]})
    via = identity.issue("coder", coder, hub, ["crm.read"], identity.user_token("biz"))
    login = identity.user_token("biz", audience=hub)
    down = identity.issue("mcp-hub", gw, CRM, ["order:read"], login, subject_audience=hub, via=via)
    assert identity.check(down, CRM)["act"] == {"sub": "mcp-hub", "act": {"sub": "coder", "epoch": 0}}
    refused("同一个人", identity.issue, "mcp-hub", gw, CRM, ["order:read"], identity.user_token("dev", audience=hub), subject_audience=hub, via=via)
    refused("无效", identity.issue, "mcp-hub", gw, CRM, ["order:read"], login, subject_audience=hub, via=login[:-4] + "AAAA")
    identity.revoke_agent("coder", "x")
    refused("停用", identity.check, down, CRM)


# ---------- the risk summary ----------

def alert(agent, rule="RULE-A", severity="medium", n=1, state="open", component="gate"):
    for i in range(n):
        e = {"time": now_iso(), "event": "x", "agent": agent, "component": component}
        a = siem.as_alert({"id": rule, "title": "t", "severity": severity}, f"{agent}{i}", [e], time.time())
        with db(siem.SCHEMA) as c:
            c.execute("INSERT INTO alerts VALUES(?,?,?,?,?,?,?,?,?,?,?,'')", (a["id"], rule, "t", severity, a["grp"], a["first"], a["last"], 1, json.dumps([e]), "", state))
    return a["id"]


def one(agent):
    return agentrisk.report(agent)["agents"][0]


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
    siem.close(aid, "sec", "测试", verdict="benign")
    assert one("q")["runtime"] == []
    siem.close(aid, "sec", "确认", verdict="malicious")
    assert one("q")["level"] == "high" and "人工确认" in one("q")["runtime"][0]["text"]
    with db() as c:
        c.execute("UPDATE alert_verdicts SET at=at-?", (31 * 86400,))
    assert one("q")["level"] == "low"
    alert("q", rule="RULE-C", severity="critical", state="handled")
    assert one("q")["level"] == "low" and "还没有结论" in one("q")["runtime"][0]["text"]


def test_alerts_go_to_the_right_agent_and_none_is_lost(staff):
    make("hub", {CRM: ["order:read"]}), make("hub:x", {CRM: ["order:read"]}), make("hubby", {CRM: ["order:read"]})
    alert("hub:ann", severity="high"), alert("hub:x", rule="RULE-D"), alert("ghost\x1b[2J", rule="RULE-E", component="external")
    r = agentrisk.report()
    got = {x["agent"]: [y["rule"] for y in x["runtime"]] for x in r["agents"]}
    assert got == {"hub": ["RULE-A"], "hub:x": ["RULE-D"], "hubby": []} and r["unregistered"] == ["ghost\x1b[2J"]
    assert r["agents"][0]["agent"] == "hub"  # the worst first


def test_the_report_changes_nothing_and_says_what_it_does_not_know(staff, person):
    s = make("q", {CRM: ["order:write"]}, "service")
    alert("q", severity="critical"), alert("ghost\x1b[2J", rule="RULE-E")
    before = len(Audit().read())
    code, out = person("id", "risk")
    assert code == 0 and "[高] q" in out and "能修改数据" in out and "没有登记身份" in out and "\x1b" not in out and "不代表安全" in out
    assert len(Audit().read()) == before and identity.issue("q", s, CRM, ["order:write"])  # high, and still working
    assert json.loads(person("id", "risk", "q", "--json")[1])["agents"][0]["level"] == "high"
    assert person("id", "risk", "nobody")[0] == 3


def test_exposure_reads_the_card_and_the_owner(staff):
    make("q", {CRM: ["order:read"]}, policy_gateway=False, max_operation_level="R2", reads_t4=True)
    aid = assets.get("q")["id"]
    assert any("AGT-07" in x["text"] and x["level"] == "high" for x in one("q")["exposure"])
    assets.accept_risk(aid, "AGT-07", "x", "只读", "sec", 30)
    assert any("风险已接受" in x["text"] and x["level"] == "low" for x in one("q")["exposure"])
    people.deactivate("dev")
    assert any("负责人已离开" in x["text"] for x in one("q")["exposure"])
    assets.set_state(aid, "retired", "sec")
    assert any("retired" in x["text"] for x in one("q")["exposure"])
    with db() as c:
        c.execute("DELETE FROM assets")
    assert any("没有" in x["text"] for x in one("q")["exposure"])


def test_with_real_detection_rules(staff):
    make("q", {CRM: ["order:read"]})
    emit("sandbox_run", "sandbox", agent="q", canaries=["ssh"])
    assert siem.run() and one("q")["level"] == "high"

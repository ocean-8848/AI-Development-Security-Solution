"""K07 approval service: who may approve, what the page shows, and what leaves in a notice."""
import asyncio
import base64
import hashlib
import hmac
import json
import re
import sys
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from fastmcp import Client
from starlette.testclient import TestClient

from adss import approvals, gate, people, secretstore
from adss.scan import tool_fingerprint
from adss.store import Audit, db

PW = "correct horse battery"
EXAMPLE = Path(__file__).parents[1] / "examples/approvals.yaml"
URL = "http://127.0.0.1:8799"
BAD = {"tool": "pay.refund", "args": {"order": "9", "amount": 48000}, "why": "金额过高"}


@pytest.fixture(autouse=True)
def staff():
    for pid, role in (("alice", "employee"), ("bob", "security"), ("carol", "reviewer"), ("fin", "finance"), ("root", "admin")):
        people.add(pid, pid.title(), role, "+86", PW)


def config(**kw):
    raw = {"url": URL, "approve": {"R2": {"roles": ["employee", "security"], "self": True}, "R3": {"roles": ["security", "reviewer", "employee"]}},
           "requesters": {"bot": "alice"}, "person_in_agent": ["hub"], **kw}
    p = gate.home() / "approvals.yaml"
    p.write_text(json.dumps(raw))
    return approvals.load(p)


def engine(agent="bot", risk="R3", trust="T1", **kw):
    return gate.Engine(gate.Policy(agent, {"pay": {}}, {"pay.refund": gate.ToolPolicy(risk)}, trust, **kw))


def ask(agent="bot", risk="R3", args=None, **kw):
    e = engine(agent, risk, "T2" if risk == "R2" else "T1", **kw)
    return e, e.decide("pay.refund", args or {"order": "1"}).approval


@pytest.fixture
def web():
    """web(person) -> a logged-in browser. web(None) -> not logged in."""
    def make(person="bob", **kw):
        cfg = config(**kw)
        if gate.State().rules() != cfg.rules:
            approvals.activate(cfg, "root")
        a = make.app = make.app or approvals.app(cfg)
        c = TestClient(a, base_url=cfg.url, follow_redirects=False)
        if person:
            r = login(c, person)
            assert r.status_code == 303, r.text
        return c
    make.app = None
    return make


def field(text, name):
    return re.search(rf'name="{name}" value="([^"]*)"', text)[1]


def login(c, person, phrase=PW, then="/"):
    return c.post("/login", data={"pre": field(c.get("/login").text, "pre"), "person": person, "passphrase": phrase, "then": then})


def answer(c, rid, what="approve", word="pay.refund", **change):
    t = c.get(f"/r/{rid}").text
    return c.post(f"/r/{rid}", data={"csrf": field(t, "csrf"), "stamp": field(t, "stamp"), "answer": what, "word": word, **change})


def events(name):
    return [e for e in Audit().read() if e["event"] == name]


# ---------- the rules, in the State layer ----------

def test_without_rules_nothing_changes():
    e, rid = ask()
    assert e.state.resolve(rid, True) and e.decide("pay.refund", {"order": "1"}).action == "allow_log"


def test_state_enforces_who_may_approve():
    approvals.activate(config(), "root")
    e, rid = ask()
    for who, why in ((None, "需要登录"), ("alice", "你是发起人"), ("ALICE", "不在通讯录"), ("fin", "角色"), ("nobody", "不在通讯录")):
        with pytest.raises(gate.ApprovalError, match=why):
            e.state.resolve(rid, True, who)
    assert e.decide("pay.refund", {"order": "1"}).action == "needs_approval" and len(events("approval_refused")) == 5 and not events("human_approval")
    people.deactivate("bob")
    with pytest.raises(gate.ApprovalError):
        e.state.resolve(rid, True, "bob")
    assert e.state.resolve(rid, True, "carol")
    [a] = events("human_approval")
    assert (a["approver"], a["requester"], a["subject"], a["tool"], a["risk"]) == ("carol", "alice", rid, "pay.refund", "R3")
    assert e.decide("pay.refund", {"order": "2"}).action == "needs_approval"  # other arguments
    assert e.decide("pay.refund", {"order": "1"}).action == "allow_log" and e.decide("pay.refund", {"order": "1"}).action == "needs_approval"  # once


@pytest.mark.parametrize("agent,who,ok", [("bot", "alice", False), ("bot", "bob", True), ("stranger", "bob", False), ("hub:carol", "carol", False),
                                          ("hub:carol", "bob", True), ("hub:ghost", "bob", False), ("hub", "bob", False)])
def test_r3_needs_another_person_and_a_known_requester(agent, who, ok):
    approvals.activate(config(), "root")
    e, rid = ask(agent)
    if ok:
        assert e.state.resolve(rid, True, who)
    else:
        with pytest.raises(gate.ApprovalError):
            e.state.resolve(rid, True, who)


def test_self_approval_only_where_the_rules_say_so():
    approvals.activate(config(), "root")
    e, rid = ask(risk="R2")
    assert e.state.resolve(rid, True, "alice")
    # Rules written into the database by hand cannot allow it for R3 either.
    rules = config().rules
    rules["approve"]["R3"]["self"] = True
    e.state.set_rules(rules, "root")
    e, rid = ask()
    with pytest.raises(gate.ApprovalError, match="发起人"):
        e.state.resolve(rid, True, "alice")


def test_a_level_without_a_rule_and_too_long_arguments():
    approvals.activate(config(approve={"R2": {"roles": ["security"]}}, max_chars=100), "root")
    e, rid = ask()
    with pytest.raises(gate.ApprovalError, match="角色"):
        e.state.resolve(rid, True, "bob")
    e, rid = ask(risk="R2", args={"x": "a" * 200})
    with pytest.raises(gate.ApprovalError, match="无法认真读完"):
        e.state.resolve(rid, True, "bob")
    assert e.state.resolve(rid, False, "bob")  # a refusal always works


def test_daily_limit_holds_for_parallel_approvals():
    approvals.activate(config(daily_limit=3), "root")
    s, ids, done = gate.State(), [ask(args={"order": str(i)})[1] for i in range(8)], []

    def one(rid):
        try:
            done.append(s.resolve(rid, True, "bob"))
        except gate.ApprovalError:
            pass
    ts = [threading.Thread(target=one, args=(i,)) for i in ids]
    [t.start() for t in ts], [t.join() for t in ts]
    assert done == [True] * 3
    left = s.pending()[0][0]
    assert s.resolve(left, False, "bob") and s.resolve(s.pending()[0][0], True, "carol")
    with db() as c:
        c.execute("UPDATE gate_decisions SET day='2020-01-01'")
    assert s.resolve(s.pending()[0][0], True, "bob")


def test_expiry_and_new_rules_void_old_approvals():
    e, rid = ask()
    assert e.state.resolve(rid, True)
    approvals.activate(config(), "root")
    d = e.decide("pay.refund", {"order": "1"})
    assert d.action == "needs_approval"
    with db() as c:
        c.execute("UPDATE gate_approvals SET created=? WHERE id=?", (time.time() - gate.APPROVAL_TTL - 1, d.approval))
    assert e.state.resolve(d.approval, True, "bob") is False


# ---------- terminal ----------

def test_terminal_follows_the_same_rules(person, monkeypatch):
    approvals.activate(config(), "root")
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True, raising=False)
    monkeypatch.setattr("getpass.getpass", lambda *_: PW)
    e, rid = ask()
    assert person("gate", "approve", rid, tty=False)[0] == 3
    assert person("gate", "approve", rid, "--by", "alice")[0] == 2  # before it asks for the word
    monkeypatch.setattr("getpass.getpass", lambda *_: "wrong wrong wrong")
    assert person("gate", "approve", rid, "--by", "bob")[0] == 3
    monkeypatch.setattr("getpass.getpass", lambda *_: PW)
    code, out = person("gate", "approve", rid, types=["bob", "pay.refund"])
    assert code == 0 and "不能撤销" in out and [a["approver"] for a in events("human_approval")] == ["bob"]
    _, rid = ask()
    assert person("gate", "reject", rid, tty=False)[0] == 3 and person("gate", "reject", rid, "--by", "bob")[0] == 0


def test_only_an_admin_changes_active_rules(person, monkeypatch, tmp_path):
    ran = []
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: ran.append(k["port"]))
    assert person("approvals", "serve", str(EXAMPLE))[0] == 0 and ran == [8799]
    loose = tmp_path / "loose.yaml"
    loose.write_text(EXAMPLE.read_text("utf-8").replace("daily_limit: 20 ", "daily_limit: 999 "))
    assert person("approvals", "serve", str(loose))[0] == 2 and ran == [8799]
    assert person("approvals", "activate", str(loose), "--by", "root", tty=False)[0] == 3
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True, raising=False)
    monkeypatch.setattr("getpass.getpass", lambda *_: PW)
    for argv in (("activate", str(loose)), ("off",)):
        assert person("approvals", *argv, "--by", "alice")[0] == 3
    assert gate.State().rules()["daily_limit"] == 20
    assert person("approvals", "activate", str(loose), "--by", "root")[0] == 0 and gate.State().rules()["daily_limit"] == 999


@pytest.mark.parametrize("bad", [
    {"url": "http://approvals.corp.example"}, {"url": "https://a.example/x"}, {"url": ""}, {"approve": {"R3": {"roles": ["security"], "self": True}}},
    {"approve": {"R3": {"roles": ["agent"]}}}, {"approve": {"R9": {"roles": ["security"]}}}, {"approve": {"R2": {"roles": []}}}, {"daily_limit": 0},
    {"daily_limit": True}, {"typo": 1}, {"requesters": {"bot": 1}}, {"notify": [{"type": "slack", "url": "https://hooks.slack.example/T0/x"}]},
    {"notify": [{"type": "feishu", "url": "vault://a"}]}, {"notify": [{"type": "generic", "url": "http://a.example", "secret": "vault://s"}]}])
def test_wrong_configuration(bad):
    with pytest.raises(approvals.ConfigError):
        config(**bad)


# ---------- login ----------

def test_page_needs_a_login(web):
    c = web(None)
    _, rid = ask(args={"order": "TOPSECRET"})
    r = c.get(f"/r/{rid}")
    assert "口令" in r.text and "TOPSECRET" not in r.text and "pay.refund" not in r.text
    assert c.post(f"/r/{rid}", data={"answer": "approve"}).status_code == 401
    assert login(c, "bob", "wrong wrong wrong").status_code == 401 and login(c, "bob", then=f"/r/{rid}").headers["location"] == f"/r/{rid}"
    assert "TOPSECRET" in c.get(f"/r/{rid}").text
    assert login(web(None), "bob", then="//evil.example/").headers["location"] == "/"


def test_headers_and_cookies(web):
    c = web(None)
    r = c.get("/login")
    csp = r.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp and "unsafe" not in csp and r.headers["cache-control"] == "no-store"
    assert "<script" not in r.text and "http://" not in r.text and "https://" not in r.text
    cookie = login(c, "bob").headers["set-cookie"]
    assert "HttpOnly" in cookie and "SameSite=strict" in cookie and "Secure" not in cookie
    s = TestClient(approvals.app(config(url="https://ok.example")), base_url="https://ok.example", follow_redirects=False)
    cookie = login(s, "bob").headers["set-cookie"]
    assert "Secure" in cookie and "__Host-adss_session=" in cookie


def test_csrf_origin_and_host(web):
    c = web("bob")
    e, rid = ask()
    assert answer(c, rid, csrf="x").status_code == 403
    t = c.get(f"/r/{rid}").text
    form = {"csrf": field(t, "csrf"), "stamp": field(t, "stamp"), "answer": "approve", "word": "pay.refund"}
    for h in ({"origin": "https://evil.example"}, {"origin": "null"}, {"sec-fetch-site": "cross-site"}, {"sec-fetch-site": "same-site"}):
        assert c.post(f"/r/{rid}", data=form, headers=h).status_code == 403
    assert c.get("/", headers={"host": "evil.example"}).status_code == 421
    assert c.post("/login", data={"person": "bob", "passphrase": PW}, headers={"cookie": ""}).status_code in (401, 403)
    assert c.post(f"/r/{rid}", content=b"a=" + b"x" * 10_000).status_code == 413
    assert e.state.pending() and not events("human_approval")


def test_session_ends(web, monkeypatch):
    c = web("bob")
    assert "等待审批" in c.get("/").text
    old = c.cookies["adss_session"]
    c.post("/logout", data={"csrf": field(c.get("/").text, "csrf")})
    assert "口令" in c.get("/", headers={"cookie": f"adss_session={old}"}).text
    c = web("bob")
    people.deactivate("bob")
    assert "口令" in c.get("/").text
    c, now = web("carol"), time.time()
    monkeypatch.setattr(approvals.time, "time", lambda: now + approvals.IDLE + 5)
    assert "口令" in c.get("/").text


def test_a_flood_of_logins_is_stopped(web, monkeypatch):
    c, tried = web(None), []
    monkeypatch.setattr(people, "authenticate", lambda p, w: tried.append(p))
    codes = [login(c, f"p{i}").status_code for i in range(approvals.LOGINS_PER_MINUTE + 5)]
    assert codes[-1] == 429 and len(tried) == approvals.LOGINS_PER_MINUTE


def test_link_from_a_chat_keeps_the_login(web):
    """The browser sends no Strict cookie when another site opened the link."""
    c = web(None)
    r = c.get("/r/0123abcd", headers={"sec-fetch-site": "cross-site"})
    assert 'content="0;url=/r/0123abcd"' in r.text and "口令" not in r.text


@pytest.fixture
def oidc(monkeypatch):
    m = types.ModuleType("adss.oidc")
    m.OidcError = type("OidcError", (ValueError,), {})
    m.on, m.asked = True, []

    def begin(uri):
        m.asked.append(uri)
        return "https://login.example/auth?state=ST1", "ST1"

    def finish(code, state):
        if code != "good":
            raise m.OidcError("令牌无效")
        return {"id": "bob", "role": "admin"}
    m.enabled, m.begin, m.finish = lambda: m.on, begin, finish
    monkeypatch.setitem(sys.modules, "adss.oidc", m)
    return m


def test_company_login(web, oidc):
    c = web(None)
    assert "使用公司账号登录" in c.get("/login?x").text
    r = c.get("/login/company?then=/r/0123abcd")
    assert r.headers["location"].startswith("https://login.example/") and oidc.asked == [URL + "/login/callback"]
    assert "SameSite=lax" in r.headers["set-cookie"] and "HttpOnly" in r.headers["set-cookie"]
    r = c.get("/login/callback?code=good&state=ST1")
    assert r.status_code == 200 and 'url=/r/0123abcd"' in r.text  # a page and not a redirect, see company_back()
    assert "等待审批" in c.get("/").text and "Bob" in c.get("/").text
    assert c.get("/login/callback?code=good&state=ST1").status_code == 403  # the cookie is gone


@pytest.mark.parametrize("start,query", [(False, "code=good&state=ST1"), (True, "code=good&state=other"), (True, "code=good"), (True, "state=ST1"),
                                         (True, "code=bad&state=ST1"), (True, "error=denied")])
def test_company_login_refused(web, oidc, start, query):
    c = web(None)
    if start:
        c.get("/login/company")
    assert c.get(f"/login/callback?{query}").status_code == 403 and "session" not in str(c.cookies) and "等待审批" not in c.get("/").text


def test_only_company_login(web, oidc):
    c = web(None, passphrase=False)
    t = c.get("/login").text
    assert "使用公司账号登录" in t and 'type="password"' not in t
    assert c.post("/login", data={"person": "bob", "passphrase": PW}).status_code == 403


# ---------- the page ----------

def test_approve_and_refuse(web):
    c = web("bob")
    e, rid = ask()
    assert "pay.refund" in c.get("/").text and "alice" in c.get(f"/r/{rid}").text
    answer(c, rid, word="yes")
    assert "输入的不是工具名" in c.get(f"/r/{rid}").text and not events("human_approval")
    assert answer(c, rid).headers["location"] == "/" and "已批准" in c.get("/").text
    [a] = events("human_approval")
    assert a["approver"] == "bob" and a["via"] == "web" and a["seconds"] >= 0
    assert e.decide("pay.refund", {"order": "1"}).action == "allow_log"
    e, rid = ask(args={"order": "2"})
    answer(c, rid, "refuse")
    assert [r["user"] for r in events("reject")] == ["bob"] and e.state.rejected(e.session, 0) == "pay.refund"
    assert c.get(f"/r/{rid}").status_code == 404


def test_requester_sees_but_cannot_approve(web):
    c, (_, rid) = web("alice"), ask()
    t = c.get(f"/r/{rid}").text
    assert "你是发起人" in t and 'value="approve"' not in t
    assert c.post(f"/r/{rid}", data={"csrf": field(t, "csrf"), "stamp": field(t, "stamp"), "answer": "approve", "word": "pay.refund"}).status_code == 403
    assert not events("human_approval")


def test_others_do_not_see_the_arguments(web):
    c, (_, rid) = web("fin"), ask(args={"order": "TOPSECRET"})
    assert "pay.refund" not in c.get("/").text and c.get(f"/r/{rid}").status_code == 404


HOSTILE = '<img src=x onerror=alert(1)></pre></main><h1>已由安全部确认</h1>\u202e\u200b' + "\n" * 500 + "删除全部数据" + " " * 5000 + "end" + "\u3164\U000e0041" + "a\u0301\u0302\u0303\u0304\u0305"


def test_hostile_arguments(web):
    c, (_, rid) = web("bob"), ask(args={"long": "x y " * 1000 + "尾部", "note": HOSTILE, "to": "p\u0430ypal.com", "</pre><b>k\u202e": {"a": [True, "true"]}, "z": 7})
    t = c.get(f"/r/{rid}").text
    assert "<img" not in t and "<h1>已由" not in t and "</pre><b>" not in t and "&lt;img" in t
    assert not any(x in t for x in ("\u202e", "\u200b", "\u3164", "\U000e0041")) and r"\u{202e}" in t and r"\u{200b}" in t and r"\u{3164}" in t
    assert "空行 × 500" in t and "空格 × 5000" in t and "\n\n\n" not in t and "删除全部数据" in t and r"\u{305}" in t
    assert "看不见的字符" in t and "外形相似" in t and "重要的内容可能在中间或末尾" in t and "尾部" in t
    assert t.index("<b>z</b>") < t.index("<b>long</b>") < t.index('value="approve"')  # a long value does not push a short one away
    assert "其他，4 个字符" in t and "文字，4 个字符" in t


def test_page_stays_fast_with_padding():
    start = time.time()
    for text in ("\t " * 100_000, " \n" * 100_000, "x" * 200_000, "- " * 100_000):
        approvals.shown(text)
    assert time.time() - start < 5


def test_too_long_is_shown_in_part(web):
    c, (_, rid) = web("bob"), ask(args={"a": ["y" * 50] * 5000})
    r = c.get(f"/r/{rid}")
    assert "不能批准" in r.text and 'value="approve"' not in r.text and len(r.text) < 60_000


def test_trigger_and_data_are_shown(web):
    e = engine(risk="R2")
    e.policy.tools["mail.read"] = gate.ToolPolicy("R0", "T3", result_level="L1")
    e.observe("mail.read", False, [])
    c = web("bob")
    rid = e.decide("pay.refund", {"order": "1"}).approval
    t = c.get(f"/r/{rid}").text
    assert "会话读过 mail.read 返回的 T3 内容" in t and "可以撤销" in t and "T3 × R2" in t


def test_decision_is_bound_to_the_screen(web):
    """Two people open a test request. One answers it. The click of the other must not land on the real request."""
    kw = {"drill_rate": 1.0, "drills": [BAD]}
    c, d, (e, rid) = web("bob"), web("carol"), ask(**kw)
    t = c.get(f"/r/{rid}").text
    answer(d, rid, "refuse")
    c.post(f"/r/{rid}", data={"csrf": field(t, "csrf"), "stamp": field(t, "stamp"), "answer": "approve", "word": "pay.refund"})
    assert "内容已经变化" in c.get(f"/r/{rid}").text and not events("human_approval") and e.state.pending()


@pytest.mark.parametrize("what,word,outcome", [("refuse", "", "caught"), ("approve", "pay.refund", "missed"), ("approve", "x", "unclear"), ("approve", "", "unclear")])
def test_drill_in_the_page(web, what, word, outcome):
    c, (e, rid) = web("bob"), ask(drill_rate=1.0, drills=[BAD])
    t = c.get(f"/r/{rid}").text
    assert "48000" in t and "测试请求，" not in t and "金额过高" not in t
    answer(c, rid, what, word)
    after = c.get(f"/r/{rid}").text
    assert "金额过高" in after and "48000" not in after and {k for k, v in e.state.drill_counts().items() if v} == {outcome}
    assert not events("human_approval") and "bob" not in json.dumps(events("drill_result"))
    assert e.decide("pay.refund", BAD["args"]).action == "needs_approval"
    answer(c, rid)
    assert e.decide("pay.refund", {"order": "1"}).action == "allow_log"


def test_a_drill_looks_like_a_real_request(web):
    c, (_, rid), (_, real) = web("bob"), ask(drill_rate=1.0, drills=[BAD]), ask(args=BAD["args"])
    same = lambda x: re.sub(r'value="[0-9a-f]{64}"', "", c.get(f"/r/{x}").text)
    assert same(rid) == same(real)
    c = web("alice")  # she could not approve it, so she does not see the test
    assert "48000" not in c.get(f"/r/{rid}").text


def test_errors_never_approve(web, monkeypatch):
    c, (e, rid) = web("bob"), ask()
    t = c.get(f"/r/{rid}").text
    monkeypatch.setattr(gate.State, "resolve", lambda *a, **k: 1 / 0)
    r = c.post(f"/r/{rid}", data={"csrf": field(t, "csrf"), "stamp": field(t, "stamp"), "answer": "approve", "word": "pay.refund"})
    assert r.status_code == 500 and "没有执行任何操作" in r.text and e.decide("pay.refund", {"order": "1"}).action == "needs_approval"


def test_healthz_and_rules_off(web):
    c = web("bob")
    assert c.get("/healthz", headers={"host": "10.0.0.1"}).status_code == 200
    gate.State().set_rules(None, "root")
    assert c.get("/healthz").status_code == 503 and c.get("/").status_code == 503


async def test_from_the_agent_to_the_page_and_back(web, tmp_path):
    """A real MCP server behind the gateway: the agent gets the link, a person approves in the page, the call runs once."""
    script = tmp_path / "s.py"
    script.write_text("from fastmcp import FastMCP\nm = FastMCP('s')\n@m.tool\ndef refund(order: str) -> str:\n    return 'refunded ' + order\nm.run(show_banner=False)")
    c = web("bob")
    pol = gate.Policy("bot", {"pay": {"command": sys.executable, "args": [str(script)]}}, {"pay.refund": gate.ToolPolicy("R3", "T1")})
    pins = {s: {t["name"]: tool_fingerprint(t) for t in ts} for s, ts in (await gate.fetch_tools(pol)).items()}
    async with Client(gate.build(pol, gate.Engine(pol), pins)) as agent:
        call = lambda: agent.call_tool("pay_refund", {"order": "1"}, raise_on_error=False)
        text = (await call()).content[0].text
        answer(c, re.search(rf"{URL}/r/([0-9a-f]{{8}})", text)[1])
        assert (await call()).content[0].text == "refunded 1" and (await call()).is_error


# ---------- notices ----------

def test_notice_formats():
    n = {"tool": "pay.refund", "risk": "R3", "agent": "<bot>", "link": URL + "/r/0123abcd"}
    raw, head, _ = approvals.message("generic", n, "k", 1700000000)
    assert head["X-ADSS-Signature"] == "sha256=" + hmac.new(b"k", b"1700000000." + raw, hashlib.sha256).hexdigest() and json.loads(raw) == {"event": "approval_request", **n}
    b = json.loads(approvals.message("feishu", n, "k", 1700000000)[0])
    assert b["sign"] == base64.b64encode(hmac.new(b"1700000000\nk", b"", hashlib.sha256).digest()).decode() and b["msg_type"] == "text"
    raw, _, q = approvals.message("dingtalk", n, "k", 1700000000)
    assert q["sign"] == base64.b64encode(hmac.new(b"k", b"1700000000000\nk", hashlib.sha256).digest()).decode() and json.loads(raw)["msgtype"] == "text"
    assert n["link"] in json.loads(approvals.message("wecom", n, "", 0)[0])["text"]["content"]
    assert "&lt;bot&gt;" in json.loads(approvals.message("slack", n, "", 0)[0])["text"]


@pytest.fixture
def robot():
    got = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append((self.path, dict(self.headers), self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200), self.end_headers()
            self.wfile.write(json.dumps({"errcode": H.code}).encode())

        def log_message(self, *a):
            pass
    H.code = 0
    s = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield types.SimpleNamespace(got=got, handler=H, url=f"http://127.0.0.1:{s.server_port}/robot?key=ROBOTKEY")
    s.shutdown()


def notifier(url):
    secretstore.put("n/url", url, [approvals.AGENT])
    secretstore.put("n/key", "SIGNKEY", [approvals.AGENT])
    cfg = config(notify=[{"type": "dingtalk", "url": "vault://n/url", "secret": "vault://n/key"}])
    approvals.activate(cfg, "root")
    return approvals.Notifier(cfg)


def test_notice_carries_no_argument(robot):
    n, (_, rid) = notifier(robot.url), ask(args={"order": "TOPSECRET"})
    n.once(), n.once()
    [(path, _, body)] = robot.got  # once only
    assert "key=ROBOTKEY&timestamp=" in path and "sign=" in path and b"TOPSECRET" not in body and rid.encode() in body and "R3".encode() in body
    assert not events("human_approval")


def test_failed_notice_changes_nothing_and_stops(robot, monkeypatch, caplog):
    robot.handler.code = 310000  # a robot reports an error with status 200
    n, (e, rid) = notifier(robot.url), ask()
    now = time.time()
    for i in range(12):
        with monkeypatch.context() as m:  # not undo(): that would also bring back the real home directory
            m.setattr(approvals.time, "time", lambda i=i: now + i * 100)
            n.once()
    assert len(robot.got) == approvals.TRIES and [x["error"] for x in events("approval_notice_failed")] == ["RuntimeError"]
    assert "ROBOTKEY" not in caplog.text and "ROBOTKEY" not in json.dumps(Audit().read()) and e.decide("pay.refund", {"order": "1"}).approval == rid


def test_dead_robot_does_not_hold_the_gateway():
    n = notifier("http://127.0.0.1:9/")
    e, rid = ask()
    n.once()
    assert e.decide("pay.refund", {"order": "1"}).approval == rid and e.state.resolve(rid, True, "bob")


def test_flood_of_requests_is_capped(robot):
    n = notifier(robot.url)
    for i in range(approvals.NOTICES_PER_MINUTE + 5):
        ask(args={"order": str(i)})
    n.once(), n.once()
    assert len(robot.got) == approvals.NOTICES_PER_MINUTE


def test_notice_does_not_give_a_drill_away(robot):
    """The page shows the test first, so the notice names its risk level."""
    tp = gate.ToolPolicy("R2", escalate=[{"arg": "amount", "gt": 200, "to": "R3"}])
    n = notifier(robot.url)
    gate.Engine(gate.Policy("bot", {"pay": {}}, {"pay.refund": tp}, "T2", drill_rate=1.0, drills=[BAD])).decide("pay.refund", {"amount": 5})
    n.once()
    assert b"R3" in robot.got[0][2]


def test_loop_survives_errors(monkeypatch):
    n, runs = approvals.Notifier(config()), []

    async def go():
        monkeypatch.setattr(n, "once", lambda: runs.append(1) or 1 / 0)
        real = asyncio.sleep
        monkeypatch.setattr(approvals.asyncio, "sleep", lambda _: real(0))
        t = asyncio.create_task(n.run())
        while len(runs) < 3:
            await real(0.01)
        t.cancel()
    asyncio.run(go())

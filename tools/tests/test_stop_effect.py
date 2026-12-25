"""AGT-23, DET-16: a command that was issued is not an effect that was confirmed. IAM-01: an approval that ended also ends its identity."""
import asyncio
import base64
import json
import os
import subprocess
import sys
from datetime import timedelta

import pytest
from test_data import gw  # noqa: F401 - fixture
from test_governance import CARD

from ai_asset_registry import asset_intake
from credential_management import credential_vault
from execution_isolation import network_egress
from incident_response import containment, event_detection
from inspection_runtime.state_store import Audit, db, emit, today
from model_gateway import model_routing
from nonhuman_identity import agent_identities
from reviewer_directory import reviewers
from security_policies import tool_call_policy
from tool_gateway import call_gateway
from replacing import replace_everywhere


@pytest.fixture
def staff():
    for p, r in (("sec", "security"), ("biz", "business"), ("own", "business"), ("ann", "employee")):
        reviewers.add(p, p, r, f"010-{p}", "correct horse battery")


def bot(name="bot"):
    aid = asset_intake.add({**CARD, "name": name, "type": "agent", "owners": {"business": "own", "technical": "ann"}})
    assert asset_intake.approve(aid, "sec") == "approved"
    return aid, agent_identities.create(name, aid, "ann", {"crm": ["read"]}, mode="service")


events = lambda name: [e for e in Audit().read() if e["event"] == name]
step = lambda case, do: next(s for s in containment.show(case)["steps"] if json.loads(s["step"]).get("do") == do)


# ---------- the stop command and its effect ----------

def test_a_stop_is_confirmed_only_after_the_last_running_call_ended():
    s = call_gateway.State()
    a, b = s.begin("bot", "工具调用"), s.begin("bot", "出站连接")
    s.begin("other", "工具调用")
    s.kill("bot", "演练")
    e = s.stop_effect("bot")
    assert e["issued"] and e["verified"] is None and len(e["left"]) == 2 and call_gateway.stop_report(e)[0] is False
    s.end(a)
    ok, text = call_gateway.stop_report(s.stop_effect("bot"))
    assert not ok and "待验证" in text and "出站连接" in text, "one instance without a receipt: not confirmed, not on time"
    s.end(b)
    e = s.stop_effect("bot")
    assert e["left"] == [] and e["verified"] >= e["issued"] and call_gateway.stop_report(e)[0]
    s.begin("bot", "工具调用")  # a call that begins after the command reads the switch and is refused; it does not undo the confirmation
    assert s.stop_effect("bot") == e


def test_the_time_is_that_of_the_last_instance_and_too_late_is_said(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(call_gateway.time, "time", lambda: clock[0])
    s = call_gateway.State()
    first, last = s.begin("bot", "出站连接"), s.begin("bot", "出站连接")
    clock[0] += 1
    s.kill("bot", "演练")
    clock[0] += 60
    s.end(first)
    assert s.stop_effect("bot")["verified"] is None
    clock[0] += 420
    s.kill("bot", "再按一次")  # does not restart the clock
    s.end(last)
    ok, text = call_gateway.stop_report(s.stop_effect("bot"))
    assert ok and "480.0 秒" in text and "未达标" in text


def test_a_call_whose_process_is_gone_does_not_block_but_another_host_does():
    s = call_gateway.State()
    code = "from tool_gateway import call_gateway; call_gateway.State().begin('bot', '工具调用')"
    subprocess.run([sys.executable, "-c", code], check=True, env={**os.environ})
    s.kill("bot", "演练")
    assert s.stop_effect("bot")["left"] == []
    s.resume("bot")
    rid = s.begin("bot", "工具调用")
    with db() as c:
        c.execute("UPDATE gate_running SET host='elsewhere', pid=999999 WHERE id=?", (rid,))
    s.kill("bot", "演练")
    assert "elsewhere" in s.stop_effect("bot")["left"][0]


def test_queued_requests_end_with_the_stop_and_do_not_come_back_after_resume():
    p = tool_call_policy.Policy("bot", {"x": {}}, {"x.pay": tool_call_policy.ToolPolicy("R3")}, "T1")
    e = call_gateway.Engine(p)
    rid, waiting = e.decide("x.pay", {"n": 1}).approval, e.decide("x.pay", {"n": 2}).approval
    other = call_gateway.Engine(tool_call_policy.Policy("bot2", {"x": {}}, {"x.pay": tool_call_policy.ToolPolicy("R3")}, "T1")).decide("x.pay", {"n": 1}).approval
    assert e.state.resolve(rid, True) and waiting
    e.state.kill("bot", "演练")
    assert [i for i, _, _ in e.state.pending()] == [other]
    e.state.resume("bot")
    assert e.decide("x.pay", {"n": 1}).action == "needs_approval", "an approval from before the stop must not run"


def test_one_stop_for_the_shared_gateway_covers_every_person():
    s = call_gateway.State()
    rid = s.begin("mcp-hub:ann", "工具调用")
    s.begin("mcp-hub2", "工具调用")
    s.kill("mcp-hub", "演练")
    assert len(s.stop_effect("mcp-hub")["left"]) == 1
    s.end(rid)
    assert s.stop_effect("mcp-hub")["left"] == []
    s.kill("*", "演练")
    assert len(s.stop_effect("*")["left"]) == 1


def test_the_command_says_issued_and_confirmed_apart(person, monkeypatch):
    monkeypatch.setattr(call_gateway, "STOP_WAIT", 0)
    rid = call_gateway.State().begin("bot", "工具调用")
    code, out = person("tool-gateway", "policy", "kill", "bot")
    assert code == 1 and "已下达停止命令" in out and "待验证" in out and "已确认生效" not in out
    call_gateway.State().end(rid)
    code, out = person("tool-gateway", "policy", "stop-status", "bot")
    assert code == 0 and "已确认生效" in out
    assert [e["confirmed"] for e in events("kill_effect")] == [False, True] and len(events("kill")) == 1
    code, out = person("tool-gateway", "policy", "stop-status", "never-stopped")
    assert code == 1 and "没有对它生效的停止命令" in out and len(events("kill_effect")) == 2


async def test_every_proxy_instance_has_to_cut_its_connection(monkeypatch):
    """Two proxies, as two instances. The second one reads the switch later, so the stop is confirmed later."""
    async def echo(r, w):
        while data := await r.read(100):
            w.write(data)
    up = await asyncio.start_server(echo, "127.0.0.1", 0)
    op = up.sockets[0].getsockname()[1]

    async def fake(rule, host, port):
        return "127.0.0.1"
    monkeypatch.setattr(network_egress, "resolve", fake)
    monkeypatch.setattr(network_egress, "KILL_POLL", 0.05)
    slow = asyncio.Event()

    class Slow(network_egress.Proxy):
        def killed(self, agent, fresh=False):
            return False if not slow.is_set() else super().killed(agent, fresh)
    talks = []
    for kind in (network_egress.Proxy, Slow):
        px = kind(network_egress.Config({"bot": network_egress.Rule(["ok.example.com"], [op])}, {"pw": "bot"}))
        r, w = await asyncio.open_connection("127.0.0.1", await px.start())
        w.write(f"CONNECT ok.example.com:{op} HTTP/1.1\r\nProxy-Authorization: Basic ".encode() + base64.b64encode(b"bot:pw") + b"\r\n\r\n")
        await r.readuntil(b"\r\n\r\n")
        talks.append((px, r, w))
    s = call_gateway.State()
    s.kill("bot", "演练")
    assert len(s.stop_effect("bot")["left"]) == 2
    await asyncio.sleep(0.6)
    e = s.stop_effect("bot")
    assert len(e["left"]) == 1 and e["verified"] is None, "the first instance has cut its connection, the second has not"
    slow.set()
    await asyncio.sleep(0.6)
    assert s.stop_effect("bot")["verified"]


def test_a_proxy_that_cannot_register_a_connection_refuses_it(monkeypatch):
    import sqlite3

    def broken(self, *a):
        raise sqlite3.OperationalError("disk")
    monkeypatch.setattr(call_gateway.State, "begin", broken)
    assert network_egress.Proxy._begin("bot") == ""


def test_a_model_call_is_registered_while_it_runs(gw, monkeypatch):  # noqa: F811
    seen, real = [], model_routing._inspect
    monkeypatch.setattr(model_routing, "_inspect", lambda *a: (call_gateway.State().kill("qa", "演练"), seen.append(call_gateway.State().stop_effect("qa")["left"]), real(*a))[2])
    gw()
    assert len(seen) == 1 and "模型调用" in seen[0][0]
    assert call_gateway.State().stop_effect("qa")["left"] == [], "the entry ends with the call"


# ---------- the same in a containment case ----------

def test_a_case_is_contained_only_when_the_effect_is_confirmed(staff, monkeypatch, person):
    monkeypatch.setattr(call_gateway, "STOP_WAIT", 0)
    replace_everywhere(monkeypatch, reviewers, "login", lambda who: reviewers.get(who))
    bot()
    running = call_gateway.State().begin("bot", "工具调用")
    emit("sandbox_run", "sandbox", agent="bot", canaries=["ssh"])
    aid = event_detection.run()[0]["id"]
    code, out = person("incident-response", "containment", "run", aid, "--by", "sec")
    case = containment.listing()[0]["id"]
    assert code == 1 and "尚未确认生效" in out and "待验证：工具调用仍在进行" in out and "止损没有完成" in out
    s = step(case, "kill_agent")
    assert s["status"] == "issued" and s["issued"] and s["verified"] is None and containment.show(case)["contained"] is None
    assert step(case, "revoke_identity")["status"] == "done", "the other commands did not wait"
    assert event_detection.get(aid)["state"] == "waiting"
    with pytest.raises(ValueError, match="安全人员"):
        containment.verify(case, "ann")
    assert containment.verify(case, "sec")["state"] == "partial"
    call_gateway.State().end(running)
    code, out = person("incident-response", "containment", "verify", case, "--by", "sec")
    s = step(case, "kill_agent")
    assert code == 0 and s["status"] == "done" and s["verified"] >= s["issued"] and containment.show(case)["contained"] >= s["verified"]
    assert [e["confirmed"] for e in events("playbook_effect") if e["step"] == "kill_agent"] == [False, False, True]


def test_a_secret_that_was_handed_out_is_not_ended_by_the_vault(staff):
    bot()
    credential_vault.put("crm/key", "value-of-the-key", ["bot"])
    credential_vault.lease("crm/key", "bot")
    case = containment.run("contain-agent", {"agent": "bot"}, "sec")
    s = step(case, "disable_secrets_of")
    assert s["status"] == "issued" and "提供方" in containment.open_effects(s)[0] and containment.show(case)["state"] == "partial"
    assert containment.finish(case, s["n"], "sec", "已在提供方吊销，旧的值返回 401")["state"] == "contained"


def test_every_automatic_step_that_stops_something_has_a_check(staff, monkeypatch):
    used = {s["do"] for b in containment.load().values() for s in b["steps"] if "do" in s and s.get("containment")}
    assert used <= set(containment.CHECKS)
    # An action that changes nothing: each check must notice it
    monkeypatch.setitem(containment.ACTIONS, "revoke_identity", lambda case, agent: ("什么也没做", None))
    bot()
    case = containment.run("contain-agent", {"agent": "bot"}, "sec")
    assert step(case, "revoke_identity")["status"] == "issued" and containment.show(case)["state"] == "partial"


def test_a_check_that_cannot_look_confirms_nothing(staff, monkeypatch):
    def broken(agent, wait=None):
        raise RuntimeError("database")
    monkeypatch.setitem(containment.CHECKS, "kill_agent", broken)
    bot()
    case = containment.run("contain-agent", {"agent": "bot"}, "sec")
    assert step(case, "kill_agent")["status"] == "issued" and "无法核实" in events("playbook_effect")[0]["left"][0]
    assert len(containment.undo(case, "sec")) == 2 and not call_gateway.State().killed("bot"), "a step that was only issued can be undone too"


# ---------- an approval that ended (IAM-01) ----------

def review(aid, days_ago):
    with db() as c:
        c.execute("UPDATE assets SET next_review=? WHERE id=?", ((today() - timedelta(days_ago)).isoformat(), aid))


def test_an_asset_that_is_not_approved_any_more_gets_no_token(staff):
    aid, secret = bot()
    assert agent_identities.issue("bot", secret, "crm", ["read"]) and not events("identity_grace")
    asset_intake.change(aid, by="ann", purpose="换了用途")
    with pytest.raises(agent_identities.IdentityError, match="尚未批准"):
        agent_identities.issue("bot", secret, "crm", ["read"])
    asset_intake.approve(aid, "sec")
    assert agent_identities.issue("bot", secret, "crm", ["read"])
    with db() as c:
        c.execute("DELETE FROM assets")
    with pytest.raises(agent_identities.IdentityError, match="未登记"):
        agent_identities.issue("bot", secret, "crm", ["read"])
    assert [e["reason"] for e in events("token_denied")] == ["not_approved", "unregistered"]


@pytest.mark.parametrize("late", [False, True])
def test_an_exception_that_ended_has_no_grace_even_when_the_review_is_late_too(staff, late):
    aid = asset_intake.add({**CARD, "name": "bot", "type": "agent", "policy_gateway": False, "max_data_level": "L3", "owners": {"business": "own", "technical": "ann"}})
    rid = asset_intake.accept_risk(aid, "AGT-07", "试点", "人工复核", "biz", 30)
    asset_intake.sign_risk(rid, "sec")
    assert asset_intake.approve(aid, "sec") == "approved"
    secret = agent_identities.create("bot", aid, "ann", {"crm": ["read"]}, mode="service")
    assert agent_identities.issue("bot", secret, "crm", ["read"])
    with db() as c:
        c.execute("UPDATE risks SET expires=?", ((today() - timedelta(1)).isoformat(),))
    if late:
        review(aid, 1)
    with pytest.raises(agent_identities.IdentityError, match="例外已失效"):
        agent_identities.issue("bot", secret, "crm", ["read"])
    assert events("token_denied")[-1]["reason"] == "exception_ended" and not events("identity_grace")


def test_a_late_review_has_days_of_grace_with_an_event_and_an_alert_each_time(staff, monkeypatch):
    aid, secret = bot()
    review(aid, 1)
    for _ in range(2):
        assert agent_identities.issue("bot", secret, "crm", ["read"])
    g = events("identity_grace")
    assert len(g) == 2 and g[0]["days_left"] == 6 and g[0]["asset"] == aid
    alert = next(a for a in event_detection.run() if a["rule"] == "UC-24")
    assert event_detection.get(alert["id"])["count"] == 2
    review(aid, 7)
    assert agent_identities.issue("bot", secret, "crm", ["read"]) and events("identity_grace")[-1]["days_left"] == 0
    review(aid, 8)
    with pytest.raises(agent_identities.IdentityError, match="宽限期已过"):
        agent_identities.issue("bot", secret, "crm", ["read"])
    monkeypatch.setenv("ADSS_REVIEW_GRACE_DAYS", "10")
    assert agent_identities.issue("bot", secret, "crm", ["read"])
    monkeypatch.setenv("ADSS_REVIEW_GRACE_DAYS", "0")
    review(aid, 1)
    with pytest.raises(agent_identities.IdentityError, match="复审已到期"):
        agent_identities.issue("bot", secret, "crm", ["read"])
    monkeypatch.setenv("ADSS_REVIEW_GRACE_DAYS", "-1")
    with pytest.raises(agent_identities.IdentityError, match="0 至 90"):
        agent_identities.issue("bot", secret, "crm", ["read"])

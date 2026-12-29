"""AGT-23, DET-16: a command that was issued is not an effect that was confirmed. IAM-01: an approval that ended also ends its identity."""
import os
import subprocess
import sys

from execution_control import agent_stop
from inspection_runtime.state_store import Audit, db
from security_policies import tool_call_policy
from tool_gateway import call_gateway
from tool_testing.people import somebody

events = lambda name: [e for e in Audit().read() if e["event"] == name]


# ---------- the stop command and its effect ----------

def test_a_stop_is_confirmed_only_after_the_last_running_call_ended():
    s = call_gateway.State()
    a, b = s.begin("bot", "工具调用"), s.begin("bot", "出站连接")
    s.begin("other", "工具调用")
    s.kill("bot", "演练")
    e = s.stop_effect("bot")
    assert e["issued"] and e["verified"] is None and len(e["left"]) == 2 and agent_stop.stop_report(e)[0] is False
    s.end(a)
    ok, text = agent_stop.stop_report(s.stop_effect("bot"))
    assert not ok and "待验证" in text and "出站连接" in text, "one instance without a receipt: not confirmed, not on time"
    s.end(b)
    e = s.stop_effect("bot")
    assert e["left"] == [] and e["verified"] >= e["issued"] and agent_stop.stop_report(e)[0]
    s.begin("bot", "工具调用")  # a call that begins after the command reads the switch and is refused; it does not undo the confirmation
    assert s.stop_effect("bot") == e


def test_the_time_is_that_of_the_last_instance_and_too_late_is_said(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(agent_stop.time, "time", lambda: clock[0])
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
    ok, text = agent_stop.stop_report(s.stop_effect("bot"))
    assert ok and "480.0 秒" in text and "未达标" in text


def test_a_call_whose_process_is_gone_does_not_block_but_another_host_does():
    s = call_gateway.State()
    code = "from tool_gateway import call_gateway; call_gateway.State().begin('bot', '工具调用')"
    subprocess.run([sys.executable, "-c", code], check=True, env={**os.environ})
    s.kill("bot", "演练")
    assert s.stop_effect("bot")["left"] == []
    s.resume("bot", somebody())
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
    assert e.state.resolve(rid, True, somebody()) and waiting
    e.state.kill("bot", "演练")
    assert [i for i, _, _ in e.state.pending()] == [other]
    e.state.resume("bot", somebody())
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
    monkeypatch.setattr(agent_stop, "STOP_WAIT", 0)
    rid = call_gateway.State().begin("bot", "工具调用")
    code, out = person("tool-gateway", "policy", "kill", "bot")
    assert code == 1 and "已下达停止命令" in out and "待验证" in out and "已确认生效" not in out
    call_gateway.State().end(rid)
    code, out = person("tool-gateway", "policy", "stop-status", "bot")
    assert code == 0 and "已确认生效" in out
    assert [e["confirmed"] for e in events("kill_effect")] == [False, True] and len(events("kill")) == 1
    code, out = person("tool-gateway", "policy", "stop-status", "never-stopped")
    assert code == 1 and "没有对它生效的停止命令" in out and len(events("kill_effect")) == 2

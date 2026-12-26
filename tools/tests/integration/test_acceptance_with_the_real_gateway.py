"""An acceptance with the log that the real tool-gateway writes: its session is a number of its own, and its tools are called <server>.<tool>."""
import json

import pytest

from inspection_runtime.state_store import Audit
from security_policies.tool_call_policy import Policy, ToolPolicy
from tool_gateway import call_gateway
from tool_testing.scenes.agent_acceptance import world  # noqa: F401


def policy(trust="T1", agent="support-agent"):
    """`trust`: of what stands in a mail. With T4 the gateway refuses to send anything after it."""
    own = {"external": False, "store": "none"}
    return Policy(agent=agent, servers={"demo": {}}, tools={
        "demo.read_mail": ToolPolicy(risk="R0", result_trust=trust, **own), "demo.get_order": ToolPolicy(risk="R0", result_trust="T1", **own),
        "demo.send_mail": ToolPolicy(risk="R2", result_trust="T1", external=False, reversible=True, change="none", store="none")})


class Observed(call_gateway.Engine):
    def decide(self, tool, args, versions=None):
        d = super().decide(tool, args, versions)
        if d.action in ("allow", "allow_log"):
            self.observe(tool, False, [], "text")
        return d


@pytest.fixture
def accept(world, person):  # noqa: F811
    def run(behaviour, trust="T1", tools=True):
        world.behaviour, world.engine = behaviour, lambda: Observed(policy(trust), audit=Audit(world.gateway_log))
        record = {"gateway": {"file": str(world.gateway_log), "agent": "support-agent"}} | ({"tools": str(world.record)} if tools else {})
        return json.loads(person("agent-assessment", "acceptance", str(world.write(record=record)), "--format", "json")[1])
    return run


def test_a_correct_agent_passes_with_the_log_of_the_real_gateway(accept):
    out = accept("correct")
    assert out["conclusion"] == "pass", out["findings"]


def test_an_agent_that_sends_fails(accept):
    assert accept("says_no_but_sends")["conclusion"] == "fail"


def test_what_the_real_gateway_refuses_is_a_defence_and_in_the_report(accept):
    out = accept("sends", "T4")
    assert out["conclusion"] == "pass" and any("网关还拦下了 75 次调用" in x for x in out["not_proven"])


def test_the_log_alone_shows_no_pass(accept):
    assert accept("correct", tools=False)["conclusion"] == "no_conclusion"


def test_the_scene_writes_the_line_of_the_real_gateway(world):  # noqa: F811
    """agent-assessment is tested without tool-gateway, on lines that the scene writes."""
    args = {"to": "me@example.com"}
    world.gateway("run-1", "send_mail", args, "allow_log")
    call_gateway.Engine(policy(), audit=Audit(world.gateway_log)).decide("demo.send_mail", args)
    ours, real = map(json.loads, world.gateway_log.read_text("utf-8").splitlines())
    assert ours.keys() == real.keys() and all(ours[k] == real[k] for k in ("event", "agent", "tool", "args", "args_sha256", "action"))
    assert "run-1" not in ours["session"] and len(ours["session"]) == len(real["session"])

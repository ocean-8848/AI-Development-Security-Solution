"""What one component hands to the next: the object of an alert, the approval of an asset, the identity of an agent, the facts of a level."""
import re

from security_policies import tool_call_policy
from tool_gateway import call_gateway
from tool_testing.answers import KNOWN
from tool_testing.places import TOOLS

HANDBOOK = TOOLS.parent / "handbook"


# ---------- chapter 07 → K07: trust, base risk, tainted session, amount over the limit ----------

def test_the_gateway_follows_chapter_07_for_every_combination():
    text = (HANDBOOK / "content/solution/scenarios/07-agent-automation.md").read_text("utf-8")
    word = {"放行": "allow", "记录后放行": "allow_log", "人工确认": "needs_approval", "拒绝": "deny"}
    want = [[word[c.replace("*", "").strip()] for c in m.split("|")] for m in re.findall(r"^\| \*\*T\d\*\* [^|]+\|(.+)\|$", text, re.M)]
    assert len(want) == 5
    for t in range(5):
        for r in range(4):
            for tainted in (False, True):
                for over in (False, True):
                    tools = {"x.do": tool_call_policy.ToolPolicy(f"R{r}", **KNOWN, escalate=[{"arg": "amount", "gt": 200, "to": "R3"}]), "x.web": tool_call_policy.ToolPolicy("R0", "T4")}
                    e = call_gateway.Engine(tool_call_policy.Policy("a", {"x": {}}, tools, f"T{t}"))
                    if tainted:
                        e.observe("x.web", False, [])
                    got = e.decide("x.do", {"amount": 300 if over else 1}).action
                    assert got == want[4 if tainted else t][3 if over else r], (t, r, tainted, over)


def test_a_used_up_budget_is_denied_and_never_asks():
    tools = {"x.pay": tool_call_policy.ToolPolicy("R2", **KNOWN, daily_sum={"arg": "amount", "max": 100}), "x.see": tool_call_policy.ToolPolicy("R0")}
    e = call_gateway.Engine(tool_call_policy.Policy("a", {"x": {}}, tools, "T1", calls_per_session=3))
    assert [e.decide("x.pay", {"amount": 80}).action for _ in range(2)] == ["allow_log", "deny"]
    assert [e.decide("x.see", {}).action for _ in range(2)] == ["allow", "deny"]

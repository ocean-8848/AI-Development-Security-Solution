"""More guards for the controls that a product page lists under 完全做到的控制. A guard that only sees the whole function disappear misses the loss of a part:
a field that is asked for and not stored, a rule that holds in one of two places. Every test here failed when one such part was taken out."""
import pytest

from security_policies import tool_call_policy
from tool_gateway import call_gateway


# ---------- K07 ----------

@pytest.mark.parametrize("name", ["S.T", "s.T", " s.t", "s.t ", "s.t\u200b", "s.tt", "t", "s", "s.t.x", "", "ｓ.t"])
def test_agt02_only_the_exact_name_is_on_the_list(name):
    e = call_gateway.Engine(tool_call_policy.Policy("bot", {}, {"s.t": tool_call_policy.ToolPolicy("R0", writes=False, external=False, production=False, store=tool_call_policy.NO_STORE)}))
    assert e.decide("s.t", {}).action == "allow"
    d = e.decide(name, {})
    assert d.action == "deny" and d.reasons == ["工具不在白名单中"]

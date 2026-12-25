"""Normal work that a control used to stop. Each case names the test that keeps the attack out: a relaxed rule must fail there, not here."""
import pytest

from security_policies import tool_call_policy
from security_policies.tool_call_policy import PolicyError, ToolPolicy
from tool_testing.answers import KNOWN


# ---------- 6. the same call again (attack: test_approval_is_single_use_and_bound_to_arguments, test_an_approval_ends_when_something_that_it_rests_on_changes) ----------

@pytest.mark.parametrize("tool", [{"risk": "R3"}, {"change": "delete"}, {"reversible": False}, {"amount_arg": "n"}, {"daily_sum": {"arg": "n", "max": 1}}])
def test_a_tool_whose_repetition_has_an_effect_cannot_be_repeatable(tool):
    with pytest.raises(PolicyError, match="repeatable"):
        tool_call_policy.check_facts("s.t", ToolPolicy(**{"risk": "R2", **KNOWN, "repeatable": True, **tool}))


@pytest.mark.parametrize("limits", [{"repeat_minutes": 61}, {"repeat_uses": 6}, {"repeat_uses": 1.5}, {"repeat_uses": "x"}])
def test_the_limits_of_a_repeat_have_a_limit(limits):
    with pytest.raises(PolicyError, match="repeat_"):
        tool_call_policy.repeat_limits(limits)

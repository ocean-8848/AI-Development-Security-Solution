"""AGT-01, AGT-08, AGT-09: a declaration cannot hide a change, an approval is for what the person saw, and a low source level finds its way through tasks and histories."""
import json

import pytest

from security_policies import tool_call_policy

CHANGES = [{"change": "delete"}, {"change": "schema"}, {"change": "permission"}, {"snapshot": True}, {"reversible": False}]


def load(tmp_path, tool, trust="T4"):
    p = tmp_path / "policy.yaml"
    p.write_text(json.dumps({"agent": "a", "initial_trust": trust, "servers": {"s": {}}, "tools": {"s.t": tool}}))
    return tool_call_policy.Policy.load(p)


# ---------- 3. what a tool is declared to be ----------

@pytest.mark.parametrize("fact", CHANGES, ids=str)
@pytest.mark.parametrize("risk,writes", [("R0", None), ("R0", False), ("R0", True), ("R1", False), ("R2", False), ("R3", False)])
def test_a_declaration_that_contradicts_itself_does_not_load(tmp_path, fact, risk, writes):
    with pytest.raises(tool_call_policy.PolicyError, match="矛盾"):
        load(tmp_path, {"risk": risk, **fact, "production": True, **({} if writes is None else {"writes": writes})})


@pytest.mark.parametrize("risk,writes", [("R0", True), ("R2", False), ("R3", False)])
def test_a_level_that_contradicts_writes_does_not_load(tmp_path, risk, writes):
    with pytest.raises(tool_call_policy.PolicyError, match="矛盾"):
        load(tmp_path, {"risk": risk, "writes": writes, "change": "none"})

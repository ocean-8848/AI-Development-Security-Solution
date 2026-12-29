"""K07 to K16: the decisions of the gateway reach the triage. Each attack here used to work. The normal use beside it must still pass."""

from incident_response import alert_triage
from inspection_runtime.state_store import Audit
from security_policies import tool_call_policy
from tool_gateway import call_gateway
from tool_testing.answers import KNOWN


# ---------- K16 triage: R2 and R3 actions as the gateway really writes them ----------

def test_gateway_decisions_reach_the_guard_end_to_end():
    eng = call_gateway.Engine(tool_call_policy.Policy("ag", {"m": {}}, {"mail.send": tool_call_policy.ToolPolicy("R2", **{**KNOWN, "external": {"arg": "to", "not_match": r"[^@\s]+@example\.com"}}), "doc.read": tool_call_policy.ToolPolicy("R0")}, "T1"))
    assert eng.decide("doc.read", {}).action == "allow"
    assert not alert_triage.serious([e for e in Audit().read() if e["event"] == "decision"])
    assert eng.decide("mail.send", {"to": "x@example.com"}).action == "allow_log"
    assert alert_triage.serious([e for e in Audit().read() if e["event"] == "decision"])

"""K16 triage: serious actions go to a person, as the gateway really writes them. Each attack here used to work. The normal use beside it must still pass."""

import pytest

from incident_response import alert_triage


# ---------- K16 triage: R2 and R3 actions as the gateway really writes them ----------

@pytest.mark.parametrize("event", [
    {"event": "decision", "tool": "mail.send", "risk": "R2", "action": "allow_log"},
    {"event": "decision", "tool": "pay.transfer", "risk": "R3", "action": "allow_log", "approval": "abcd"},
    {"event": "decision", "tool": "pay.transfer", "risk": "R3", "action": "needs_approval"},
    {"event": "decision", "tool": "x", "risk": "r2", "action": "allow"},
    {"event": "decision", "tool": "x", "risk": "R2"},
    {"event": "rag_search", "data_level": "L3"},
    {"event": "rag_search", "data_level": "L4"},
])
def test_serious_events_go_to_a_person(event):
    assert alert_triage.serious([event])


@pytest.mark.parametrize("event", [
    {"event": "decision", "tool": "x", "risk": "R2", "action": "deny"},
    {"event": "decision", "tool": "x", "risk": "R1", "action": "allow_log"},
    {"event": "rag_search", "data_level": "L2"},
    {"event": "decision", "risk": "R10", "action": "allow"},
    {"event": "egress"},
])
def test_ordinary_events_are_not_serious(event):
    assert not alert_triage.serious([event])

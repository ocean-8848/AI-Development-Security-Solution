"""Normal work that a control used to stop. Each case names the test that keeps the attack out: a relaxed rule must fail there, not here."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from incident_response import event_detection


def at(minutes: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()


def fired(events_):
    return {(a["rule"], a["group"]) for a in event_detection.run(events=events_)}


def often(n, days=0.5, **fields):
    return [{"time": at(60 * 24 * days * (n - i)), "component": "x", **fields} for i in range(n)]


# ---------- 8. how often people go around the normal process (guard: test_operations.py::test_approval_fatigue_counts_every_kind) ----------

def test_exceptions_are_counted_over_weeks():
    release = {"event": "human_approval", "kind": "document_release", "approver": "sec"}
    receipt = {"event": "playbook_step", "by_hand": True, "status": "done", "step": "revoke_identity", "approver": "sec"}
    assert fired(often(10, **release)) == {("UC-25", "sec")}
    both = sorted(often(5, **release) + often(5, **receipt), key=lambda e: e["time"])
    assert fired(both) == {("UC-25", "sec")}, "one person, several ways"


@pytest.mark.parametrize("ev", [
    often(9, event="human_approval", kind="document_release", approver="sec"),
    often(10, days=1, event="human_approval", kind="document_release", approver="sec"),   # one a day
    often(12, event="human_approval", kind="asset", approver="sec"),                       # the normal process
    often(12, event="human_approval", kind="tool_call", approver="ann"),
    often(12, event="playbook_step", by_hand=True, status="done", step="manual", approver="sec"),  # a step that only a person can do
    often(12, event="playbook_step", by_hand=True, status="issued", step="kill_agent", approver="sec"),  # the program did not accept the receipt
], ids=["few", "one a day", "admission", "tool calls", "manual steps", "receipt without effect"])
def test_normal_approvals_are_no_habit(ev):
    assert fired(ev) == set()


def test_the_same_reason_again_and_again():
    risk = {"event": "human_approval", "kind": "risk", "approver": "sec", "control": "AGT-07"}
    assert fired(often(3, days=25, **risk, complete=True)) == {("UC-26", "control|AGT-07")}
    assert fired(often(3, days=25, **risk, complete=False)) == set() == fired(often(3, days=60, **risk, complete=True))
    ev = [{"time": at(60 * 24 * d), "component": "external", "event": "emergency_release", "team": t, "reason": "赶活动", "missing_check": f"c{d}"} for d, t in ((70, "a"), (40, "b"), (1, "c"))]
    assert fired(ev) == {("UC-26", "reason|赶活动")}


def test_people_who_share_the_exceptions_are_seen_as_a_team_and_by_the_object():
    one = {"event": "human_approval", "kind": "document_release", "approver_team": "boss", "source": "wiki"}
    shared = [{**e, "approver": f"p{i % 4}", "subject": f"d{i}"} for i, e in enumerate(often(20, days=0.3, **one))]
    assert fired(shared) == {("UC-31", "approver_team|boss"), ("UC-31", "source|wiki")} and fired(shared[:19]) == set()
    again = [{**e, "approver": f"p{i}", "subject": "D-1"} for i, e in enumerate(often(3, days=20, event="human_approval", kind="document_release"))]
    assert fired(again) == {("UC-32", "subject|D-1")} and fired(again[:2]) == set()


def test_a_task_counts_only_when_somebody_vouched_for_its_source():
    task = {"event": "human_approval", "kind": "task", "approver": "ann"}
    assert fired(often(12, **task, source="")) == set() and fired(often(10, **task, source="mail")) == {("UC-25", "ann")}


def test_a_reason_is_the_same_with_other_spaces_and_signs():
    ev = [{"time": at(60 * 24 * d), "component": "external", "event": "emergency_release", "reason": r} for d, r in ((70, "赶活动"), (40, "赶 活动！"), (1, "“赶活动”。"))]
    assert fired(ev) == {("UC-26", "reason|赶活动")}


def test_an_emergency_release_can_be_imported():
    line = json.dumps({"event": "emergency_release", "team": "app", "reason": "x", "missing_check": "red-team"})
    assert event_detection.ingest("\n".join([line] * 3)) == 3
    assert {a["group"] for a in event_detection.run()} == {"team|app", "reason|x", "missing_check|red-team"}

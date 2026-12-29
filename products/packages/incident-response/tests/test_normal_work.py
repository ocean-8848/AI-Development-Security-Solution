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
    release = {"event": "human_approval", "kind": "install", "approver": "sec"}
    receipt = {"event": "playbook_step", "by_hand": True, "status": "done", "step": "revoke_identity", "approver": "sec"}
    assert fired(often(10, **release)) == {("UC-25", "sec")}
    both = sorted(often(5, **release | {"approver": "zhao"}) + often(5, **receipt | {"approver": "zhao"}), key=lambda e: e["time"])
    assert fired(both) == {("UC-25", "zhao")}, "one person, several ways"


@pytest.mark.parametrize("ev", [
    often(9, event="human_approval", kind="install", approver="sec"),
    often(10, days=1, event="human_approval", kind="install", approver="sec"),   # one a day
    often(60, days=0.1, event="human_approval", kind="document_release", approver="sec", approver_team="boss", source="wiki"),  # the daily work of a security reviewer
    [{**e, "case": "CASE-1"} for e in often(12, event="human_approval", kind="identity_restore", approver="sec")],  # one incident is over
    [{**e, "change": "CHG-1", "subject": "D-1"} for e in often(5, days=0.2, event="human_approval", kind="document_release")],  # parts of one change
    often(8, days=5, event="human_approval", kind="document_release", subject="D-1", approver="sec"),  # a document that is edited now and then
    [{**e, "component": "external", "change": "CHG-1"} for e in often(5, event="emergency_release", team="a", missing_check="red-team")],
    [{**e, "component": "external", "change": f"CHG-{i}"} for i, e in enumerate(often(9, days=7, event="emergency_release", team="a", reason="线上故障", missing_check=""))],  # fast, and no check left out
    often(12, event="human_approval", kind="asset", approver="sec"),                       # the normal process
    often(12, event="human_approval", kind="tool_call", approver="ann"),
    often(12, event="playbook_step", by_hand=True, status="done", step="manual", approver="sec"),  # a step that only a person can do
    often(12, event="playbook_step", by_hand=True, status="issued", step="kill_agent", approver="sec"),  # the program did not accept the receipt
], ids=["few", "one a day", "reviewer", "one incident", "one change", "edited document", "one emergency", "emergencies with all checks", "admission", "tool calls", "manual steps", "receipt without effect"])
def test_normal_approvals_are_no_habit(ev):
    assert fired(ev) == set()


def test_the_same_reason_again_and_again():
    risk = {"event": "human_approval", "kind": "risk", "approver": "sec", "control": "AGT-07"}
    assert fired(often(3, days=25, **risk, complete=True)) == {("UC-26", "control|AGT-07")}
    assert fired(often(3, days=25, **risk, complete=False)) == set() == fired(often(3, days=60, **risk, complete=True))
    ev = [{"time": at(60 * 24 * d), "component": "external", "event": "emergency_release", "team": t, "reason": "赶活动", "missing_check": f"c{d}"} for d, t in ((70, "a"), (40, "b"), (1, "c"))]
    assert fired(ev) == {("UC-26", "reason|赶活动")}


def test_people_who_share_the_exceptions_are_seen_as_a_team_and_by_the_object():
    one = {"event": "human_approval", "kind": "document_release_batch", "approver_team": "boss", "source": "wiki"}
    shared = [{**e, "approver": f"p{i % 4}", "subject": f"d{i}"} for i, e in enumerate(often(20, days=0.3, **one))]
    assert fired(shared) == {("UC-31", "approver_team|boss；source|wiki")} and fired(shared[:19]) == set()
    again = [{**e, "approver": f"p{i}", "subject": "D-1"} for i, e in enumerate(often(3, days=20, event="human_approval", kind="package"))]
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
    (a,) = event_detection.run()
    assert (a["group"], a["count"]) == ("missing_check|red-team；reason|x；team|app", 3), "one cause, one alert"


# ---------- one alert for one cause ----------

def test_a_cause_that_shows_in_more_fields_later_stays_one_alert():
    release = lambda d, **more: {"time": at(60 * 24 * d), "component": "external", "event": "emergency_release", "missing_check": "red-team", **more}
    ev = [release(30, team="a", reason="x"), release(20, team="b", reason="y"), release(10, team="a", reason="x")]
    (first,) = event_detection.run(events=ev)
    assert first["group"] == "missing_check|red-team" and event_detection.run(events=[*ev, release(1, team="a", reason="x")]) == []
    (a,) = event_detection.alerts()
    assert a["id"] == first["id"] and a["count"] == 4 and a["grp"] == "missing_check|red-team；reason|x；team|a"


def test_two_causes_stay_two_alerts():
    ev = [{"time": at(60 * 24 * (20 - i)), "component": "external", "event": "emergency_release", "team": t, "missing_check": t + "-check"} for i, t in enumerate("ababab")]
    assert {a["group"] for a in event_detection.run(events=ev)} == {"missing_check|a-check；team|a", "missing_check|b-check；team|b"}


# ---------- limits of the company ----------

def test_a_company_sets_its_own_limits(tmp_path):
    p, ev = tmp_path / "limits.yaml", often(10, event="human_approval", kind="install", approver="sec")
    p.write_text("UC-25: {count: 11}\n", "utf-8")
    assert event_detection.run(events=ev, limits=p) == [] and len(event_detection.run(events=ev)) == 1
    for bad in ("unknown-rule: {count: 1}", "UC-25: {severity: high}", "UC-25: {count: 0}", "UC-25: {ratio: 1}", "UC-25: 3"):
        p.write_text(bad, "utf-8")
        with pytest.raises(ValueError, match="无效"):
            event_detection.load(limits=p)


# ---------- a quiet day ----------

def test_a_weekend_is_no_silence_and_a_source_that_stops_is():
    day = lambda d, n: [{"event": "x", "component": "rag", "time": at(60 * 24 * d + 1 + i)} for i in range(n)]
    week = [e for d in range(1, 15) for e in day(d, 2 if d in (7, 6, 14, 13) else 60)]
    assert fired(week + day(0, 2)) == set(), "as quiet as the same day a week ago"
    assert fired([e for d in range(1, 15) for e in day(d, 60)]) == {("UC-12", "rag")}
    assert fired([{**e, "component": "new"} for d in range(1, 5) for e in day(d, 60)]) == {("UC-12", "new")}, "a new source has no day to compare with"


def test_a_source_that_stays_silent_is_one_alert_with_the_number_of_days():
    ev = [{"event": "x", "component": "rag", "time": at(60 * 24 * d + 1 + i)} for d in range(1, 15) for i in range(60)]
    now = datetime.now(timezone.utc).timestamp()
    assert [len(event_detection.run(events=ev, now=now + d * 86400)) for d in range(3)] == [1, 0, 0]
    assert [a["count"] for a in event_detection.alerts()] == [3]

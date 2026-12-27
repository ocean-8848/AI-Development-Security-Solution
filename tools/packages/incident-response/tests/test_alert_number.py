"""An alert keeps its number as long as its events go on. The rules look back 30 days, so the first event of an alert leaves the window while later ones are still in it."""
from datetime import datetime, timedelta, timezone

import pytest

from human_approval import reviewers
from incident_response import event_detection
from tool_testing.people import seed

START = datetime(2026, 10, 1, tzinfo=timezone.utc)
DENIED = {"event": "decision", "component": "gate", "agent": "a", "action": "deny"}
LEAK = {"event": "model_call", "component": "modelgw", "session": "s", "output_hits": ["secret:x"]}
TOKENS = {"event": "model_call", "component": "gate", "agent": "a", "tokens_in": 9000, "tokens_out": 0}


def on(day: float, event: dict) -> dict:
    return {"time": (START + timedelta(days=day)).isoformat(), **event}


def run(day: float, events: list[dict]) -> list[dict]:
    return event_detection.run(events=events, now=(START + timedelta(days=day)).timestamp())


MINUTE = 1 / 1440


@pytest.mark.parametrize("events,first,later", [
    ([on(0, LEAK), on(10, LEAK)], 11, [30.5, 35]),                                      # match
    ([on(i * MINUTE, DENIED) for i in range(20)], 1, [30 + 5.5 * MINUTE]),              # count: the burst loses its first events
    ([on(i * 10 * MINUTE, TOKENS) for i in range(6)], 51 * MINUTE, [65 * MINUTE, 75 * MINUTE]),  # spike: the hour moves on
], ids=["match", "count", "spike"])
def test_an_alert_does_not_come_again_when_its_first_event_is_too_old(events, first, later):
    a, = run(first, events)
    assert [run(day, events) for day in later] == [[] for _ in later]
    b, = event_detection.alerts()
    assert (b["id"], b["count"], b["first"]) == (a["id"], len(events), events[0]["time"]), "nothing new happened, so nothing changed"


def test_a_new_event_opens_the_old_alert_again_and_is_counted():
    seed("sec", "sec", "security", "13800000000", "correct horse battery")
    events = [on(0, LEAK), on(10, LEAK)]
    a, = run(11, events)
    event_detection.close(a["id"], "sec", "演练")
    assert run(31, events) == [] and event_detection.get(a["id"])["state"] == "closed"
    again, = run(33, [*events, on(32, LEAK)])
    assert again["id"] == a["id"] and again["reopened"] and again["count"] == 3
    assert reviewers.get("sec") and event_detection.get(a["id"])["state"] == "open"


def test_what_begins_after_the_old_alert_is_a_new_one():
    events = [on(0, LEAK), on(10, LEAK)]
    a, = run(11, events)
    b, = run(46, [*events, on(45, LEAK)])
    assert b["id"] != a["id"] and not b["reopened"] and b["count"] == 1


def test_another_object_never_joins_an_alert():
    other = LEAK | {"session": "s；t"}  # the sign between the groups of a merged alert is only a letter here
    events = [on(0, LEAK), on(10, other), on(11, LEAK)]
    assert len(run(12, events)) == 2
    assert run(30.5, events) == [] and len(run(30.6, [*events, on(30.55, LEAK | {"session": "t"})])) == 1
    assert len(event_detection.alerts()) == 3

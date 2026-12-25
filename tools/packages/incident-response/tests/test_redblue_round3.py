"""Red-blue round 3: each attack the red team reproduced, and the normal use the fix must still let through."""
import json
import time
from datetime import datetime, timedelta, timezone

from incident_response import event_detection
from inspection_runtime.state_store import Audit, emit
from tool_testing.commands import start

NOW = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
at = lambda minutes: (NOW - timedelta(minutes=minutes)).isoformat()
rule = lambda rid: next(r for r in event_detection.load() if r["id"] == rid)


# ---------- 5. Shared state, SIEM grouping and ingest, egress header bytes ----------

def test_retrieval_spread_over_sessions_is_one_user():
    events = [{"event": "rag_search", "time": at(50 - s * 10), "user": "u", "session": f"s{s}", "docs": [f"d{s}-{i}" for i in range(25)]}
              for s in range(4)]
    assert event_detection.evaluate(rule("UC-07"), events, NOW.timestamp())


def test_upload_spread_over_hosts_is_one_agent():
    events = [{"event": "egress", "time": at(50 - i), "agent": "ag", "host": f"h{i}.corp.example", "bytes_up": 9_000_000} for i in range(6)]
    assert event_detection.evaluate(rule("UC-14"), events, NOW.timestamp())


def test_normal_retrieval_and_upload_stay_quiet():
    events = [{"event": "rag_search", "time": at(50 - s), "user": f"u{s}", "session": "s", "docs": [f"d{i}" for i in range(25)]} for s in range(4)]
    events += [{"event": "egress", "time": at(50 - i), "agent": f"ag{i}", "host": "h", "bytes_up": 9_000_000} for i in range(6)]
    assert not event_detection.evaluate(rule("UC-07"), events, NOW.timestamp()) and not event_detection.evaluate(rule("UC-14"), events, NOW.timestamp())


def test_ingested_events_do_not_teach_the_baseline(tmp_path):
    for i in range(20):
        emit("egress", "egress", agent="ag1", host=f"ok{i}.corp.example", decision="allow")
    (tmp_path / "x.jsonl").write_text("\n".join(json.dumps({"event": "egress", "component": "egress", "agent": "ag1", "host": "evil.example"})
                                                for _ in range(20)))
    assert start("incident-response", "detection", "ingest", tmp_path / "x.jsonl") == 3  # round 4: ingest refuses the event names of our own components
    for _ in range(20):  # outside events written before that check, still in the log
        emit("egress", "external", agent="ag1", host="evil.example")
    emit("egress", "egress", agent="ag1", host="evil.example", decision="allow")
    events = Audit().read()
    assert {e["component"] for e in events if e["host"] == "evil.example"} == {"external", "egress"}
    found = event_detection.evaluate(rule("UC-06"), events, time.time())
    assert [(g, [x["component"] for x in ev]) for g, ev in found] == [("ag1|evil.example", ["egress"])]


def test_a_rule_can_read_ingested_events_when_it_says_so():
    events = [{"event": "edr_alert", "component": "external", "time": at(1), "host": "pc1"}]
    r = {"id": "X-1", "type": "match", "group": ["host"], "where": {"event": "edr_alert"}}
    assert not event_detection.evaluate(r, events, NOW.timestamp())
    assert event_detection.evaluate({**r, "external": ["edr_alert"]}, events, NOW.timestamp())

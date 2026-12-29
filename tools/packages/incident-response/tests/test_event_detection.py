"""K16 detection: attacks spread over sessions and hosts, and outside events that pretend to be ours. Each attack here used to work. The normal use beside it must still pass."""

import json
import re
import time
from datetime import datetime, timedelta, timezone

import pytest

from incident_response import event_detection
from inspection_runtime.state_store import Audit, emit
from tool_testing.commands import start
from tool_testing.places import source_files


NOW = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
at = lambda minutes: (NOW - timedelta(minutes=minutes)).isoformat()
rule = lambda rid: next(r for r in event_detection.load() if r["id"] == rid)


# ---------- Shared state, SIEM grouping and ingest, egress header bytes ----------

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


def _ingest(lines: list[str]) -> int:
    return event_detection.ingest("\n".join(lines))


# ---------- K16: outside events that rules need, and outside events that pretend to be ours ----------

def test_ingested_inference_access_and_canary_use_still_alert():
    import json
    assert _ingest([json.dumps({"event": "inference_access", "source": "10.0.0.5", "via_gateway": False}),
                    json.dumps({"event": "canary_used", "agent": "ag1", "time": "ignored"})]) == 2
    events = Audit().read()
    assert {e["component"] for e in events if e["event"] in ("inference_access", "canary_used")} == {"external"}
    now = time.time()
    assert [g for g, _ in event_detection.evaluate(rule("UC-11"), events, now)] == ["10.0.0.5"]
    assert [g for g, _ in event_detection.evaluate(rule("UC-13"), events, now)] == ["ag1"]


@pytest.mark.parametrize("event", ["egress", "model_call", "decision", "rag_search", "sandbox_run", "Egress", "", None, 5])
def test_ingest_refuses_events_of_our_own_components(event):
    import json
    good = json.dumps({"event": "canary_used", "agent": "ag1"})
    with pytest.raises(ValueError):
        _ingest([good, json.dumps({"event": event, "agent": "ag1", "host": "evil.example"})])
    assert not [e for e in Audit().read() if e["component"] == "external"]  # nothing is written when one line is bad


@pytest.mark.parametrize("line", ["{not json", "[1, 2]", '"text"'])
def test_ingest_refuses_bad_lines(line):
    with pytest.raises(ValueError):
        _ingest([line])


def test_outside_events_cannot_feed_other_rules():
    events = [{"event": "sandbox_run", "component": "external", "time": at(1), "agent": "ag1", "canaries": ["ssh"]},
              {"event": "inference_access", "component": "external", "time": at(1), "source": "10.0.0.9", "via_gateway": False}]
    assert not event_detection.evaluate(rule("UC-13"), events, NOW.timestamp())  # sandbox_run is ours: an outside copy is ignored
    assert event_detection.evaluate(rule("UC-11"), events, NOW.timestamp())


def test_rule_external_must_be_a_list(tmp_path):
    (tmp_path / "r.yaml").write_text("- {id: X-1, type: match, group: [host], external: true, where: {event: x}}\n")
    with pytest.raises(ValueError):
        event_detection.load(tmp_path / "r.yaml")


LEGACY = {"approve", "oob_approved", "jit_approved", "asset_approved", "risk_accepted", "registry_publish"}  # names in logs written by older versions


def test_every_rule_event_has_a_source():
    """An event a rule waits for is written by one of our components or listed as external. Otherwise the rule can never fire."""
    code = "\n".join(p.read_text("utf-8") for _, p in source_files())
    ours = set(re.findall(r'emit\(\s*"([a-z_]+)"', code)) | set(re.findall(r'event="([a-z_]+)"', code)) | set(re.findall(r'events\.append\(\("([a-z_]+)"', code))
    external = event_detection.external_events()
    for r in event_detection.load():
        if r["type"] in ("silence", "unregistered_model") and "where" not in r:
            continue
        wanted = set()
        for w in [*(r.get("where", {}).get("any", [r.get("where", {})])), *r.get("steps", [])]:
            for clause in w.get("any", [w]):
                ev = clause.get("event")
                wanted |= set(ev) if isinstance(ev, list) else {ev} if ev else set()
        missing = wanted - ours - external - LEGACY
        assert not missing, (r["id"], missing)
    assert not external & ours, "an outside event name is also written by our components"
    assert event_detection.relayed_events() <= ours - external, "what comes from the same tool on another computer has its own list and its own way in"

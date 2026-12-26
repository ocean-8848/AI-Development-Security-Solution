"""Red-blue round 4: each attack the red team reproduced, and the normal use the fix must still let through."""
import re
import time
from datetime import datetime, timedelta, timezone

import pytest

from incident_response import event_detection
from inspection_runtime.state_store import Audit
from tool_testing.places import source_files

NOW = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
at = lambda minutes: (NOW - timedelta(minutes=minutes)).isoformat()
rule = lambda rid: next(r for r in event_detection.load() if r["id"] == rid)


def _ingest(lines: list[str]) -> int:
    return event_detection.ingest("\n".join(lines))


# ---------- 1. K16: outside events that rules need, and outside events that pretend to be ours ----------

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

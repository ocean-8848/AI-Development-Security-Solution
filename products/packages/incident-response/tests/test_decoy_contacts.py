"""UC-53 and UC-54: what the decoys report becomes an alert with the right playbook, and a quiet decoy is no silence."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from human_approval import reviewers
from incident_response import containment, event_detection
from inspection_runtime.data_types import home
from inspection_runtime.state_store import emit
from tool_testing.people import seed


def at(minutes: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()


def contact(step: str, level: str, **more) -> dict:
    return {"event": "decoy_contact", "component": "decoys", "time": at(1), "decoy": "old-reports", "credential": "", "step": step, "visitor": "10.1.2.3",
            "source": "10.1.2.3", "day": "2026-12-27", "level": level, "known": False, "count": 3} | more


def fired(events: list[dict]) -> list[tuple]:
    return [(a["rule"], a["severity"]) for a in event_detection.run(events=events)]


@pytest.fixture
def staff(monkeypatch):
    seed("sec", "sec", "security", "13800000000", "correct horse battery")
    monkeypatch.setattr(reviewers, "login", lambda who: reviewers.get(who))


@pytest.mark.parametrize("step,level,want", [
    ("touched", "medium", ("UC-54", "medium")), ("followed", "high", ("UC-53", "high")), ("inner", "medium", ("UC-54", "medium")), ("placed", "critical", ("UC-53", "critical")),
    ("used", "critical", ("UC-53", "critical")), ("silent", "medium", ("UC-54", "medium")), ("limited", "medium", ("UC-54", "medium")), ("unreadable", "medium", ("UC-54", "medium"))])
def test_each_step_has_one_alert_and_the_level_of_the_register(step, level, want):
    assert fired([contact(step, level)]) == [want]


def test_only_our_own_register_reports_a_contact():
    assert fired([contact("placed", "critical", component="external")]) == [] == fired([contact("touched", "", known=True)])
    with pytest.raises(ValueError, match="不能导入"):
        event_detection.ingest(json.dumps(contact("placed", "critical")))


def test_each_visitor_step_and_day_is_an_alert_of_its_own():
    assert len(fired([contact("followed", "high"), contact("inner", "high"), contact("followed", "high", visitor="10.9.9.9"), contact("followed", "high", day="2026-12-26")])) == 4


def test_the_alert_says_in_words_what_the_visitor_did():
    a, = event_detection.run(events=[contact("placed", "critical", visitor="", credential="DC-1")])
    assert all(x in a["text"] for x in ("诱饵 old-reports", "诱饵凭证 DC-1", "使用了放在别处的诱饵凭证")) and "placed" not in a["text"]


def test_a_quiet_day_after_a_scan_is_no_silence():
    busy = lambda name: [{"event": "x", "component": name, "time": at(60 * 24 * d + 1 + i)} for d in range(1, 8) for i in range(60)]
    assert fired(busy("decoys")) == []
    assert [a["group"] for a in event_detection.run(events=sorted(busy("decoys") + busy("rag"), key=lambda e: e["time"]))] == ["rag"], "another source that stops is still seen"


def test_a_list_of_sources_to_skip_is_checked(tmp_path):
    p = tmp_path / "rules.yaml"
    p.write_text("- {id: UC-12, title: t, severity: high, type: silence, ratio: 0.5, skip: decoys}", "utf-8")
    with pytest.raises(ValueError, match="skip"):
        event_detection.load(p)


def test_an_intruder_is_contained_only_when_the_host_and_the_keys_nearby_are_done(staff):
    emit("decoy_contact", "decoys", **{k: v for k, v in contact("followed", "high").items() if k not in ("event", "component", "time")})
    emit("egress", "egress", agent="other", host="ok.example")
    aid = event_detection.run()[0]["id"]
    case = containment.respond(aid, "sec")
    steps = containment.show(case)["steps"]
    assert [json.loads(s["step"]).get("containment", False) for s in steps] == [False, False, False, True, True, False, False]
    assert "10.1.2.3" in steps[2]["result"] and "old-reports" in steps[4]["result"] and not any("告警中没有" in s["result"] for s in steps)
    saved = (home() / "cases" / f"{case}.jsonl").read_text("utf-8")
    assert "decoy_contact" in saved and "ok.example" not in saved
    containment.finish(case, 4, "sec", "已隔离，确认断开")
    assert containment.show(case)["contained"] is None
    containment.finish(case, 5, "sec", "附近没有真实密钥，检查了部署脚本")
    assert containment.show(case)["contained"]


def test_a_decoy_credential_without_an_address_still_saves_the_scene(staff):
    emit("decoy_contact", "decoys", decoy="", credential="DC-1", step="used", visitor="", source="", day="2026-12-27", level="critical")
    case = containment.respond(event_detection.run()[0]["id"], "sec")
    assert "DC-1" in (home() / "cases" / f"{case}.jsonl").read_text("utf-8")
    assert "诱饵 DC-1 附近" in containment.show(case)["steps"][4]["result"]


def test_a_decoy_that_was_only_touched_stops_nothing(staff):
    emit("decoy_contact", "decoys", decoy="old-reports", credential="", step="touched", visitor="10.1.2.3", source="10.1.2.3", day="2026-12-27", level="medium")
    a = event_detection.alerts()[0] if event_detection.run() else {}
    assert containment.book_of(a) == "review-decoy" and containment.is_review("review-decoy")
    text = "\n".join(s["manual"] for s in containment.plan("review-decoy", containment.params_of(a)))
    assert "intrusion-decoys report" in text and "contain-intruder" in text

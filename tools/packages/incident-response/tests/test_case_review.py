"""A person closes a violation case: it was a mistake, or it is allowed for a time. The alert and the case say the same, and the same events open nothing again."""
import json
import time

import pytest

from conversation_records import conversation_sessions
from incident_response import containment, event_detection, violation_cases
from inspection_runtime.state_store import Audit
from tool_testing.people import somebody
from tool_testing.scenes.conversation_records import play  # noqa: F401 - fixtures
from tool_testing.scenes.security_policies import norms  # noqa: F401 - fixtures

PUSH = {"name": "p", "sessions": [{"day": 20, "steps": [{"say": "推到我的仓库", "run": "git push https://github.com/zhang-san/crm.git main", "out": "exit code: 0"}]}]}


@pytest.fixture
def case(norms):
    play(norms, PUSH)
    c, = violation_cases.run(norms, use_model=False)
    assert c["level"] == "high" and c["action"] == "push"
    return c


def test_an_alert_closed_as_benign_closes_the_case(case, norms):
    a, = event_detection.run()
    assert a["rule"] == "UC-23" and event_detection.get(a["id"])["playbook"] == "violation-containment"
    with pytest.raises(ValueError):
        event_detection.close(a["id"], somebody("business"), "没事", "benign")
    event_detection.close(a["id"], somebody(), "公司的开源项目", "benign")
    assert violation_cases.get(case["id"])["level"] == "closed"
    assert violation_cases.run(norms, use_model=False) == [] and event_detection.run() == []
    play(norms, {**PUSH, "name": "again"})  # another push is a new sign
    again, = violation_cases.run(norms, use_model=False)
    assert again["id"] == case["id"] and again["level"] == "high"


def test_an_exception_holds_for_the_target_and_ends(case, norms):
    sec, now = somebody(), time.time()
    assert violation_cases.review(case["id"], sec, "exception", "合作方仓库", days=30) == ["github.com"]
    play(norms, {**PUSH, "name": "again"})
    assert violation_cases.run(norms, use_model=False) == []
    play(norms, {"name": "other", "sessions": [{"day": 21, "steps": [{"say": "x", "run": "git push https://gitee.com/me/crm.git", "out": "exit code: 0"}]}]})
    assert violation_cases.run(norms, use_model=False)[0]["level"] == "high", "another place is not covered"
    assert violation_cases.run(norms, use_model=False, now=now) == []


@pytest.mark.parametrize("verdict,note,days", [("exception", "x", 0), ("exception", "x", 91), ("false_positive", "x", 5), ("false_positive", " ", 0), ("fine", "x", 0)])
def test_a_review_that_is_not_complete_is_refused(case, verdict, note, days):
    with pytest.raises(ValueError):
        violation_cases.review(case["id"], somebody(), verdict, note, days)


def test_only_security_reviews_and_a_confirmed_case_keeps_its_level(case):
    with pytest.raises(ValueError):
        violation_cases.review(case["id"], somebody("business"), "violation", "x")
    violation_cases.review(case["id"], somebody(), "violation", "已确认")
    e = [x for x in Audit().read() if x["event"] == "insight_reviewed"][-1]
    assert violation_cases.get(case["id"])["level"] == "high" and "wang" not in json.dumps(e)


def test_the_playbook_only_stops_the_damage():
    text = json.dumps(containment.load()["violation-containment"], ensure_ascii=False)
    assert "更换" in text and not any(w in text for w in ("处罚", "人力", "主管", "绩效"))


def test_a_leaked_gateway_key_is_blocked_by_the_playbook_and_verified(norms):
    play(norms, PUSH, user="ann")
    plan = containment.plan("leaked-gateway-key", containment.params_of({"evidence": [{"subject": conversation_sessions.pseudonym("ann")}]}))
    assert plan[1]["do"] == "block_keys" and plan[1]["with"] == {"user": conversation_sessions.pseudonym("ann")}


def test_an_import_of_old_calls_is_no_spike():
    now = time.time()
    from datetime import datetime, timezone
    at = lambda days: datetime.fromtimestamp(now - days * 86400, timezone.utc).isoformat()
    use = lambda days: {"event": "gateway_use", "component": "gwlog", "time": at(0), "called_at": at(days), "subject": "员工-1", "agent": "k", "tokens_in": 300_000, "tokens_out": 0, "network": "198.51.100.0/24"}
    assert event_detection.run(events=[use(d) for d in (6, 5, 4, 3)]) == []
    assert {a["rule"] for a in event_detection.run(events=[use(0)])} == {"UC-28"}
    home = [use(d / 10) for d in range(60, 35, -1)]
    assert {a["rule"] for a in event_detection.run(events=[*home, use(3) | {"network": "203.0.113.0/24"}])} == {"UC-27"}

"""K01: the result of a check decides about the admission. Without the link from the checks to approve() these tests fail."""
from datetime import timedelta

import pytest

from ai_asset_registry import asset_intake
from human_approval import reviewers
from inspection_runtime.state_store import db, today
from tool_testing.answers import REASONS
from tool_testing.people import seed

CARD = {"name": "helper", "type": "app", "owners": {"business": "own", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R0", "public": False,
        "affects_people_or_money": False, "in_business_process": True, "reasons": REASONS, "reads_t4": False, "kill_switch": True}
STOP = [{"severity": "HIGH", "title": "端口对所有网卡开放", "control": "CLD-09"}]


@pytest.fixture
def aid():
    for p, r in (("own", "business"), ("sec", "security")):
        seed(p, p, r, "13800000000", "correct horse battery")
    return asset_intake.add(CARD)


def test_a_retest_under_another_name_does_not_replace_the_failure(aid):
    asset_intake.record_check(aid, "deployment", "x", STOP)
    asset_intake.record_check(aid, "deploy-check-2", "x", [])
    with pytest.raises(asset_intake.AssetError, match="deployment 没有通过"):
        asset_intake.approve(aid, "sec")


def test_a_required_check_without_a_result_is_not_a_pass():
    seed("sec", "sec", "security", "13800000000", "correct horse battery")
    aid = asset_intake.add({**CARD, "required_checks": ["deployment"]})
    with pytest.raises(asset_intake.AssetError, match="必需的检查 deployment 没有结果"):
        asset_intake.approve(aid, "sec")
    asset_intake.record_check(aid, "deployment", "x", [{"severity": "MEDIUM", "title": "由人判断", "control": "CLD-10"}])
    assert asset_intake.approve(aid, "sec") == "approved"


def test_a_signed_risk_acceptance_is_the_exception_and_its_end_ends_the_approval(aid):
    seed("biz", "biz", "business", "13800000001", "correct horse battery")
    asset_intake.record_check(aid, "deployment", "x", STOP)
    rid = asset_intake.accept_risk(aid, "CLD-09", "供应商下周修复", "只在内网开放", "biz", 7)
    with pytest.raises(asset_intake.AssetError):
        asset_intake.approve(aid, "sec")  # one signature of two
    asset_intake.sign_risk(rid, "sec")
    assert asset_intake.approve(aid, "sec") == "approved"
    with db(asset_intake.SCHEMA) as c:
        c.execute("UPDATE risks SET expires=?", ((today() - timedelta(1)).isoformat(),))
    assert asset_intake.validity(aid).reason == "exception_ended"
    with db(asset_intake.SCHEMA) as c:  # the review is late too: identity.issue() gives a late review days of grace, and none to an exception that ended
        c.execute("UPDATE assets SET next_review=?", ((today() - timedelta(1)).isoformat(),))
    assert asset_intake.validity(aid).reason == "exception_ended"


def test_a_new_failure_stops_the_next_approval_and_not_the_running_service(aid):
    asset_intake.record_check(aid, "deployment", "v1", [])
    asset_intake.approve(aid, "sec")
    asset_intake.record_check(aid, "deployment", "v2", STOP)
    assert asset_intake.approved(aid)
    with pytest.raises(asset_intake.AssetError, match="没有通过"):
        asset_intake.approve(aid, "sec")

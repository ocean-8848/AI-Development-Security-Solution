"""K01: the result of a check decides about the admission. Without the link from the checks to approve() these tests fail."""
import json
import re
import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path

import pytest

from adss import assets, deploy, people
from adss.store import db

from conftest import REASONS

TOOLS = Path(__file__).parents[1]
CARD = {"name": "helper", "type": "app", "owners": {"business": "own", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R0", "public": False,
        "affects_people_or_money": False, "in_business_process": True, "reasons": REASONS, "reads_t4": False, "kill_switch": True}
STOP = [{"severity": "HIGH", "title": "端口对所有网卡开放", "control": "CLD-09"}]


@pytest.fixture
def aid():
    for p, r in (("own", "business"), ("sec", "security")):
        people.add(p, p, r, "13800000000", "correct horse battery")
    return assets.add(CARD)


def dicts(name):
    return [f.to_dict() for f in deploy.check(TOOLS / "samples/deploy" / name)[0]]


def test_a_failed_check_stops_the_approval_until_the_retest_passes(aid):
    assert assets.record_check(aid, "deploy-check", "bad", dicts("bad"))
    with pytest.raises(assets.AssetError, match="检查 deploy-check 没有通过"):
        assets.approve(aid, "sec")
    assert not assets.approved(aid)
    assert not assets.record_check(aid, "deploy-check", "good", dicts("good"))
    assert assets.approve(aid, "sec") == "approved" and assets.approved(aid)


def test_a_retest_under_another_name_does_not_replace_the_failure(aid):
    assets.record_check(aid, "deploy-check", "x", STOP)
    assets.record_check(aid, "deploy-check-2", "x", [])
    with pytest.raises(assets.AssetError, match="deploy-check 没有通过"):
        assets.approve(aid, "sec")


def test_a_required_check_without_a_result_is_not_a_pass():
    people.add("sec", "sec", "security", "13800000000", "correct horse battery")
    aid = assets.add({**CARD, "required_checks": ["deploy-check"]})
    with pytest.raises(assets.AssetError, match="必需的检查 deploy-check 没有结果"):
        assets.approve(aid, "sec")
    assets.record_check(aid, "deploy-check", "x", [{"severity": "MEDIUM", "title": "由人判断", "control": "CLD-10"}])
    assert assets.approve(aid, "sec") == "approved"


def test_a_signed_risk_acceptance_is_the_exception_and_its_end_ends_the_approval(aid):
    people.add("biz", "biz", "business", "13800000001", "correct horse battery")
    assets.record_check(aid, "deploy-check", "x", STOP)
    rid = assets.accept_risk(aid, "CLD-09", "供应商下周修复", "只在内网开放", "biz", 7)
    with pytest.raises(assets.AssetError):
        assets.approve(aid, "sec")  # one signature of two
    assets.sign_risk(rid, "sec")
    assert assets.approve(aid, "sec") == "approved"
    with db(assets.SCHEMA) as c:
        c.execute("UPDATE risks SET expires=?", ((date.today() - timedelta(1)).isoformat(),))
    assert assets.validity(aid).reason == "exception_ended"
    with db(assets.SCHEMA) as c:  # the review is late too: identity.issue() gives a late review days of grace, and none to an exception that ended
        c.execute("UPDATE assets SET next_review=?", ((date.today() - timedelta(1)).isoformat(),))
    assert assets.validity(aid).reason == "exception_ended"


def test_a_new_failure_stops_the_next_approval_and_not_the_running_service(aid):
    assets.record_check(aid, "deploy-check", "v1", [])
    assets.approve(aid, "sec")
    assets.record_check(aid, "deploy-check", "v2", STOP)
    assert assets.approved(aid)
    with pytest.raises(assets.AssetError, match="没有通过"):
        assets.approve(aid, "sec")


def test_the_command_reads_the_json_of_a_check(aid, person, tmp_path):
    for name, want in (("bad", 2), ("good", 0)):
        report = tmp_path / f"{name}.json"
        code, out = person("deploy-check", str(TOOLS / "samples/deploy" / name), "--format", "json")
        assert code == want
        report.write_text(out, "utf-8")
        assert person("asset", "record-check", aid, "deploy-check", str(report))[0] == want
    assert [x["blocking"] for x in assets.checks(aid)] == [{}]
    report.write_text(json.dumps({"target": "x", "findings": [{"title": "没有等级"}]}), "utf-8")
    assert person("asset", "record-check", aid, "deploy-check", str(report))[0] != 0
    assert [x["blocking"] for x in assets.checks(aid)] == [{}]


def test_the_demo_is_refused_first_and_approved_after_the_fixes():
    out = subprocess.run([sys.executable, "examples/lifecycle.py", "--llm", "off"], cwd=TOOLS, capture_output=True, text=True, timeout=120).stdout
    refused, partly, passed = (out.find(x) for x in ("⛔ 接入网关，但检查没有通过，sec 批准资产：不能批准：检查 proto-check", "⛔ 还有两项检查没有通过，sec 批准资产：不能批准：检查 deploy-check", "✅ 复测通过后，chair 批准资产"))
    assert 0 < refused < partly < passed
    assert re.findall(r"= \d ([^（]+)（[^）]+）· 只展示发现", out) == ["需求和设计"]

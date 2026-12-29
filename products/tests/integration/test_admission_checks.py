"""K01: the result of a check decides about the admission. Without the link from the checks to approve() these tests fail."""
import json
import re
import subprocess
import sys

import pytest

from ai_asset_registry import asset_intake
from configuration_checks.deployment import deployment_boundary
from human_approval import reviewers
from tool_testing.answers import REASONS
from tool_testing.places import TOOLS
from tool_testing.people import seed

CARD = {"name": "helper", "type": "app", "owners": {"business": "own", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R0", "public": False,
        "affects_people_or_money": False, "in_business_process": True, "reasons": REASONS, "reads_t4": False, "kill_switch": True}


@pytest.fixture
def aid():
    for p, r in (("own", "business"), ("sec", "security")):
        seed(p, p, r, "13800000000", "correct horse battery")
    return asset_intake.add(CARD)


def dicts(name):
    return [f.to_dict() for f in deployment_boundary.check(TOOLS / "samples/deploy" / name)[0]]


def test_a_failed_check_stops_the_approval_until_the_retest_passes(aid):
    assert asset_intake.record_check(aid, "deployment", "bad", dicts("bad"))
    with pytest.raises(asset_intake.AssetError, match="检查 deployment 没有通过"):
        asset_intake.approve(aid, "sec")
    assert not asset_intake.approved(aid)
    assert not asset_intake.record_check(aid, "deployment", "good", dicts("good"))
    assert asset_intake.approve(aid, "sec") == "approved" and asset_intake.approved(aid)


def test_the_command_reads_the_json_of_a_check(aid, person, tmp_path):
    for name, want in (("bad", 2), ("good", 0)):
        report = tmp_path / f"{name}.json"
        code, out = person("configuration-checks", "deployment", str(TOOLS / "samples/deploy" / name), "--format", "json")
        assert code == want
        report.write_text(out, "utf-8")
        assert person("ai-asset-registry", "record-check", aid, "deployment", str(report))[0] == want
    assert [x["blocking"] for x in asset_intake.checks(aid)] == [{}]
    report.write_text(json.dumps({"target": "x", "findings": [{"title": "没有等级"}]}), "utf-8")
    assert person("ai-asset-registry", "record-check", aid, "deployment", str(report))[0] != 0
    assert [x["blocking"] for x in asset_intake.checks(aid)] == [{}]


def test_the_demo_is_refused_first_and_approved_after_the_fixes():
    out = subprocess.run([sys.executable, "examples/lifecycle.py", "--llm", "off"], cwd=TOOLS, capture_output=True, text=True, timeout=120).stdout
    refused, partly, passed = (out.find(x) for x in ("⛔ 接入网关，但检查没有通过，sec 批准资产：不能批准：检查 prototype", "⛔ 还有两项检查没有通过，sec 批准资产：不能批准：检查 deployment", "✅ 复测通过后，chair 批准资产"))
    assert 0 < refused < partly < passed
    assert re.findall(r"= \d ([^（]+)（[^）]+）· 只展示发现", out) == ["需求和设计"]

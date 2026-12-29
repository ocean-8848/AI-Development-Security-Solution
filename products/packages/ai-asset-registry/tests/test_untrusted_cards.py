"""What somebody wrote on a card is data: it does not draw on the terminal, and a card that cannot be stored gets an answer."""
import re

import pytest
import yaml

from ai_asset_registry import asset_intake
from inspection_runtime.state_store import db
from tool_testing.answers import REASONS
from tool_testing.commands import start
from tool_testing.people import seed

FORGED = "a\x1b[2J\nAI-MDL-0009  approved\u202e"
CARD = {"type": "agent", "name": "x", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L2", "max_operation_level": "R0", "public": False,
        "affects_people_or_money": False, "in_business_process": False, "reasons": REASONS, "reads_t4": False, "local_mcp": False, "kill_switch": "x"}


@pytest.fixture(autouse=True)
def staff(monkeypatch):
    from human_approval import reviewers
    for pid, role in (("sec", "security"), ("biz", "business"), ("own", "employee")):
        seed(pid, pid, role, "010-1", "correct horse battery")
    monkeypatch.setattr(reviewers, "login", lambda who: None)


def clean(out: str) -> str:
    assert not any(line.startswith("AI-MDL-0009") for line in out.splitlines()), out
    assert all(c == "\n" or c.isprintable() for c in out), out
    return out


def test_no_command_prints_what_a_card_says_unfiltered(person, tmp_path):
    f = tmp_path / "card.yaml"
    card = {**CARD, "name": FORGED, "tools": [{"name": FORGED, "risk": "R2"}], "owners": {"business": FORGED, "technical": FORGED}, "derived_from": [FORGED],
            "required_checks": [FORGED], "supplier": FORGED, "notes": FORGED, "endpoints": ["https://a.example"], "training_data": [FORGED], "regraded": FORGED}
    asset_intake.add({**CARD, "name": FORGED})
    f.write_text(yaml.safe_dump(card))
    code, out = person("ai-asset-registry", "add", f)
    clean(out)
    assert code == 0
    aid = "AI-AGT-0002"
    asset_intake.record_check(aid, FORGED, FORGED, [{"severity": "HIGH", "title": FORGED, "control": "X"}], by=FORGED)
    asset_intake.accept_risk(aid, "X", FORGED, FORGED, "sec", 5)
    with db() as c:
        c.execute("UPDATE assets SET state='approved', next_review='2020-01-01'")
    for argv in (("list",), ("due",), ("show", aid), ("lineage", aid), ("lineage", "AI-AGT-0001"), ("supplier-impact", "acme")):
        assert "\\u{1b}" in clean(person("ai-asset-registry", *argv)[1]) or argv[0] in ("show", "lineage"), argv
    clean(person("ai-asset-registry", "approve", aid, "--by", "sec")[1])


def test_a_long_name_does_not_push_the_warning_away(person):
    aid = asset_intake.add({**CARD, "name": "n" * 5000})
    with db() as c:
        c.execute("UPDATE assets SET state='approved', next_review='2020-01-01'")
    line = next(x for x in person("ai-asset-registry", "list")[1].splitlines() if x.startswith(aid))
    assert "⛔" in line and len(line) < 300


@pytest.mark.parametrize("name", [["a"], {"a": 1}, True, "  ", "\ud800"])
def test_a_name_that_is_no_text_is_refused(name):
    with pytest.raises(asset_intake.AssetError, match="name|不能保存"):
        asset_intake.add({**CARD, "name": name})
    assert not asset_intake.listing()


def test_a_number_is_a_name():
    assert asset_intake.get(asset_intake.add({**CARD, "name": 7}))["name"] == "7"


@pytest.mark.parametrize("text", ["name: [a]", 'name: "\\uD800"', 'notes: "\\uD800"', "since: 2026-01-01", "1: a", "regraded: {approved_by: [a], reason: x}\nderived_from: [high]"])
def test_a_file_that_cannot_be_stored_is_named_in_the_answer(capsys, tmp_path, text):
    asset_intake.add({**CARD, "name": "high", "max_data_level": "L3"})
    aid, f = asset_intake.add(CARD), tmp_path / "card.yaml"
    f.write_text(yaml.safe_dump({k: v for k, v in CARD.items() if k not in text}) + text)
    assert start("ai-asset-registry", "add", f) == 3
    assert re.search("card.yaml：.*(name|不能保存|DAT-11)", capsys.readouterr().err)
    f.write_text(text)
    assert start("ai-asset-registry", "update", aid, f, "--by", "sec") == 3
    assert re.search("card.yaml|卡片没有这个字段", capsys.readouterr().err)
    assert len(asset_intake.listing()) == 2 and asset_intake.get(aid)["card"]["name"] == "x"


@pytest.mark.parametrize("value", ["x", {"ci": True}, 7, True])
def test_required_checks_that_are_no_list_are_refused_before_anything_is_stored(value):
    with pytest.raises(asset_intake.AssetError, match="required_checks"):
        asset_intake.add({**CARD, "required_checks": value})
    assert not asset_intake.listing()
    aid = asset_intake.add({**CARD, "required_checks": ["ci"]})
    with pytest.raises(asset_intake.AssetError, match="required_checks"):
        asset_intake.change(aid, required_checks=value)
    assert asset_intake.get(aid)["card"]["required_checks"] == ["ci"]


def test_the_name_and_the_source_that_match_a_supplier_are_printed_filtered(person):
    asset_intake.add({**CARD, "name": "Acme " + FORGED})
    asset_intake.add({**CARD, "type": "dataset", "name": "one", "source": "Acme " + FORGED})
    asset_intake.add({**CARD, "type": "dataset", "name": "two", "source": ["Acme " + FORGED]})
    out = clean(person("ai-asset-registry", "supplier-impact", "Acme")[1])
    assert out.count("来源 Acme a\\u{1b}") == 2 and "资产名称 Acme a\\u{1b}" in out

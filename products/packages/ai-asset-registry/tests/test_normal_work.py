"""Normal work that a control used to stop. Each case names the test that keeps the attack out: a relaxed rule must fail there, not here."""
import pytest

from ai_asset_registry import asset_intake
from human_approval import reviewers
from tool_testing.answers import REASONS
from tool_testing.people import seed

CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}


@pytest.fixture
def staff():
    for p, r in (("sec", "security"), ("biz", "business"), ("own", "business"), ("ann", "employee")):
        seed(p, p, r, f"010-{p}", "correct horse battery")


PW = "correct horse battery"


@pytest.fixture
def three(staff):  # noqa: F811
    for p, r in (("biz2", "business"), ("ciso", "admin")):
        seed(p, p, r, "1", PW)


def report(run="RUN-1", findings=()):
    return {"run": run, "target": "app", "findings": list(findings)}


# ---------- 3, 4. the same report and the same card again (attack: test_shared_state.py::test_an_approval_does_not_count_for_a_later_check_result

@pytest.mark.parametrize("change", ["run", "build", "finding", "back to an old one"])
def test_another_report_needs_the_signatures_again(three, change):
    low = {"severity": "LOW", "title": "x", "control": "OUT-07"}
    say = lambda r, build="1": asset_intake.record_check(aid, "ci", "app", r["findings"], evidence=r, build=build)
    aid = asset_intake.add(CARD | {"public": True, "required_checks": ["ci"]})
    say(report())
    asset_intake.approve(aid, "sec")
    if change == "back to an old one":
        say(report("RUN-2")), say(report())
    else:
        say(report("RUN-2", [low] if change == "finding" else []), "2" if change == "build" else "1")
    assert asset_intake.lapsed_approvals(aid) == ["sec"]


@pytest.mark.parametrize("other", ["finding", "build", "target"])
def test_the_number_of_a_run_belongs_to_one_report(three, other):
    aid, second = (asset_intake.add(CARD | {"name": n, "public": True, "required_checks": ["ci"]}) for n in ("one", "two"))
    r = report(findings=[{"severity": "HIGH", "title": "x", "control": "OUT-07"}])
    assert asset_intake.record_check(aid, "ci", "app", r["findings"], evidence=r, build="1")
    r2 = report() if other == "finding" else r
    for a in (aid, second):  # a clean report under the number of the failed one
        with pytest.raises(asset_intake.AssetError, match="运行编号"):
            asset_intake.record_check(a, "ci", "other" if other == "target" else "app", r2["findings"], evidence=r2, build="2" if other == "build" else "1")
    assert asset_intake.record_check(second, "ci", "app", r["findings"], evidence=r, build="1"), "one report about two assets"
    assert not asset_intake.record_check(aid, "ci", "app", [], evidence=report("RUN-2"), build="1")


@pytest.mark.parametrize("field,value", [("model", "new"), ("owners", {"business": "biz", "technical": "ann"}), ("purpose", "换了用途"), ("department", "B"), ("vendor_max_data_level", "L3"),
                                         ("max_data_level", "L3"), ("reasons", {}), ("a_field_nobody_knows", None)])
def test_every_other_field_still_sends_the_asset_back(three, field, value):
    aid = asset_intake.add({**CARD, "max_data_level": "L2"})
    asset_intake.approve(aid, "sec")
    assert asset_intake.approved(aid)
    asset_intake.change(aid, **{field: value})
    assert asset_intake.get(aid)["state"] == "review"


def test_words_for_people_carry_the_signatures_over(three):
    aid = asset_intake.add(CARD | {"policy_gateway": False, "public": True})
    rid = asset_intake.accept_risk(aid, "AGT-07", "试点", "人工复核", "ciso", 30)
    asset_intake.approve(aid, "sec")
    asset_intake.change(aid, notes="链接换了")
    assert asset_intake.risk(rid)["in_force"] and asset_intake.lapsed_approvals(aid) == []
    asset_intake.change(aid, model="new")
    assert not asset_intake.risk(rid)["in_force"]


@pytest.mark.parametrize("state", ["suspended", "rejected"])
def test_a_synchronisation_does_not_keep_a_decision_against_the_asset_quiet(three, state):
    aid = asset_intake.add(CARD)
    asset_intake.approve(aid, "sec")
    asset_intake.set_state(aid, state, "sec")
    asset_intake.change(aid, **CARD)
    assert not asset_intake.approved(aid)


# ---------- B. a date is a day in UTC (attack: test_every_date_is_counted_in_one_zone) ----------

def test_a_deadline_says_the_hour_and_what_is_left(three, person, monkeypatch):
    from inspection_runtime import state_store
    now = state_store.timestamp("2027-01-09T00:30")
    monkeypatch.setattr(state_store.time, "time", lambda: now)
    assert state_store.day_ends("2027-01-09") == "2027-01-10 00:00 UTC 到期，还剩 23.5 小时" and "已经到期" in state_store.day_ends("2027-01-08")
    aid = asset_intake.add(CARD | {"policy_gateway": False})
    asset_intake.accept_risk(aid, "AGT-07", "试点", "人工", "sec", 1)
    assert "2027-01-11 00:00 UTC 到期，还剩 47.5 小时" in person("ai-asset-registry", "due")[1]

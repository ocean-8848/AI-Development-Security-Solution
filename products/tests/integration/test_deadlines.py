"""IAM-01, GOV-07, GOV-11: one deadline has one answer at one moment, whatever the time zone of the host."""
import time
from datetime import datetime, timedelta, timezone

import pytest

from ai_asset_registry import asset_intake
from human_approval import reviewers
from inspection_runtime.state_store import db, today
from security_policies import coding_rules
from tool_gateway import call_gateway
from tool_testing.answers import REASONS
from tool_testing.scenes.plain import zone  # noqa: F401 - fixtures
from tool_testing.people import seed

CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}


@pytest.fixture
def staff():
    for p, r in (("sec", "security"), ("biz", "business"), ("own", "business"), ("ann", "employee")):
        seed(p, p, r, f"010-{p}", "correct horse battery")


ZONES = ["Pacific/Kiritimati", "Asia/Shanghai", "UTC", "America/New_York", "Pacific/Honolulu"]


def at(monkeypatch, text):
    t = datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp()
    monkeypatch.setattr(time, "time", lambda: t)


MOMENTS = ["2027-03-01T00:00:00", "2027-03-01T09:59:59", "2027-03-01T12:00:00", "2027-03-01T23:59:59"]


@pytest.mark.parametrize("moment", MOMENTS)
def test_every_date_is_counted_in_one_zone(staff, zone, monkeypatch, moment):
    at(monkeypatch, moment)
    day = datetime.fromisoformat(moment).date()
    aid = asset_intake.add({**CARD, "policy_gateway": False, "owners": {"business": "own", "technical": "ann"}})
    answers = set()
    for i, z in enumerate(ZONES):
        zone(z)
        r = asset_intake.accept_risk(aid, "AGT-07", "试点", "人工", "biz", 30)
        with db() as c:
            expires = c.execute("SELECT expires FROM risks WHERE id=?", (r,)).fetchone()[0]
            c.execute("UPDATE risks SET expires=? WHERE id=?", (day.isoformat(), r))
        in_force_day = asset_intake.risk(r)["expires"] >= today().isoformat()
        spec = {"exceptions": [{"rule": "X", "path": "*", "until": day}]}
        call_gateway.State().reserve("a", f"t{i}", 1, 10)
        with db() as c:
            booked = c.execute("SELECT day FROM gate_spend WHERE tool=?", (f"t{i}",)).fetchone()[0]
        answers.add((today(), expires, in_force_day, coding_rules.excepted(spec, "X", "a.py"), booked, len(asset_intake.due(window=0))  - i))
    assert answers == {(day, (day + timedelta(30)).isoformat(), True, True, day.isoformat(), 1)}

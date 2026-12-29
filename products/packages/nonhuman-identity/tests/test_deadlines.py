"""IAM-01, GOV-07, GOV-11: one deadline has one answer at one moment, whatever the time zone of the host."""
import time
from datetime import datetime, timedelta, timezone

import pytest

from human_approval import reviewers
from inspection_runtime.state_store import db
from nonhuman_identity import agent_identities
from tool_testing.scenes.nonhuman_identity import bot  # noqa: F401 - fixtures
from tool_testing.scenes.plain import zone  # noqa: F401 - fixtures
from tool_testing.people import seed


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
@pytest.mark.parametrize("days_ago,ok", [(0, True), (7, True), (8, False)])
def test_the_days_of_grace_are_the_same_everywhere(staff, zone, monkeypatch, moment, days_ago, ok):
    aid, key = bot()
    at(monkeypatch, moment)
    due = (datetime.fromisoformat(moment).date() - timedelta(days_ago)).isoformat()
    with db() as c:
        c.execute("UPDATE assets SET next_review=? WHERE id=?", (due, aid))
    for z in ZONES:
        zone(z)
        try:
            agent_identities._asset_valid("bot", aid)
            got = True
        except agent_identities.IdentityError:
            got = False
        assert got is ok, z

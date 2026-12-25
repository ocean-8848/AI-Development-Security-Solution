"""IAM-01, GOV-07, GOV-11: one deadline has one answer at one moment, whatever the time zone of the host."""
import os
import time
from datetime import datetime, timedelta, timezone

import pytest
from test_governance import CARD
from test_stop_effect import bot, review, staff  # noqa: F401 - fixture

from ai_asset_registry import asset_intake
from development_review import coding_standard
from incident_response import event_detection
from inspection_runtime.state_store import db, timestamp, today
from nonhuman_identity import agent_identities
from tool_gateway import call_gateway

ZONES = ["Pacific/Kiritimati", "Asia/Shanghai", "UTC", "America/New_York", "Pacific/Honolulu"]


@pytest.fixture
def zone():
    before = os.environ.get("TZ")

    def set_(z):
        os.environ["TZ"] = z
        time.tzset()
    yield set_
    if before is None:
        os.environ.pop("TZ", None)
    else:
        os.environ["TZ"] = before
    time.tzset()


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
        answers.add((today(), expires, in_force_day, coding_standard.excepted(spec, "X", "a.py"), booked, len(asset_intake.due(window=0))  - i))
    assert answers == {(day, (day + timedelta(30)).isoformat(), True, True, day.isoformat(), 1)}


@pytest.mark.parametrize("text,seconds", [("1970-01-02T00:00:00", 86400), ("1970-01-02T08:00:00+08:00", 86400), ("1970-01-02T00:00:00+00:00", 86400)])
def test_a_time_without_a_zone_is_utc(zone, text, seconds):
    for z in ZONES:
        zone(z)
        assert timestamp(text) == seconds and event_detection._ts({"time": text}) == seconds

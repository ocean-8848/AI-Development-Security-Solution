"""IAM-01, GOV-07, GOV-11: one deadline has one answer at one moment, whatever the time zone of the host."""
import pytest

from incident_response import event_detection
from inspection_runtime.state_store import timestamp
from tool_testing.scenes.plain import zone  # noqa: F401 - fixtures

ZONES = ["Pacific/Kiritimati", "Asia/Shanghai", "UTC", "America/New_York", "Pacific/Honolulu"]


@pytest.mark.parametrize("text,seconds", [("1970-01-02T00:00:00", 86400), ("1970-01-02T08:00:00+08:00", 86400), ("1970-01-02T00:00:00+00:00", 86400)])
def test_a_time_without_a_zone_is_utc(zone, text, seconds):
    for z in ZONES:
        zone(z)
        assert timestamp(text) == seconds and event_detection._ts({"time": text}) == seconds

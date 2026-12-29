"""USE-16, GOV-07, BIZ-09: what a person approved for a time stops to count on the day they leave, and the settlement lists it."""
from nonhuman_identity import offboarding


# ---------- the list ----------

def test_every_grant_can_be_listed_and_has_a_way_out():
    assert set(offboarding.GRANTS) == {"exception", "risk", "review", "request", "triage"} and all(how for _, how in offboarding.GRANTS.values())

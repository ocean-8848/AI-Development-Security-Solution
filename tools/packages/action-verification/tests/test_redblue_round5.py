"""Red-blue round 5: each attack the red team reproduced, and the normal use the fix must still let through."""
import time

import pytest

from action_verification import out_of_band
from human_approval import reviewers
from tool_testing.people import seed

PW = "correct horse battery"


@pytest.fixture
def staff():
    for pid, role in (("req", "business"), ("fin1", "finance"), ("fin2", "finance"), ("fin3", "finance")):
        seed(pid, pid.upper(), role, f"010-{pid}", PW)


SUB = {"payee": "AcmeVendor", "account": "ACC-1", "amount": 8000}


# ---------- 4. K22: one payee, whatever the spelling ----------

@pytest.mark.parametrize("spelling", ["AcmeVendor ", "acmevendor", " ACMEVENDOR", "Ａｃｍｅ Vendor", "Acme​Vendor", "Acme-Vendor", "acme\tvendor"])
def test_frozen_payee_stays_frozen_under_any_spelling(staff, spelling):
    rid = out_of_band.request("payment", "req", "email", SUB)
    out_of_band.freeze(rid, "fin1", "suspected deepfake fraud")
    with pytest.raises(out_of_band.VerifyError, match="冻结"):
        out_of_band.request("payment", "req", "email", {**SUB, "payee": spelling})


def test_freeze_stops_open_requests_under_other_spellings(staff):
    a = out_of_band.request("payment", "req", "email", SUB)
    b = out_of_band.request("payment", "req", "email", {**SUB, "payee": "acmevendor "})
    assert sorted(out_of_band.freeze(a, "fin1", "x")) == sorted([a, b])


@pytest.mark.parametrize("spelling", ["AcmeVendor ", "acmevendor", "ACME VENDOR"])
def test_number_change_under_another_spelling_still_waits(staff, spelling):
    out_of_band.confirm_contact(out_of_band.set_contact("AcmeVendor", "010-88888888", "fin1"), "fin2")
    assert out_of_band.confirm_contact(out_of_band.set_contact(spelling, "199-ATTACKER", "fin3"), "fin1") > time.time() + 23 * 3600
    rid = out_of_band.request("payee_change", "req", "email", {"payee": "AcmeVendor", "account": "NEW"})
    assert out_of_band.contact_for(rid)["phone"] == "010-88888888"


@pytest.mark.parametrize("payee", ["", "   ", "​", 5, None])
def test_empty_or_odd_payee_is_refused(staff, payee):
    with pytest.raises(out_of_band.VerifyError):
        out_of_band.request("payment", "req", "email", {**SUB, "payee": payee})


def test_different_vendors_stay_different(staff):
    rid = out_of_band.request("payment", "req", "email", SUB)
    out_of_band.freeze(rid, "fin1", "x")
    assert out_of_band.request("payment", "req", "email", {**SUB, "payee": "AcmeVendors"})
    assert out_of_band.request("payment", "req", "email", {**SUB, "payee": "阿克米供应商"})

"""K22: who may set the number of a vendor, release a payment and freeze a payee. Each attack here used to work. The normal use beside it must still pass."""

import time

import pytest

from action_verification import out_of_band
from human_approval import reviewers
from inspection_runtime.state_store import db
from tool_testing.people import seed


PW = "correct horse battery"


@pytest.fixture
def staff():
    for pid, role in (("req", "business"), ("fin1", "finance"), ("fin2", "finance"), ("fin3", "finance"), ("emp1", "employee"),
                      ("sec1", "security")):
        seed(pid, pid.upper(), role, f"010-{pid}", PW)


SUB = {"payee": "AcmeVendor", "account": "ACC-1", "amount": 8000}


# ---------- K22 out-of-band verification: who may set numbers, release and freeze ----------

def test_employee_cannot_change_the_vendor_number(staff):
    out_of_band.confirm_contact(out_of_band.set_contact("AcmeVendor", "010-88888888", "fin1"), "fin2")
    with pytest.raises(out_of_band.VerifyError):
        out_of_band.set_contact("AcmeVendor", "199-ATTACKER", "emp1")
    with pytest.raises(reviewers.PeopleError):
        out_of_band.set_contact("AcmeVendor", "199-ATTACKER", "nonexistent_attacker")
    rid = out_of_band.request("payee_change", "req", "email", {"payee": "AcmeVendor", "account": "NEW"})
    assert out_of_band.contact_for(rid)["phone"] == "010-88888888"


def test_one_person_cannot_set_a_number_and_a_change_waits(staff):
    first = out_of_band.set_contact("AcmeVendor", "010-88888888", "fin1")
    rid = out_of_band.request("payee_change", "req", "email", {"payee": "AcmeVendor", "account": "NEW"})
    with pytest.raises(out_of_band.VerifyError, match="主数据"):  # proposed, not confirmed
        out_of_band.contact_for(rid)
    with pytest.raises(out_of_band.VerifyError):
        out_of_band.confirm_contact(first, "fin1")  # not by the person who proposed it
    with pytest.raises(out_of_band.VerifyError):
        out_of_band.confirm_contact(first, "emp1")  # not by a role without the right
    out_of_band.confirm_contact(first, "fin2")
    assert out_of_band.contact_for(rid)["phone"] == "010-88888888"  # the first number takes effect at once
    change = out_of_band.set_contact("AcmeVendor", "199-NEW", "fin3")
    assert out_of_band.confirm_contact(change, "fin1") > time.time() + 23 * 3600
    assert out_of_band.contact_for(rid)["phone"] == "010-88888888"  # a change waits for its cooling period
    with db(out_of_band.SCHEMA) as c:
        c.execute("UPDATE oob_contact_changes SET effective_at = effective_at - 25 * 3600")  # a day later
    assert out_of_band.contact_for(rid)["phone"] == "199-NEW"
    with pytest.raises(out_of_band.VerifyError):
        out_of_band.confirm_contact(change, "sec1")  # already confirmed


def _ready():
    rid = out_of_band.request("payment", "req", "video", SUB)
    out_of_band.callback(rid, "fin3", "phone", "confirmed")
    out_of_band.approve(rid, "fin1"), out_of_band.approve(rid, "fin2")
    return rid


def test_release_needs_a_person_with_the_right(staff):
    rid = _ready()
    for who in ("req", "emp1", "nonexistent_attacker"):
        with pytest.raises((out_of_band.VerifyError, reviewers.PeopleError)):
            out_of_band.release(rid, who)
    assert out_of_band.release(rid, "fin3")


def test_freeze_needs_a_known_person_with_a_reason_to(staff):
    rid = _ready()
    for who in ("nonexistent_attacker", "emp1"):
        with pytest.raises((out_of_band.VerifyError, reviewers.PeopleError)):
            out_of_band.freeze(rid, who, "dos")
    assert out_of_band.status(rid)["state"] == "waiting"
    assert out_of_band.freeze(rid, "req", "我没有发起过") == [rid]  # the requester took part in it
    other = out_of_band.request("payment", "req", "video", {**SUB, "payee": "Other"})
    assert out_of_band.freeze(other, "sec1", "疑似伪造") == [other]


def test_ticket_expires(staff):
    rid = _ready()
    t = out_of_band.release(rid, "fin1")
    with db(out_of_band.SCHEMA) as c:
        c.execute("UPDATE oob SET released_at=? WHERE id=?", (time.time() - out_of_band.TICKET_TTL_MIN * 60 - 1, rid))
    with pytest.raises(out_of_band.VerifyError, match="过期"):
        out_of_band.redeem(t, SUB)


def test_normal_payment_within_the_ticket_time(staff):
    rid = _ready()
    assert out_of_band.redeem(out_of_band.release(rid, "fin1"), SUB) == rid

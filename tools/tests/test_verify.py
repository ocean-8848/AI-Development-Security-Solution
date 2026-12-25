import time

import pytest
from conftest import approvals

from adss import people, verify
from adss.store import Audit, db

PW = "correct horse battery"


@pytest.fixture
def staff():
    for pid, role in (("req", "business"), ("fin1", "finance"), ("fin2", "finance"), ("fin3", "finance"), ("help", "helpdesk")):
        people.add(pid, pid.upper(), role, f"010-{pid}", PW)


SUB = {"payee": "ACME", "account": "ACC-1", "amount": 8000}


def ready(subject=SUB, approvers=("fin1", "fin2")):
    rid = verify.request("payment", "req", "video", subject)
    verify.callback(rid, "fin3", "phone", "confirmed")
    for a in approvers:
        verify.approve(rid, a)
    return rid


def test_happy_path_is_single_use_and_bound_to_values(staff):
    t = verify.release(rid := ready(), "fin1")
    assert approvals() == [("verified_request", rid, "fin1"), ("verified_request", rid, "fin2")]
    with pytest.raises(verify.VerifyError):
        verify.redeem(t, {**SUB, "account": "ACC-2"})
    verify.redeem(t, SUB)
    with pytest.raises(verify.VerifyError):
        verify.redeem(t, SUB)
    with pytest.raises(verify.VerifyError):
        verify.redeem(t[:-2] + "xx", SUB)


def test_callback_rules(staff):
    rid = verify.request("payment", "req", "phone", {**SUB, "phone": "attacker-number"})
    assert verify.contact_for(rid)["phone"] == "010-req"
    for op, ch in (("req", "chat"), ("fin1", "phone"), ("fin1", "email"), ("fin1", "video")):
        with pytest.raises(verify.VerifyError):
            verify.callback(rid, op, ch, "confirmed")
    with pytest.raises(verify.VerifyError):  # no approval before the callback
        verify.approve(rid, "fin1")
    verify.callback(rid, "fin1", "chat", "unreachable")
    with pytest.raises(verify.VerifyError):
        verify.approve(rid, "fin1")


def test_callback_operator_cannot_also_approve(staff):
    rid = verify.request("credential_reset", "req", "chat", {"account": "req", "phone": "x"})
    verify.callback(rid, "help", "phone", "confirmed")
    with pytest.raises(verify.VerifyError, match="回拨核验的人"):
        verify.approve(rid, "help")


def test_approvals(staff):
    rid = ready(approvers=("fin1",))
    verify.approve(rid, "fin1")  # the same person does not count twice
    with pytest.raises(verify.VerifyError, match="还需 1 人"):
        verify.release(rid, "fin1")
    for who in ("req", "help"):
        with pytest.raises(verify.VerifyError):
            verify.approve(rid, who)
    big = ready({**SUB, "amount": 500_000})
    with pytest.raises(verify.VerifyError, match="还需 1 人"):
        verify.release(big, "fin1")


@pytest.mark.parametrize("amount", [-1, True, "8000", float("nan"), float("inf")])
def test_bad_amount(staff, amount):
    with pytest.raises(verify.VerifyError):
        verify.request("payment", "req", "email", {**SUB, "amount": amount})


def test_payee_change_needs_master_data_and_cooling(staff):
    rid = verify.request("payee_change", "req", "email", {"payee": "ACME", "account": "NEW"})
    with pytest.raises(verify.VerifyError, match="主数据"):
        verify.callback(rid, "fin3", "phone", "confirmed")
    verify.confirm_contact(verify.set_contact("ACME", "021-1", "fin3"), "fin2")
    verify.callback(rid, "fin3", "phone", "confirmed")
    verify.approve(rid, "fin1"), verify.approve(rid, "fin2")
    with pytest.raises(verify.VerifyError, match="冷静期"):
        verify.release(rid, "fin1")
    with db() as c:
        c.execute("UPDATE oob SET created=?", (time.time() - 25 * 3600,))
    assert verify.release(rid, "fin1")


def test_denied_callback_freezes_payee(staff):
    other = ready()
    ticket = verify.release(other, "fin1")
    rid = verify.request("payment", "req", "video", SUB)
    verify.callback(rid, "fin1", "phone", "denied")
    assert verify.status(other)["state"] == "frozen"
    with pytest.raises(verify.VerifyError):
        verify.redeem(ticket, SUB)
    with pytest.raises(verify.VerifyError, match="冻结"):
        verify.request("payment", "req", "system", SUB)
    assert Audit().read()[-1]["event"] in ("oob_redeemed", "oob_frozen")


def test_login_lockout(staff):
    assert people.authenticate("fin1", PW)
    for _ in range(5):
        assert not people.authenticate("fin1", "wrong")
    assert not people.authenticate("fin1", PW)
    assert not people.authenticate("ghost", PW)

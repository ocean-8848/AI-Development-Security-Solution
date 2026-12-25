import time

import pytest
from conftest import approvals

from action_verification import out_of_band
from inspection_runtime.state_store import Audit, db
from reviewer_directory import reviewers

PW = "correct horse battery"


@pytest.fixture
def staff():
    for pid, role in (("req", "business"), ("fin1", "finance"), ("fin2", "finance"), ("fin3", "finance"), ("help", "helpdesk")):
        reviewers.add(pid, pid.upper(), role, f"010-{pid}", PW)


SUB = {"payee": "ACME", "account": "ACC-1", "amount": 8000}


def ready(subject=SUB, approvers=("fin1", "fin2")):
    rid = out_of_band.request("payment", "req", "video", subject)
    out_of_band.callback(rid, "fin3", "phone", "confirmed")
    for a in approvers:
        out_of_band.approve(rid, a)
    return rid


def test_happy_path_is_single_use_and_bound_to_values(staff):
    t = out_of_band.release(rid := ready(), "fin1")
    assert approvals() == [("verified_request", rid, "fin1"), ("verified_request", rid, "fin2")]
    with pytest.raises(out_of_band.VerifyError):
        out_of_band.redeem(t, {**SUB, "account": "ACC-2"})
    out_of_band.redeem(t, SUB)
    with pytest.raises(out_of_band.VerifyError):
        out_of_band.redeem(t, SUB)
    with pytest.raises(out_of_band.VerifyError):
        out_of_band.redeem(t[:-2] + "xx", SUB)


def test_callback_rules(staff):
    rid = out_of_band.request("payment", "req", "phone", {**SUB, "phone": "attacker-number"})
    assert out_of_band.contact_for(rid)["phone"] == "010-req"
    for op, ch in (("req", "chat"), ("fin1", "phone"), ("fin1", "email"), ("fin1", "video")):
        with pytest.raises(out_of_band.VerifyError):
            out_of_band.callback(rid, op, ch, "confirmed")
    with pytest.raises(out_of_band.VerifyError):  # no approval before the callback
        out_of_band.approve(rid, "fin1")
    out_of_band.callback(rid, "fin1", "chat", "unreachable")
    with pytest.raises(out_of_band.VerifyError):
        out_of_band.approve(rid, "fin1")


def test_callback_operator_cannot_also_approve(staff):
    rid = out_of_band.request("credential_reset", "req", "chat", {"account": "req", "phone": "x"})
    out_of_band.callback(rid, "help", "phone", "confirmed")
    with pytest.raises(out_of_band.VerifyError, match="回拨核验的人"):
        out_of_band.approve(rid, "help")


def test_approvals(staff):
    rid = ready(approvers=("fin1",))
    out_of_band.approve(rid, "fin1")  # the same person does not count twice
    with pytest.raises(out_of_band.VerifyError, match="还需 1 人"):
        out_of_band.release(rid, "fin1")
    for who in ("req", "help"):
        with pytest.raises(out_of_band.VerifyError):
            out_of_band.approve(rid, who)
    big = ready({**SUB, "amount": 500_000})
    with pytest.raises(out_of_band.VerifyError, match="还需 1 人"):
        out_of_band.release(big, "fin1")


@pytest.mark.parametrize("amount", [-1, True, "8000", float("nan"), float("inf")])
def test_bad_amount(staff, amount):
    with pytest.raises(out_of_band.VerifyError):
        out_of_band.request("payment", "req", "email", {**SUB, "amount": amount})


def test_payee_change_needs_master_data_and_cooling(staff):
    rid = out_of_band.request("payee_change", "req", "email", {"payee": "ACME", "account": "NEW"})
    with pytest.raises(out_of_band.VerifyError, match="主数据"):
        out_of_band.callback(rid, "fin3", "phone", "confirmed")
    out_of_band.confirm_contact(out_of_band.set_contact("ACME", "021-1", "fin3"), "fin2")
    out_of_band.callback(rid, "fin3", "phone", "confirmed")
    out_of_band.approve(rid, "fin1"), out_of_band.approve(rid, "fin2")
    with pytest.raises(out_of_band.VerifyError, match="冷静期"):
        out_of_band.release(rid, "fin1")
    with db() as c:
        c.execute("UPDATE oob SET created=?", (time.time() - 25 * 3600,))
    assert out_of_band.release(rid, "fin1")


def test_denied_callback_freezes_payee(staff):
    other = ready()
    ticket = out_of_band.release(other, "fin1")
    rid = out_of_band.request("payment", "req", "video", SUB)
    out_of_band.callback(rid, "fin1", "phone", "denied")
    assert out_of_band.status(other)["state"] == "frozen"
    with pytest.raises(out_of_band.VerifyError):
        out_of_band.redeem(ticket, SUB)
    with pytest.raises(out_of_band.VerifyError, match="冻结"):
        out_of_band.request("payment", "req", "system", SUB)
    assert Audit().read()[-1]["event"] in ("oob_redeemed", "oob_frozen")


def test_login_lockout(staff):
    assert reviewers.authenticate("fin1", PW)
    for _ in range(5):
        assert not reviewers.authenticate("fin1", "wrong")
    assert not reviewers.authenticate("fin1", PW)
    assert not reviewers.authenticate("ghost", PW)

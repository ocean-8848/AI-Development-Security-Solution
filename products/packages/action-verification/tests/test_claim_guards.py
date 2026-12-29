"""Guards for controls that a product page lists under 完全做到的控制. Each test breaks when one requirement of the control is taken out of the code.

tests/claims.json says which tests guard which control. handbook/site/checks/check.mjs compares it with the product pages."""
import pytest

from action_verification import out_of_band
from inspection_runtime.state_store import db
from tool_testing.scenes.human_approval import staff  # noqa: F401 - fixtures


# ---------- K22 ----------

def test_ppl05_nobody_approves_their_own_payment(staff):
    rid = out_of_band.request("payment", "fin1", "video", {"payee": "ACME", "account": "A-1", "amount": 10})
    out_of_band.callback(rid, "fin3", "phone", "confirmed")
    with pytest.raises(out_of_band.VerifyError, match="自己的请求"):  # fin1 has the role, so only this rule stops it
        out_of_band.approve(rid, "fin1")
    assert out_of_band.approve(rid, "fin2")["approvers"] == ["fin2"]


def test_ppl05_a_changed_payee_needs_two_people(staff):
    out_of_band.confirm_contact(out_of_band.set_contact("ACME", "021-1", "fin1"), "fin2")
    rid = out_of_band.request("payee_change", "bob", "email", {"payee": "ACME", "account": "NEW"})
    out_of_band.callback(rid, "fin3", "phone", "confirmed")
    with db() as c:
        c.execute("UPDATE oob SET created=created-25*3600")
    out_of_band.approve(rid, "fin1")
    with pytest.raises(out_of_band.VerifyError, match="还需 1 人"):
        out_of_band.release(rid, "fin1")
    out_of_band.approve(rid, "fin2")
    assert out_of_band.release(rid, "fin1")

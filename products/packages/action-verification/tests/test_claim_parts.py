"""More guards for the controls that a product page lists under 完全做到的控制. A guard that only sees the whole function disappear misses the loss of a part:
a field that is asked for and not stored, a rule that holds in one of two places. Every test here failed when one such part was taken out."""
import pytest

from action_verification import out_of_band
from human_approval import reviewers
from inspection_runtime.state_store import db
from tool_testing.scenes.human_approval import staff  # noqa: F401 - fixtures


# ---------- K22 ----------

def test_ppl04_the_number_to_call_never_comes_from_the_request(staff):
    out_of_band.confirm_contact(out_of_band.set_contact("ACME", "021-1", "fin1"), "fin2")
    rid = out_of_band.request("payee_change", "bob", "email", {"payee": "ACME", "account": "NEW", "phone": "666", "callback": "666", "contact": "666"})
    assert out_of_band.contact_for(rid)["phone"] == "021-1"
    rid = out_of_band.request("credential_reset", "bob", "chat", {"account": "bob", "phone": "666"})
    assert out_of_band.contact_for(rid)["phone"] == "010-bob"


SUBJECTS = {"payment": {"payee": "ACME", "account": "A", "amount": 1}, "payee_change": {"payee": "ACME", "account": "B"}, "credential_reset": {"account": "bob"},
            "data_export": {"dataset": "crm", "records": 10}}


@pytest.mark.parametrize("kind", sorted(out_of_band.KINDS))
def test_ppl04_every_kind_of_request_waits_for_the_call(staff, kind):
    out_of_band.confirm_contact(out_of_band.set_contact("ACME", "021-1", "fin1"), "fin2")
    rid = out_of_band.request(kind, "bob", "email", SUBJECTS[kind])
    allowed = [p for p in ("fin1", "fin2", "sec", "biz2") if reviewers.get(p)["role"] in out_of_band.KINDS[kind]["roles"]]
    with pytest.raises(out_of_band.VerifyError, match="回拨核验尚未通过"):
        out_of_band.approve(rid, allowed[0])
    with db() as c:  # approvals alone, however they got there, do not open it
        c.execute("UPDATE oob SET created=created-25*3600")
        c.executemany("INSERT INTO oob_approvals VALUES(?,?,0)", [(rid, p) for p in ("sec", "biz2", "fin1", "fin2", "fin3")])
    assert out_of_band.status(rid)["missing"] == ["回拨核验"]
    with pytest.raises(out_of_band.VerifyError, match="回拨核验"):
        out_of_band.release(rid, allowed[0])


def test_ppl05_who_made_the_call_does_not_also_approve(staff):
    rid = out_of_band.request("payment", "bob", "email", SUBJECTS["payment"])
    out_of_band.callback(rid, "fin1", "phone", "confirmed")
    with pytest.raises(out_of_band.VerifyError, match="做回拨核验的人"):  # fin1 has the role and is not the requester, so only this rule stops it
        out_of_band.approve(rid, "fin1")
    assert out_of_band.approve(rid, "fin2")["approvers"] == ["fin2"]

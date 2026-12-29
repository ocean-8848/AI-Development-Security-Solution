"""Controls that a product page lists under 完全做到的控制 and that no other test covers. Remove the feature and the test must fail."""
import pytest

from action_verification import out_of_band
from human_approval import reviewers
from tool_testing.people import seed

PW = "correct horse battery"


@pytest.fixture
def staff():
    for pid, role in (("sec", "security"), ("biz", "business"), ("dev", "employee"), ("rev", "reviewer"), ("help", "helpdesk"), ("sec2", "security")):
        seed(pid, pid, role, f"010-{pid}", PW)


@pytest.mark.parametrize("kind,subject,approvers", [("credential_reset", {"account": "a"}, ["help"]), ("data_export", {"dataset": "crm", "records": 9}, ["sec", "sec2"])])
def test_ppl04_resets_and_exports_need_a_callback_and_approval(staff, kind, subject, approvers):
    rid = out_of_band.request(kind, "dev", "chat", subject)
    with pytest.raises(out_of_band.VerifyError, match="回拨"):
        out_of_band.approve(rid, approvers[0])
    out_of_band.callback(rid, "rev", "phone", "confirmed")
    with pytest.raises(out_of_band.VerifyError):
        out_of_band.release(rid, approvers[0])
    for a in approvers:
        out_of_band.approve(rid, a)
    assert out_of_band.release(rid, approvers[0])

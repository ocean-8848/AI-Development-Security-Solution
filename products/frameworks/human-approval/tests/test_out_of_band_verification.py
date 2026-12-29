import pytest

from human_approval import reviewers
from tool_testing.people import seed

PW = "correct horse battery"


@pytest.fixture
def staff():
    for pid, role in (("req", "business"), ("fin1", "finance"), ("fin2", "finance"), ("fin3", "finance"), ("help", "helpdesk")):
        seed(pid, pid.upper(), role, f"010-{pid}", PW)


def test_login_lockout(staff):
    assert reviewers.authenticate("fin1", PW)
    for _ in range(5):
        assert not reviewers.authenticate("fin1", "wrong")
    assert not reviewers.authenticate("fin1", PW)
    assert not reviewers.authenticate("ghost", PW)

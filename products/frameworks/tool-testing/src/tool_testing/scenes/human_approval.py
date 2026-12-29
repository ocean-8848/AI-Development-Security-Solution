"""What the tests of several files start with."""
import pytest

from human_approval import reviewers
from tool_testing.people import seed

PW = "correct horse battery"


@pytest.fixture
def staff():
    for pid, role in (("sec", "security"), ("biz2", "business"), ("ciso", "admin"), ("bob", "reviewer"), ("fin1", "finance"), ("fin2", "finance"), ("fin3", "finance")):
        seed(pid, pid, role, f"010-{pid}", PW)

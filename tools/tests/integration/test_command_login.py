"""Commands that change state need a login. Each attack here used to work. The normal use beside it must still pass."""

import pytest

from tool_testing.people import seed


PW = "correct horse battery"


@pytest.fixture
def staff():
    for pid, role in (("req", "business"), ("fin1", "finance"), ("fin2", "finance"), ("fin3", "finance"), ("emp1", "employee"),
                      ("sec1", "security")):
        seed(pid, pid.upper(), role, f"010-{pid}", PW)


# ---------- K22 out-of-band verification: who may set numbers, release and freeze ----------

@pytest.mark.parametrize("argv", [["action-verification", "request", "payment", "--by", "req", "--channel", "chat", "--subject", '{"payee":"A","account":"B","amount":1}'],
                                  ["action-verification", "release", "OOB-x", "--by", "fin1"], ["action-verification", "freeze", "OOB-x", "--by", "fin1", "--reason", "x"],
                                  ["reviewer-directory", "deactivate", "fin1", "--by", "fin2"]])
def test_cli_writes_need_a_login(staff, person, argv):
    code, _ = person(*argv, tty=False)
    assert code == 3

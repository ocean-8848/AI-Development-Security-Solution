"""Only an admin adds people, and the first person must be an admin. Each attack here used to work. The normal use beside it must still pass."""

import sys

import pytest

from human_approval import reviewers
from tool_testing.people import seed


PW = "correct horse battery"


@pytest.fixture
def staff():
    for pid, role in (("req", "business"), ("fin1", "finance"), ("fin2", "finance"), ("fin3", "finance"), ("emp1", "employee"),
                      ("sec1", "security")):
        seed(pid, pid.upper(), role, f"010-{pid}", PW)


# ---------- K22 out-of-band verification: who may set numbers, release and freeze ----------

def test_people_add_needs_an_admin(staff, person, monkeypatch):
    monkeypatch.setattr(reviewers.getpass, "getpass", lambda prompt="": PW)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True, raising=False)  # fin1 logs in, but is not an admin
    code, _ = person("reviewer-directory", "add", "evil", "--name", "x", "--role", "finance", "--phone", "1", "--by", "fin1")
    assert code == 3 and not [p for p in reviewers.listing() if p["id"] == "evil"]


def test_first_person_must_be_an_admin(person, monkeypatch):
    monkeypatch.setattr(reviewers.getpass, "getpass", lambda prompt="": PW)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True, raising=False)  # the admin logs in at a terminal
    assert person("reviewer-directory", "add", "f", "--name", "x", "--role", "finance", "--phone", "1")[0] == 3
    assert person("reviewer-directory", "add", "adm", "--name", "x", "--role", "admin", "--phone", "1")[0] == 0
    assert person("reviewer-directory", "add", "f", "--name", "x", "--role", "finance", "--phone", "1", "--by", "adm")[0] == 0

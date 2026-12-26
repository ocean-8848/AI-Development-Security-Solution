"""A person who forgot the passphrase gets back in, and nobody else does. At the terminal, as a person does it."""
import re

import pytest

from human_approval import reviewers
from inspection_runtime.state_store import Audit
from tool_testing.people import signed_out

OLD, NEW, NEXT = "the first passphrase", "the second passphrase", "the third passphrase"


@pytest.fixture
def ask(person, monkeypatch, capsys):
    """Run a command; the hidden answers go to getpass."""
    def run(*argv, types=()):
        answers = iter(types)
        monkeypatch.setattr(reviewers.getpass, "getpass", lambda prompt="": next(answers))
        monkeypatch.setattr("sys.stderr.isatty", lambda: True, raising=False)
        code, out = person("reviewer-directory", *argv)
        assert next(answers, None) is None
        return code, out
    return run


@pytest.fixture
def first(ask, monkeypatch):
    """The first admin of a new directory, and the code that was shown."""
    signed_out(monkeypatch)
    code, out = ask("add", "boss", "--name", "B", "--role", "admin", "--phone", "1", types=[OLD, OLD])
    assert code == 0
    reviewers.sign_out()
    return re.search(r"恢复码：(\S+)", out)[1]


def events(name):
    return [e for e in Audit().read() if e["event"] == name]


def test_the_code_works_once_and_a_new_one_takes_its_place(first, ask, tmp_path):
    code, out = ask("recover", "boss", types=[first, NEW, NEW])
    following = re.search(r"恢复码：(\S+)", out)[1]
    assert code == 0 and following != first
    assert not reviewers.authenticate("boss", OLD) and reviewers.authenticate("boss", NEW)
    assert ask("recover", "boss", types=[first, NEXT, NEXT])[0] == 3 and reviewers.authenticate("boss", NEW)
    assert ask("recover", "boss", types=[following, NEXT, NEXT])[0] == 0 and reviewers.authenticate("boss", NEXT)
    assert [(e["user"], e["how"]) for e in events("passphrase_reset")] == [("boss", "recovery_code")] * 2
    secrets = [x.encode() for code in (first, following) for x in (code, code.replace("-", ""))]
    assert not [f for f in (tmp_path / "adss").rglob("*") if f.is_file() and any(x in f.read_bytes() for x in secrets)], "only a digest is kept"


def test_guessing_the_code_locks_this_way_and_not_the_login(first):
    for _ in range(5):
        with pytest.raises(reviewers.PeopleError, match="恢复码"):
            reviewers.recover("boss", "0000-0000", NEW)
    with pytest.raises(reviewers.PeopleError):
        reviewers.recover("boss", first, NEW)
    assert reviewers.authenticate("boss", OLD) and not events("passphrase_reset")


def test_a_short_new_passphrase_does_not_use_up_the_code(first):
    with pytest.raises(reviewers.PeopleError, match="12"):
        reviewers.recover("boss", first, "short")
    assert reviewers.recover("boss", first, NEW)


def test_another_admin_lets_a_person_choose_a_new_one(first, ask):
    who = ("--name", "x", "--phone", "1", "--by", "boss")
    assert ask("add", "ann", "--role", "admin", *who, types=[OLD, OLD, OLD])[0] == 0
    assert ask("add", "dev", "--role", "employee", *who, types=[OLD, OLD, OLD])[0] == 0
    reviewers.sign_out()
    assert ask("reset-passphrase", "boss", "--by", "ann", types=[OLD, NEW, NEW])[0] == 0
    assert not reviewers.authenticate("boss", OLD) and reviewers.authenticate("boss", NEW)
    with pytest.raises(reviewers.PeopleError):  # the old code ends with the old passphrase
        reviewers.recover("boss", first, NEXT)
    assert [(e["user"], e["by"], e["how"]) for e in events("passphrase_reset")] == [("boss", "ann", "admin")]
    code, out = ask("recovery-code", "--by", "boss", types=[NEW])
    assert code == 0 and reviewers.recover("boss", re.search(r"恢复码：(\S+)", out)[1], NEXT)


def test_nobody_else_can_reset(first, ask):
    reviewers.sign_in("boss", OLD)
    reviewers.add("dev", "D", "employee", "1", OLD, by="boss")
    with pytest.raises(reviewers.PeopleError, match="自己"):
        reviewers.reset_passphrase("boss", NEW, "boss")
    reviewers.sign_out()
    with pytest.raises(reviewers.PeopleError):
        reviewers.reset_passphrase("dev", NEW, "boss")  # only a name
    reviewers.sign_in("dev", OLD)
    with pytest.raises(reviewers.PeopleError):
        reviewers.reset_passphrase("boss", NEW, "dev")
    with pytest.raises(reviewers.PeopleError):
        reviewers.recovery_code("dev")
    with pytest.raises(reviewers.PeopleError, match="admin"):
        reviewers.recover("dev", "x", NEW)


def test_who_logged_in_and_who_is_locked(first, ask):
    for _ in range(5):
        reviewers.authenticate("boss", "wrong wrong wrong")
    code, out = ask("logins")
    assert code == 0 and "锁定中：boss" in out and "命令结束就退出" in out

"""The hash chain does not see that the last lines are gone. The state database keeps how far the log went at the last verification."""
import sqlite3

import pytest

from inspection_runtime import state_store
from inspection_runtime.state_store import Audit, db, emit, home


def lines(n: int, start: int = 0) -> None:
    for i in range(start, start + n):
        emit("probe", "test", i=i)


def keep(n: int) -> None:
    p = Audit().path
    p.write_bytes(b"".join(p.read_bytes().splitlines(keepends=True)[:n]))


@pytest.mark.parametrize("harm", ["cut", "empty", "delete", "older copy", "older copy that grew again", "last line changed"])
def test_a_log_that_lost_what_was_there_is_not_intact(harm):
    lines(2)
    old = Audit().path.read_bytes()
    lines(8, 2)
    assert Audit().verify() == (10, None)
    if harm == "cut":
        keep(9)
    elif harm == "empty":
        keep(0)
    elif harm == "delete":
        Audit().path.unlink()
    elif harm == "last line changed":
        Audit().path.write_bytes(Audit().path.read_bytes().replace(b'"i":9', b'"i":8'))
    else:
        Audit().path.write_bytes(old)
    if harm == "older copy that grew again":
        lines(12, 100)
    n, bad = Audit().verify()
    assert bad == 10 and n == {"cut": 9, "empty": 0, "delete": 0, "older copy": 2}.get(harm, 14 if "grew" in harm else 10)
    lines(1)
    assert Audit().verify()[1] == 10  # a bad result is not the new normal


def test_a_log_that_only_grows_is_intact():
    assert Audit().verify() == (0, None)
    for n in (3, 6, 9):
        lines(3)
        assert Audit().verify() == Audit().verify() == (n, None)


def test_a_log_from_before_this_check_is_intact():
    lines(5)
    assert not (home() / "adss.db").exists() and Audit().verify(remember=False) == (5, None) and not (home() / "adss.db").exists()
    with db("CREATE TABLE IF NOT EXISTS other(id TEXT)"):
        pass
    assert Audit().verify(remember=False) == (5, None) and Audit().seen() is None
    assert Audit().verify() == (5, None) and Audit().seen()[0] == 5


def test_inside_the_transaction_of_a_caller():
    lines(3)
    assert Audit().verify() == (3, None)
    lines(2, 3)
    with db(write=False):
        assert Audit().verify() == (5, None)  # it can compare and not keep
    assert Audit().seen()[0] == 3
    with pytest.raises(ZeroDivisionError), db():
        assert Audit().verify() == (5, None)
        emit("probe", "test")
        1 / 0
    assert Audit().verify() == (6, None)  # rolled back: the older place is still in the file
    keep(4)
    with db(write=False):
        assert Audit().verify() == (4, 6)


def test_a_copy_at_another_place_is_checked_for_its_chain_only(tmp_path):
    lines(4)
    Audit().verify()
    p = tmp_path / "copy.jsonl"
    p.write_bytes(b"".join(Audit().path.read_bytes().splitlines(keepends=True)[:2]))
    assert Audit(p).verify() == (2, None) and Audit().verify() == (4, None)


def test_lines_that_come_while_another_one_verifies_are_no_loss(monkeypatch):
    lines(3)
    seen = Audit.seen

    def slow(self):
        was = seen(self)
        monkeypatch.setattr(Audit, "seen", seen)
        lines(2, 3)
        assert Audit().verify() == (5, None)  # another program is faster
        lines(1, 5)
        return was
    monkeypatch.setattr(Audit, "seen", slow)
    assert Audit().verify() == (6, None) and Audit().seen()[0] == 5  # the place that changed in between is left alone
    assert Audit().verify() == (6, None) and Audit().seen()[0] == 6


def test_a_new_start_needs_the_yes_of_a_person_in_the_log():
    lines(5)
    Audit().verify()
    was = Audit().seen()
    keep(2)
    yes = {"kind": "audit_log", "approver": "sec", "expected": was[0], "tail": was[1]}
    for event, fields in (("probe", yes), ("human_approval", {**yes, "expected": 4}), ("human_approval", {**yes, "tail": "0" * 64}), ("human_approval", {**yes, "kind": "pin"})):
        emit(event, "test", **fields)
        with pytest.raises(ValueError, match="没有记录"):
            state_store.start_audit_again()
    assert Audit().verify()[1] == 5
    emit("human_approval", "test", **yes)
    state_store.start_audit_again()
    assert Audit().verify() == (7, None) and Audit().seen()[0] == 7
    keep(6)
    with pytest.raises(ValueError, match="没有记录"):  # that yes was for the older place
        state_store.start_audit_again()


def test_a_finished_check_is_not_lost_while_another_program_writes(monkeypatch):
    lines(3)
    Audit().verify()
    lines(2, 3)
    monkeypatch.setattr(state_store, "LOCK_SECONDS", 0.05)
    other = sqlite3.connect(home() / "adss.db", isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    assert Audit().verify() == (5, None) and Audit().seen()[0] == 3  # the older place stays, which hides nothing that it knew
    keep(2)
    assert Audit().verify() == (2, 3)
    other.execute("ROLLBACK")
    other.close()


def test_another_error_of_the_database_is_not_swallowed(monkeypatch):
    def full(*a):
        raise sqlite3.OperationalError("disk I/O error")
    lines(3)
    monkeypatch.setattr(state_store, "_remember", full)
    with pytest.raises(sqlite3.OperationalError):
        Audit().verify()


def test_a_slower_verification_does_not_move_the_stored_place_back(monkeypatch):
    lines(3)
    Audit().verify()
    lines(2, 3)
    remember = state_store._remember

    def slow(*a):
        monkeypatch.setattr(state_store, "_remember", remember)
        lines(4, 5)
        assert Audit().verify() == (9, None)  # another program is faster
        remember(*a)
    monkeypatch.setattr(state_store, "_remember", slow)
    assert Audit().verify() == (5, None) and Audit().seen()[0] == 9

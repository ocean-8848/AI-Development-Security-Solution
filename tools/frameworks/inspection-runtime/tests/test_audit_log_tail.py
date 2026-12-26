"""The hash chain does not see that the last lines are gone. The state database keeps how far the log went at the last verification."""
import pytest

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

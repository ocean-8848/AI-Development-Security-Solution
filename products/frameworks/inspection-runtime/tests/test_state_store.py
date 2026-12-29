"""The state store: readers and writers at the same time, and files that nobody else can read. Each attack here used to work. The normal use beside it must still pass."""

import stat
import threading

import pytest

from inspection_runtime.data_types import home
from inspection_runtime.state_store import db, emit


# ---------- Shared state, SIEM grouping and ingest, egress header bytes ----------

def test_store_uses_wal_and_refuses_a_write_inside_a_read():
    with db("CREATE TABLE IF NOT EXISTS t(x)") as c:
        assert c.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    with pytest.raises(RuntimeError):
        with db(write=False):
            with db("") as c:
                c.execute("INSERT INTO t VALUES(1)")
    with db("") as c:
        with db("") as c2:  # a write inside a write still joins
            c2.execute("INSERT INTO t VALUES(2)")
    with db(write=False) as c:
        assert [r[0] for r in c.execute("SELECT x FROM t")] == [2]


def test_reader_and_writer_in_two_threads_do_not_block():
    with db("CREATE TABLE IF NOT EXISTS t(x)"):
        pass
    errors, reading, done, over = [], threading.Event(), threading.Event(), threading.Event()

    def reader():
        try:
            with db(write=False) as c:
                c.execute("SELECT count(*) FROM t").fetchone()
                reading.set()
                done.wait(60)
            over.set()
        except Exception as e:  # noqa: BLE001 - the test reports any failure
            errors.append(e)

    th = threading.Thread(target=reader)
    th.start()
    reading.wait(60)
    with db("") as c:
        c.execute("INSERT INTO t VALUES(1)")
    assert not over.is_set()  # the write is done while the other thread still reads
    done.set()
    th.join()
    assert not errors


def test_old_wide_files_are_tightened():
    p = home() / "audit.jsonl"
    emit("x", "test")
    p.chmod(0o644)
    home().chmod(0o755)
    emit("y", "test")
    assert stat.S_IMODE(p.stat().st_mode) == 0o600 and stat.S_IMODE(home().stat().st_mode) == 0o700

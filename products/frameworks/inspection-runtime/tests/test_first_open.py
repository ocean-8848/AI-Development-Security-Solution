"""Several programs that start for the first time at the same moment, such as the services of deploy/services/shared-mcp-gateway, all get the shared state."""
import multiprocessing
import os

import pytest

from inspection_runtime import state_store


def _open(folders, together, answers):
    for d in folders:
        os.environ["ADSS_HOME"] = d
        together.wait(30)
        try:
            with state_store.db("CREATE TABLE IF NOT EXISTS x(a)") as c:
                c.execute("INSERT INTO x VALUES(1)")
            answers.put("")
        except Exception as e:  # noqa: BLE001 - the test shows it
            answers.put(repr(e))


@pytest.mark.filterwarnings("ignore:.*multi-threaded.*:DeprecationWarning")
def test_programs_that_create_the_state_at_the_same_moment(tmp_path):
    folders = [str(tmp_path / str(n)) for n in range(40)]
    for d in folders:
        os.mkdir(d)
    ctx = multiprocessing.get_context("fork")
    together, answers = ctx.Barrier(8), ctx.Queue()
    ps = [ctx.Process(target=_open, args=(folders, together, answers), daemon=True) for _ in range(8)]
    for p in ps:
        p.start()
    assert {answers.get(timeout=60) for _ in range(8 * len(folders))} == {""}
    for p in ps:
        p.join(10)


def test_many_processes_can_initialize_one_state_file(tmp_path):
    folder = str(tmp_path)
    ctx = multiprocessing.get_context("fork")
    together, answers = ctx.Barrier(12), ctx.Queue()
    ps = [ctx.Process(target=_open, args=([folder], together, answers), daemon=True) for _ in range(12)]
    for p in ps:
        p.start()
    assert {answers.get(timeout=60) for _ in ps} == {""}
    for p in ps:
        p.join(10)


def test_a_state_that_stays_locked_is_an_error(monkeypatch):
    monkeypatch.setattr(state_store, "LOCK_SECONDS", 0.2)
    path = state_store.home() / "adss.db"
    other = state_store.sqlite3.connect(path, isolation_level=None)
    other.execute("BEGIN EXCLUSIVE")
    with pytest.raises(state_store.sqlite3.OperationalError, match="locked"), state_store.db():
        pass
    other.close()

"""The gateway state moves from gate.db into the shared database. A stopped agent must stay stopped on the way."""
import sqlite3
import subprocess
import sys
import time

import pytest

from inspection_runtime.data_types import home
from inspection_runtime.state_store import db, today
from tool_gateway import call_gateway
from tool_testing.people import somebody

OLD = """CREATE TABLE approvals(id TEXT PRIMARY KEY, session TEXT, digest TEXT, detail TEXT, created REAL, status TEXT, UNIQUE(session, digest, created));
CREATE TABLE spend(day TEXT, agent TEXT, tool TEXT, total REAL, PRIMARY KEY(day, agent, tool));
CREATE TABLE killed(agent TEXT PRIMARY KEY, reason TEXT);
CREATE TABLE drills(id TEXT PRIMARY KEY, detail TEXT, why TEXT, outcome TEXT);"""


@pytest.fixture
def old():
    con = sqlite3.connect(home() / "gate.db")
    con.executescript(OLD)
    con.execute("INSERT INTO killed VALUES('bot', 'incident')")
    con.execute("INSERT INTO approvals VALUES('r1', 's', 'd1', '{\"tool\":\"pay\"}', ?, 'pending')", (time.time(),))
    con.execute("INSERT INTO approvals VALUES('r2', 's', 'd2', '{}', ?, 'approved')", (time.time(),))
    con.execute("INSERT INTO spend VALUES(?, 'a', 't', 80)", (today().isoformat(),))
    con.execute("INSERT INTO drills VALUES('r1', '{}', 'why', 'caught')")
    con.commit()
    con.close()


def child(code: str) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)


def complete() -> None:
    s = call_gateway.State()
    assert s.killed("bot") == "incident"
    assert [p[0] for p in s.pending()] == ["r1"] and s.drill_counts()["caught"] == 1
    assert s.consume("s", "d2", "a") == "r2" and s.consume("s", "d2", "a") is None  # still valid, still only once
    assert not s.reserve("a", "t", 30, 100) and s.reserve("a", "t", 20, 100)


def test_everything_moves_once(old):
    complete()
    call_gateway.State().resume("bot", somebody())
    assert call_gateway.State().killed("bot") is None, "a second import must not bring an old kill back"


@pytest.mark.parametrize("module", ["execution_control.agent_stop", "tool_gateway.call_gateway"])  # each moves its own tables
@pytest.mark.parametrize("where", ["before the new database has the rows", "after it has them"])
def test_crash_during_the_move(old, where, module):
    code = f"""
import os
from contextlib import contextmanager
import {module} as owner
from tool_gateway import call_gateway
real = owner.db
@contextmanager
def crash(*a, **k):
    with real(*a, **k) as c:
        yield c
        if {where.startswith("before")}: os._exit(9)
    os._exit(9)
owner.db = crash
call_gateway.State()"""
    p = child(code)
    assert p.wait(20) == 9
    complete()


def test_processes_that_start_together(old):
    ps = [child("from tool_gateway import call_gateway; print(call_gateway.State().killed('bot'))") for _ in range(6)]
    assert [p.communicate(timeout=30)[0].strip() for p in ps] == ["incident"] * 6
    complete()


def test_a_running_old_version_refuses_instead_of_forgetting(old):
    call_gateway.State()
    con = sqlite3.connect(home() / "gate.db")
    con.execute(OLD.split(";")[2].replace("TABLE", "TABLE IF NOT EXISTS"))  # what the old version does before every check
    with pytest.raises(sqlite3.OperationalError):
        con.execute("SELECT reason FROM killed WHERE agent IN ('bot', '*')")
    with pytest.raises(sqlite3.OperationalError):
        con.execute("INSERT OR REPLACE INTO killed VALUES('x', 'y')")


def test_kill_is_not_part_of_another_transaction():
    with db(), pytest.raises(RuntimeError):
        call_gateway.State()


def test_kill_without_a_reason_stops_the_agent():
    call_gateway.State().kill("bot", "")
    assert call_gateway.State().killed("bot")


def test_reading_does_not_wait_for_a_writer():
    s = call_gateway.State()
    with db("CREATE TABLE x(a)"):
        p = child("from tool_gateway import call_gateway; print(call_gateway.State().killed('bot'))")
        assert p.communicate(timeout=120)[0].strip() == "None"  # the lock is held until the answer is here: a reader that waits for it gives up with an error, however slow the machine is
    assert s.killed("bot") is None

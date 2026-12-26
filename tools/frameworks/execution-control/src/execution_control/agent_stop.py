"""The stop switch of an agent and the calls that run (AGT-23). Shared by the gateways, the egress proxy, the playbooks and the command line: there is one switch.

A caller asks three things: is it stopped (`killed`), a call begins (`begin`), a call ended (`end`). A command that stops or resumes is here too."""
from __future__ import annotations

import os
import secrets
import socket
import sqlite3
import time
from contextlib import closing, contextmanager

from human_approval import reviewers
from inspection_runtime.data_types import home
from inspection_runtime.state_store import db, emit, in_transaction, rows
from . import stop_reasons

SCHEMA = """CREATE TABLE IF NOT EXISTS gate_killed(agent TEXT PRIMARY KEY, reason TEXT);
CREATE TABLE IF NOT EXISTS gate_running(id TEXT PRIMARY KEY, agent TEXT, kind TEXT, host TEXT, pid INTEGER, started REAL);
CREATE TABLE IF NOT EXISTS gate_stops(agent TEXT PRIMARY KEY, issued REAL, verified REAL);
CREATE TABLE IF NOT EXISTS gate_order(seq INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, id TEXT);
CREATE INDEX IF NOT EXISTS gate_order_id ON gate_order(kind, id);"""
KILL_POLL = 1.0  # seconds between checks of the kill switch while a connection is open
STOPPED = "Kill Switch 已启用，或无法确认它的状态"
STOP_LIMIT = 300        # AGT-23: seconds from the command to the confirmed effect
NOT_STOPPED = "没有对它生效的停止命令"
STOP_WAIT = 4.0         # how long a stop command waits for the confirmation before it reports "not confirmed yet"
_COVERS = "({stop}='*' OR {agent}={stop} OR substr({agent}, 1, length({stop})+1)={stop}||':')"  # the shared gateway names its sessions <gateway>:<person>


class Stopped(RuntimeError):
    """The agent was stopped. The message is the reason."""


def covers(stop: str, agent: str) -> bool:
    """Whether a stop of `stop` holds for `agent`. The same rule as _COVERS."""
    return stop == "*" or agent == stop or agent.startswith(f"{stop}:")


def import_old_stops() -> None:
    """Move the stopped agents of gate.db, the file of an earlier version, into adss.db. The switch must survive a crash and a second process.

    gate.db stays locked until adss.db has the rows. Only then the old table goes. After a crash in between, the import runs
    again and changes nothing. The new `killed` table has no column that the old version knows: a gateway of the old version
    that still runs gets an error and refuses the call. With an empty table it would let a stopped agent through.
    """
    path = home() / "gate.db"
    if not path.exists():
        return
    with closing(sqlite3.connect(path, timeout=10, isolation_level=None)) as old:
        old.row_factory = sqlite3.Row
        waiting = lambda: old.execute("SELECT 1 FROM pragma_table_info('killed') WHERE name='agent'").fetchone()
        if not waiting():
            return
        old.execute("BEGIN EXCLUSIVE")
        if not waiting():  # another process moved the rows while this one waited for the lock
            return
        with db(SCHEMA) as c:
            c.executemany("INSERT OR IGNORE INTO gate_killed(agent, reason) VALUES(:agent, :reason)", [dict(r) for r in old.execute("SELECT * FROM killed")])
        old.execute("DROP TABLE killed")
        old.execute("CREATE TABLE killed(moved_to_adss_db TEXT)")
        old.execute("COMMIT")


class StopControl:
    """The switch, the calls that run, and the order in which both happened."""

    def __init__(self):
        if in_transaction():  # a later rollback would undo a kill
            raise RuntimeError("State 不能在未提交的事务中使用")
        import_old_stops()
        with db(write=False) as c:
            ready = c.execute("SELECT 1 FROM sqlite_master WHERE name='gate_order_id'").fetchone()
        if not ready:
            with db(SCHEMA):
                pass

    def kill(self, agent: str, reason: str, case: str = "") -> None:
        """`case`: the containment case that gives the order. Without one, a person gives it. Every reason has to be lifted before the agent runs again."""
        with db() as c:
            old = c.execute("SELECT reason FROM gate_killed WHERE agent=?", (agent,)).fetchone()
            stop_reasons.add("agent", agent, reason, case, before=old and old[0])
            c.execute("INSERT OR REPLACE INTO gate_killed VALUES(?,?)", (agent, reason))
            c.execute("INSERT OR IGNORE INTO gate_stops VALUES(?,?,NULL)", (agent, time.time()))  # a repeated command does not restart the clock
            if not old or not c.execute("SELECT 1 FROM gate_order WHERE kind='stop' AND id=?", (agent,)).fetchone():
                c.execute("DELETE FROM gate_order WHERE kind='stop' AND id=?", (agent,))
                self.number("stop", agent)
        emit("kill", "gate", agent=agent, reason=reason, case=case, account=reviewers.account())

    def resume(self, agent: str, by: str, case: str = "") -> list[str]:
        """Lift the reasons of this case, or the ones that people gave by hand. The agent runs again only when none is left. Returns the ones that are left.
        `by`: somebody of the security team, or the person at this terminal. To stop needs nobody's leave, to go on does."""
        reviewers.require_here(by, "解除停止", "security", "admin")
        with db() as c:
            if left := stop_reasons.lift("agent", agent, case):
                c.execute("UPDATE gate_killed SET reason=? WHERE agent=?", (left[-1], agent))
            else:
                c.execute("DELETE FROM gate_killed WHERE agent=?", (agent,))
                c.execute("DELETE FROM gate_stops WHERE agent=?", (agent,))
        return left

    def stop_reasons(self, agent: str) -> list[str]:
        with db():
            return stop_reasons.reasons("agent", agent)

    def killed(self, agent: str) -> str | None:
        """The reason, when this agent, the gateway that it is a session of, or everything is stopped."""
        return _reason(agent)

    def refuse_stopped(self, agent: str) -> None:
        """For a step that must see the switch inside its own transaction."""
        if reason := self.killed(agent):
            raise Stopped(reason)

    # What came first is read from gate_order, never from a clock: one number for each stop, call and request, given inside the transaction that writes it.

    def number(self, kind: str, item: str) -> None:
        with db() as c:
            c.execute("INSERT INTO gate_order(kind, id) VALUES(?,?)", (kind, item))

    def before_a_stop(self, kind: str, item: str, agent: str) -> bool:
        """Whether a stop that holds for this agent came after the item got its number. An item without a number came before every stop."""
        with db(write=False) as c:
            return bool(c.execute("SELECT 1 FROM gate_order s WHERE s.kind='stop' AND " + _COVERS.format(stop="s.id", agent=":a") +
                                  " AND s.seq>COALESCE((SELECT o.seq FROM gate_order o WHERE o.kind=:k AND o.id=:i), 0)", {"a": agent, "k": kind, "i": item}).fetchone())

    # A stop command and its effect are two moments (AGT-23). Every gateway and proxy registers a call or connection BEFORE it reads the
    # kill switch. So whatever began before the command and is not finished is in gate_running. What began later reads the switch and is refused.

    def begin(self, agent: str, kind: str) -> str:
        rid = secrets.token_hex(8)
        with db() as c:
            c.execute("INSERT INTO gate_running VALUES(?,?,?,?,?,?)", (rid, agent, kind, socket.gethostname(), os.getpid(), time.time()))
            self.number("call", rid)
        return rid

    def end(self, rid: str) -> None:
        with db() as c:
            self._forget(c, rid)

    @staticmethod
    def _forget(c, rid: str) -> None:
        c.execute("DELETE FROM gate_running WHERE id=?", (rid,))
        c.execute("DELETE FROM gate_order WHERE kind='call' AND id=?", (rid,))

    @contextmanager
    def running(self, agent: str, kind: str):
        rid = self.begin(agent, kind)
        try:
            yield
        finally:
            self.end(rid)

    def stop_effect(self, agent: str) -> dict:
        """What the stop command has reached so far: {issued, verified, left}. `verified` is the time of the first check that found nothing left,
        so it is never earlier than the real effect. To ask about an agent that nobody stopped changes nothing."""
        with db() as c:
            if not self.killed(agent):
                return {"issued": None, "verified": None, "left": [NOT_STOPPED]}
            stop = c.execute("SELECT issued, verified FROM gate_stops WHERE agent=?", (agent,)).fetchone()
            issued, verified = tuple(stop) if stop else (None, None)
            left = []
            at = c.execute("SELECT MAX(seq) FROM gate_order WHERE kind='stop' AND id=?", (agent,)).fetchone()[0]
            for r in rows(c.execute("SELECT r.*, o.seq FROM gate_running r LEFT JOIN gate_order o ON o.kind='call' AND o.id=r.id "
                                    f"WHERE {_COVERS.format(stop=':a', agent='r.agent')} ORDER BY r.started", {"a": agent})):
                if r["host"] == socket.gethostname() and not _alive(r["pid"]):
                    self._forget(c, r["id"])  # its process is gone, so the call is gone
                elif at is None or r["seq"] is None or r["seq"] < at:  # without a number, an older version wrote it: nobody knows the order
                    left.append(f"{r['kind']}仍在进行（{r['agent']}，主机 {r['host']}，进程 {r['pid']}）")
            if stop and not left and verified is None:
                verified = time.time()
                c.execute("UPDATE gate_stops SET verified=? WHERE agent=?", (verified, agent))
        return {"issued": issued, "verified": verified, "left": left}

    def confirm_stop(self, agent: str, wait: float | None = None) -> dict:
        """Wait a short time until the effect is confirmed. An open connection is cut within a second or two."""
        end = time.monotonic() + (STOP_WAIT if wait is None else wait)
        while (e := self.stop_effect(agent))["left"] and time.monotonic() < end:
            time.sleep(0.2)
        return e


def stopped(agent: str) -> str | None:
    """As StopControl().killed(), also for a step that is in a transaction of its own, where StopControl refuses to start: this only reads."""
    if not in_transaction():
        return StopControl().killed(agent)
    with db(write=False) as c:
        ready = c.execute("SELECT 1 FROM sqlite_master WHERE name='gate_killed'").fetchone()
    return _reason(agent) if ready else None


def _reason(agent: str) -> str | None:
    with db(write=False) as c:
        row = c.execute(f"SELECT reason FROM gate_killed WHERE {_COVERS.format(stop='gate_killed.agent', agent=':a')}", {"a": agent}).fetchone()
    return (row[0] or "没有写原因") if row else None


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        pass  # it exists, but belongs to somebody else
    return True


def stop_report(e: dict) -> tuple[bool, str]:
    """(confirmed, one line for people). A stop without a confirmation is never reported as done or in time."""
    if e["left"] == [NOT_STOPPED]:
        return False, f"{NOT_STOPPED}，它的请求和批准不受影响"
    if e["left"]:
        return False, f"待验证：停止命令已下达，尚未确认生效。{'；'.join(e['left'])}"
    if e["issued"] is None or e["verified"] is None:
        return False, "待验证：没有停止命令的记录"
    s = e["verified"] - e["issued"]
    return True, f"已确认生效：下达后 {s:.1f} 秒" + (f"，超过 {STOP_LIMIT // 60} 分钟，未达标（AGT-23）" if s > STOP_LIMIT else "")

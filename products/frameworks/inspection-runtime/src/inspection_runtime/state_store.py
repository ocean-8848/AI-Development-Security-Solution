"""Shared state: one SQLite file, one hash-chained audit log, one event format. Every component writes here."""
from __future__ import annotations

import hashlib
import fcntl
import json
import os
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import date, datetime, timezone
from pathlib import Path

from .data_types import home


def canonical(x) -> str:
    return json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha(data: str | bytes) -> str:
    return hashlib.sha256(data.encode("utf-8", "surrogatepass") if isinstance(data, str) else data).hexdigest()


def now_iso(t: float | None = None) -> str:
    return datetime.fromtimestamp(t if t is not None else time.time(), timezone.utc).isoformat(timespec="milliseconds")


def today(t: float | None = None) -> date:
    """The calendar day in UTC. Every deadline that is a date is counted with it, so two hosts in two time zones agree on whether it has passed."""
    return datetime.fromtimestamp(t if t is not None else time.time(), timezone.utc).date()


def timestamp(text: str) -> float:
    """Seconds since the epoch. A text without a time zone is UTC, like everything that is written here, not the zone of this host."""
    t = datetime.fromisoformat(text)
    return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp()


def day_ends(day: str) -> str:
    """For people: when something that is valid through this date ends. Alone, the date does not say which day it means in another time zone."""
    end = timestamp(day) + 86400
    left = (end - time.time()) / 3600
    return f"{today(end)} 00:00 UTC 到期，" + (f"还剩 {left:.1f} 小时" if left > 0 else "已经到期")


def new_id(prefix: str) -> str:
    return f"{prefix}-{secrets.token_hex(4)}"


_local = threading.local()
# A table whose name belongs to another component since a later version: (old name, a column that only the old table has, new name).
MOVED = [("cases", "cues", "intent_cases")]


def _move_tables(con) -> None:
    """Give the rows of an older version their new table, before anybody creates a table under the old name. Runs in the transaction of the caller."""
    for old, column, new in MOVED:
        if con.execute("SELECT 1 FROM pragma_table_info(?) WHERE name=?", (old, column)).fetchone():
            if con.execute("SELECT 1 FROM pragma_table_info(?)", (new,)).fetchone():  # a process of the older version made the old table again
                con.execute(f"INSERT OR IGNORE INTO {new} SELECT * FROM {old}")
                con.execute(f"DROP TABLE {old}")
            else:
                con.execute(f"ALTER TABLE {old} RENAME TO {new}")


LOCK_SECONDS = 10  # how long to wait for another program that writes


@contextmanager
def _startup_lock(path: Path):
    """Serialize SQLite file creation and WAL setup across processes."""
    lock = os.open(path.with_name(path.name + ".lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        os.close(lock)


def _use_wal(con) -> None:
    """WAL lets readers go on while one writer commits, so several instances on one host do not block each other. SQLite does not wait for a lock
    when it changes this mode, so programs that open a new file at the same moment would get an error: wait here."""
    end = time.monotonic() + LOCK_SECONDS
    while True:
        try:
            if con.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal":
                return
            if con.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() != "wal":
                raise RuntimeError("无法为共享状态库启用 WAL 日志模式")
            return
        except sqlite3.OperationalError as e:
            if getattr(e, "sqlite_errorcode", 0) & 0xFF != sqlite3.SQLITE_BUSY or time.monotonic() >= end:
                raise
            time.sleep(0.01)


@contextmanager
def db(schema: str = "", write: bool = True):
    """One transaction. `schema` holds the CREATE TABLE IF NOT EXISTS statements of the calling component.

    A nested call in the same thread joins the open transaction, so components can call each other.
    With write=False it only reads, and does not wait until another writer is done. A write nested in a read is refused.
    """
    if con := getattr(_local, "con", None):
        if write and not getattr(_local, "write", False):
            # A read transaction holds a shared lock; upgrading it inside the same transaction can deadlock with another writer.
            raise RuntimeError("不能在只读事务中写入：请在最外层用 db(write=True) 打开事务")
        for stmt in filter(str.strip, schema.split(";")):
            con.execute(stmt)
        yield con
        return
    path = home() / "adss.db"
    con = None
    try:
        with _startup_lock(path):
            con = sqlite3.connect(path, timeout=LOCK_SECONDS, isolation_level=None)
            con.row_factory = sqlite3.Row
            os.chmod(path, 0o600)
            con.execute(f"PRAGMA busy_timeout={int(LOCK_SECONDS * 1000)}")
            _use_wal(con)
            con.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            if write:
                _move_tables(con)
            _local.con, _local.write = con, write
            for stmt in filter(str.strip, schema.split(";")):
                con.execute(stmt)
        yield con
        con.execute("COMMIT")
    except BaseException:
        if con is not None and con.in_transaction:
            con.execute("ROLLBACK")
        raise
    finally:
        _local.con, _local.write = None, False
        if con is not None:
            con.close()


def held_open() -> sqlite3.Connection:
    """For a server with many short transactions: keep the result as long as the server runs, and use db() as always.
    While one connection is open, SQLite does not fold the write-ahead log into the file, with a disk flush, at the end of every transaction."""
    with db(write=False):
        pass
    con = sqlite3.connect(home() / "adss.db", check_same_thread=False)
    con.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchall()  # SQLite opens the file at the first use
    return con


@contextmanager
def joined(schema: str = ""):
    """The open transaction of the caller, for a step whose result must be kept or undone together with what the caller writes."""
    if not in_transaction():
        raise RuntimeError("这一步只能在调用方已经打开的事务中执行")
    with db(schema) as con:
        yield con


def in_transaction() -> bool:
    return getattr(_local, "con", None) is not None


def rows(cur) -> list[dict]:
    return [dict(r) for r in cur.fetchall()]


SEEN = "CREATE TABLE IF NOT EXISTS audit_seen(id INTEGER PRIMARY KEY CHECK(id=1), entries INTEGER, tail TEXT);"


class Audit:
    """JSON lines. Each entry holds the hash of the entry before it, so an edit breaks the chain. The chain does not show that the last lines are gone,
    so verify() keeps in adss.db how far the log went and compares the next time.

    What this does not find: lines that were written and cut between two verifications, and a change by somebody who also changes adss.db or deletes it.
    Both files stand in one directory under one account. Against that person only a copy on another computer helps."""

    def __init__(self, path: Path | None = None):
        self.path = path or home() / "audit.jsonl"

    @staticmethod
    def _last_line(f) -> bytes:
        f.seek(0, os.SEEK_END)
        pos, tail = f.tell(), b""
        while pos > 0:
            step = min(8192, pos)
            pos -= step
            f.seek(pos)
            tail = f.read(step) + tail
            if b"\n" in tail.rstrip(b"\n"):
                break
        return tail.rstrip(b"\n").rpartition(b"\n")[2]

    def write(self, **entry) -> dict:
        import fcntl
        with open(os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600), "ab+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            if os.fstat(f.fileno()).st_mode & 0o077:  # a log made by an older version: the audit log is not for other users (DET-07)
                os.fchmod(f.fileno(), 0o600)
            last = self._last_line(f)
            entry = {"time": now_iso(), **entry, "prev": sha(last) if last else ""}
            f.write(canonical(entry).encode("utf-8", "backslashreplace") + b"\n")
            f.flush()
        return entry

    def seen(self) -> tuple[int, str] | None:
        """(entries, hash of the last one) at the last good verification. None: never verified, or a file at another place, about which adss.db says nothing."""
        if self.path != home() / "audit.jsonl" or not (home() / "adss.db").exists():
            return None
        with db(write=False) as c:  # makes no table: a page that only reads asks too
            known = c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_seen'").fetchone()
            r = c.execute("SELECT entries, tail FROM audit_seen").fetchone() if known else None
        return tuple(r) if r else None

    def verify(self, remember: bool = True, compare: bool = True) -> tuple[int, int | None]:
        """Return (entries, first line that is known to be wrong or None). The line can be greater than the entries: it was there at the last verification and is gone.
        broken_text() says it in words. A good result becomes the new place to compare with, unless remember=False or the caller only reads,
        or another program holds adss.db for too long: then the older place stays, or none when this was the first verification, and the next one compares with that.
        compare=False looks at the chain in the file alone, and keeps nothing."""
        seen = self.seen() if compare else None  # before the file: what others write and verify from now on is no loss
        prev, n, same = "", 0, seen is None
        if self.path.exists():
            with open(self.path, "rb") as f:
                for n, line in enumerate(f, 1):
                    line = line.rstrip(b"\n")
                    try:
                        if json.loads(line)["prev"] != prev:
                            return n, n
                    except (ValueError, KeyError, TypeError):
                        return n, n
                    prev = sha(line)
                    same = same or (n, prev) == seen
        if not same:
            return n, seen[0]
        if remember and compare and n > (seen or (0,))[0] and self.path == home() / "audit.jsonl" and (not in_transaction() or _local.write):
            try:
                _remember(n, prev, seen)
            except sqlite3.OperationalError as e:  # the check itself is done, and its result must not be lost
                if getattr(e, "sqlite_errorcode", 0) & 0xFF != sqlite3.SQLITE_BUSY:
                    raise
        return n, None

    def read(self) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        with open(self.path, "rb") as f:
            for line in f:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
        return out


def _remember(entries: int, tail: str, was: tuple[int, str] | None) -> None:
    """Only when nobody changed the place since it was read as `was`: another verification may have gone further, or a person accepted a new log."""
    with db(SEEN) as c:
        c.execute("INSERT INTO audit_seen SELECT 1,?,? WHERE NOT EXISTS (SELECT 1 FROM audit_seen)" if was is None else "UPDATE audit_seen SET entries=?, tail=? WHERE entries=? AND tail=?",
                  (entries, tail, *(was or ())))


def start_audit_again() -> None:
    """The log was rotated or restored on purpose: the next verification starts with what is there then. This module cannot ask a person, so it wants the
    approval in the log, for exactly the place that is stored now. So nothing is forgotten without a record; who may write that record, the caller asks."""
    with db(SEEN) as c:
        seen = Audit().seen()
        if not any(isinstance(e, dict) and (e.get("event"), e.get("kind")) == ("human_approval", "audit_log") and (e.get("expected"), e.get("tail")) == seen for e in Audit().read()):
            raise ValueError("审计日志中没有记录谁接受了它变短或换过，不能重新开始比较")
        c.execute("DELETE FROM audit_seen")


def broken_text(entries: int, line: int) -> str:
    """What verify() found, for people."""
    if line > entries:
        return f"只有 {entries} 条，上次校验时至少有 {line} 条：末尾的记录被删掉，或者文件换成了旧的"
    return f"第 {line} 条" + ("对不上：它或它前面的记录被改过" if line == entries else "和上次校验时不同：文件被换过，或者被重写过")


def emit(event: str, component: str, **fields) -> dict:
    """Write one event. Free text and arguments must be redacted by the caller before they get here."""
    return Audit().write(event=event, component=component, **fields)

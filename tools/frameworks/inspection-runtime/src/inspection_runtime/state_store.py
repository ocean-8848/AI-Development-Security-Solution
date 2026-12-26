"""Shared state: one SQLite file, one hash-chained audit log, one event format. Every component writes here."""
from __future__ import annotations

import hashlib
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
    con = sqlite3.connect(path, timeout=LOCK_SECONDS, isolation_level=None)
    con.row_factory = sqlite3.Row
    try:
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
        if con.in_transaction:
            con.execute("ROLLBACK")
        raise
    finally:
        _local.con, _local.write = None, False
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


class Audit:
    """JSON lines. Each entry holds the hash of the entry before it, so an edit breaks the chain."""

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

    def verify(self) -> tuple[int, int | None]:
        """Return (entries, first broken line or None)."""
        prev, n = "", 0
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


def emit(event: str, component: str, **fields) -> dict:
    """Write one event. Free text and arguments must be redacted by the caller before they get here."""
    return Audit().write(event=event, component=component, **fields)

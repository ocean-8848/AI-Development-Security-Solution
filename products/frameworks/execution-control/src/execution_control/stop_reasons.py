"""Why something is stopped. Two incidents can stop the same agent, secret or model; it runs again only after every reason was lifted.

The component that owns the thing keeps the switch itself and asks here before it switches back on. A reason belongs to a containment case,
or to a person who used the command of the component (case ""). Every call joins the transaction that changes the switch.
"""
from __future__ import annotations

from inspection_runtime.state_store import joined

SCHEMA = "CREATE TABLE IF NOT EXISTS stop_reasons(kind TEXT, item TEXT, case_id TEXT, reason TEXT, PRIMARY KEY(kind, item, case_id, reason))"


def add(kind: str, item: str, reason: str, case: str = "", before: str | None = None) -> None:
    """`before`: the reason that the switch had already. A stop from an older version has no reason here, so it gets one before the next is added."""
    with joined(SCHEMA) as c:
        if before is not None and not reasons(kind, item):
            c.execute("INSERT INTO stop_reasons VALUES(?,?,?,?)", (kind, item, before if before.startswith("CASE-") else "", before))
        c.execute("INSERT OR IGNORE INTO stop_reasons VALUES(?,?,?,?)", (kind, item, case, reason))


def lift(kind: str, item: str, case: str = "") -> list[str]:
    """Take back the reasons of this case, or the ones that people gave by hand. Returns what still stops the item."""
    with joined(SCHEMA) as c:
        c.execute("DELETE FROM stop_reasons WHERE kind=? AND item=? AND case_id=?", (kind, item, case))
    return reasons(kind, item)


def reasons(kind: str, item: str) -> list[str]:
    with joined(SCHEMA) as c:
        return [r["reason"] or "没有写原因" for r in c.execute("SELECT reason FROM stop_reasons WHERE kind=? AND item=? ORDER BY rowid", (kind, item))]


def clear(kind: str, item: str) -> None:
    """The thing itself was replaced, for example a secret that got a new value."""
    with joined(SCHEMA) as c:
        c.execute("DELETE FROM stop_reasons WHERE kind=? AND item=?", (kind, item))

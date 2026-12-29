"""K34 decoys: the only place that writes the event `decoy_contact`. One event for each decoy, credential, step, visitor and day, so that an alert never gets a second event."""
from __future__ import annotations

import time

from inspection_runtime.state_store import Audit, canonical, db, emit, sha, today

SCHEMA = "CREATE TABLE IF NOT EXISTS decoy_contacts(event_id TEXT PRIMARY KEY, decoy TEXT, credential TEXT, step TEXT, visitor TEXT, day TEXT, level TEXT, at REAL);"
KEY = ("decoy", "credential", "step", "visitor", "day")


def contact(decoy: str, step: str, level: str, day: str, *, credential: str = "", visitor: str = "", source: str = "", reported_by: str = "decoy", where: str = "",
            known: bool = False, count: int = 1, first_seen: float = 0, last_seen: float = 0) -> dict:
    """`source_reported_by`: the decoy may lie about the address, a log of our own system is better evidence."""
    return {"decoy": decoy, "credential": credential, "step": step, "visitor": visitor, "day": day, "level": level, "source": source, "source_reported_by": reported_by,
            "where": where, "known": known, "count": count, "first_seen": int(first_seen), "last_seen": int(last_seen)}


def record(contacts: list[dict]) -> list[dict]:
    """Write the new ones and return them. The log is asked too: when a run stopped after the event and before the end of the transaction, only the log knows."""
    new, logged = [], None
    with db(SCHEMA) as c:
        for x in contacts:
            eid = "DE-" + sha(canonical([x[k] for k in KEY]))[:24]
            if c.execute("SELECT 1 FROM decoy_contacts WHERE event_id=?", (eid,)).fetchone():
                continue
            if logged is None:
                logged = {e.get("event_id") for e in Audit().read() if isinstance(e, dict) and e.get("event") == "decoy_contact"}
            if eid not in logged:
                emit("decoy_contact", "decoys", event_id=eid, **x)
            c.execute("INSERT INTO decoy_contacts VALUES(?,?,?,?,?,?,?,?)", (eid, *(x[k] for k in KEY), x["level"], time.time()))
            new.append(x)
    return new


def visitors(decoy: str, step: str, day: str) -> set[str]:
    """Who has an event of their own for this step on this day."""
    with db(SCHEMA) as c:
        return {r["visitor"] for r in c.execute("SELECT visitor FROM decoy_contacts WHERE decoy=? AND step=? AND day=?", (decoy, step, day))}


def last_found(credential: str) -> str:
    """The last day on which this credential gave an alert, or ""."""
    with db(SCHEMA) as c:
        at = c.execute("SELECT max(at) FROM decoy_contacts WHERE credential=?", (credential,)).fetchone()[0]
    return today(at).isoformat() if at else ""

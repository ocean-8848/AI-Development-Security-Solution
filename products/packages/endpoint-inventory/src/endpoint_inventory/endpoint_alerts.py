"""K02 What is wrong with a computer now. An event is written when it starts, not again on every day on which it goes on."""
from __future__ import annotations

import time

from inspection_runtime.state_store import db, emit

SCHEMA = "CREATE TABLE IF NOT EXISTS endpoint_flags(rule TEXT, device TEXT, subject TEXT, since REAL, PRIMARY KEY(rule, device, subject));"


def update(event: str, rules: tuple[str, ...], found: list[dict]) -> int:
    """`found`: everything that is wrong now under these rules, each with rule, device, user, subject and severity. Returns how many are new."""
    now, new = {(x["rule"], x["device"], x["subject"]): x for x in found}, 0
    with db(SCHEMA) as con:
        old = {(r["rule"], r["device"], r["subject"]) for rule in rules for r in con.execute("SELECT * FROM endpoint_flags WHERE rule=?", (rule,))}
        con.executemany("DELETE FROM endpoint_flags WHERE rule=? AND device=? AND subject=?", sorted(old - now.keys()))
        for key in sorted(now.keys() - old):
            con.execute("INSERT INTO endpoint_flags VALUES(?,?,?,?)", (*key, time.time()))
            x, new = now[key], new + 1
            if event == "endpoint_silent":
                emit("endpoint_silent", "shadow", device=x["device"], user=x["user"], severity=x["severity"], reason=x["subject"])
            elif event == "endpoint_unread":
                emit("endpoint_unread", "shadow", device=x["device"], user=x["user"], severity=x["severity"], reason=x["subject"])
            else:
                emit("gateway_bypass", "shadow", device=x["device"], user=x["user"], rule=x["rule"], subject=x["subject"], severity=x["severity"])
    return new

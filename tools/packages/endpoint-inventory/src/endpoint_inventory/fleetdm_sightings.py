"""K02 What the saved results of Fleet say over time. Every table of every computer has its own time. What a table did not answer is unknown for that table only,
and only the source that saw an item, asked again later, can say that it is gone. No database here: snapshot_history gives the batches."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable

from inspection_runtime.state_store import timestamp


def moment(text: str) -> float:
    """"" is the time of a result that has none: older than everything."""
    return timestamp(text) if text else 0.0


def absent(report: dict, row: dict) -> bool:
    """Whether an item that is not in this report is gone. `row`: how it was seen last. A complete snapshot does not say that it read what Fleet reads, so for an item of Fleet its tables have to answer again."""
    if report["devices"].get(row["device"]) != "complete":
        return False
    if row.get("source") != "fleet":
        return True
    now, seen = report.get("fleet", {}).get(row["device"], {}), row.get("fleet") or {}
    return bool(seen) and all(t in now and moment(now[t]) > moment(at) for t, at in seen.items())


def newest(before: dict | None, row: dict) -> dict:
    """This row, with the newest time of each table that ever saw the item: an older export can be imported later."""
    times = dict((before or {}).get("fleet") or {})
    for t, at in (row.get("fleet") or {}).items():
        times[t] = max(times.get(t, ""), at, key=moment)
    return row | ({"fleet": times} if times else {})


def collect(reports: Iterable[dict]) -> tuple[dict[str, dict[str, str]], list[dict]]:
    """({computer: {table: time of its newest result}}, every item that Fleet has seen). `last`: a table that saw it has no newer result without it. `seen`: the newest time for which that is so."""
    tables: dict[str, dict[str, str]] = defaultdict(dict)
    items: dict[str, dict[tuple, dict]] = defaultdict(dict)
    for data in reports:
        for r in data["observations"]:
            if r.get("fleet"):
                x = items[r["device"]].setdefault((r["client"], r["key"]), dict(device=r["device"], client=r["client"], key=r["key"], first=0.0, times={}, without={}))
                x["user"] = r["user"] or ""
                for t, at in r["fleet"].items():
                    x["first"] = x["first"] or moment(at)
                    x["times"][t] = max(x["times"].get(t, 0.0), moment(at))
        for device, results in data.get("fleet", {}).items():
            for t, at in results.items():
                if t not in tables[device] or moment(at) > moment(tables[device][t]):
                    tables[device][t] = at
                for x in items[device].values():
                    if moment(at) > x["times"].get(t, float("inf")):  # an item of this result has its time already
                        x["without"][t] = max(x["without"].get(t, 0.0), moment(at))
    out = []
    for x in (x for of in items.values() for x in of.values()):
        times, without = x.pop("times"), x.pop("without")
        standing = [at for t, at in times.items() if at >= without.get(t, 0.0)]
        out.append(x | dict(last=bool(standing), seen=max(standing or times.values())))
    return dict(tables), out

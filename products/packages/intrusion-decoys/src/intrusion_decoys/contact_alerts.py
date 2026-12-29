"""K34 decoys: reads what a decoy counted and decides what is worth an alert. A decoy that was taken over can write anything into its files, so each value is checked, and the level comes from our own configuration."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import stat
import sys
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from inspection_runtime.state_store import db, rows, today
from . import contact_events, decoy_credentials
from .decoy_bundle import CLIENTS, Site, load

SCHEMA = """CREATE TABLE IF NOT EXISTS decoy_sessions(decoy TEXT, id TEXT, source TEXT, first REAL, last REAL, requests INTEGER, bytes_sent INTEGER, steps TEXT, list_pages INTEGER, moves INTEGER,
 level INTEGER, known_client TEXT, PRIMARY KEY(decoy, id));
CREATE TABLE IF NOT EXISTS decoy_counts(decoy TEXT, hour TEXT, step TEXT, count INTEGER, others INTEGER, sources TEXT, PRIMARY KEY(decoy, hour, step));"""
# step → (level on an internal decoy, level on a public one). None: only in the report
LEVELS = {"touched": ("medium", None), "followed": ("high", None), "inner": ("high", "medium"), "placed": ("critical", "critical")}
LIMITS = ("connections", "rate", "egress", "sessions", "detail")
OTHERS, VISITORS = "其他来源", 20  # how many visitors get an alert of their own for one step on one day
STATE_BYTES, SESSION_BYTES = 1_000_000, 11_000_000
OLD, AHEAD, HOURS = 600, 300, 50  # seconds without a new state.json; how far the clock of the decoy may be ahead; how old an hour may be, two more than the decoy keeps
QUIET = 900                       # seconds without a probe
KEEP_DAYS, SESSION_DAYS, SESSIONS_A_DAY = 180, 7, 40_000
MOST = 10**12
number = lambda x: type(x) is int and 0 <= x <= MOST


class Unreadable(ValueError):
    """The text is ours: what a decoy wrote never goes into it."""


def _file(folder: Path, name: str, limit: int) -> bytes | None:
    """The content of a plain file, None when there is none. Does not follow a link and does not wait for a pipe."""
    try:
        fd = os.open(folder / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError:
        raise Unreadable(f"{name} 是链接，或没有权限读取") from None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise Unreadable(f"{name} 不是普通文件")
    with open(fd, "rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise Unreadable(f"{name} 太大")
    return data


def _json(data: bytes | str, name: str) -> dict:
    try:
        d = json.loads(data)
    except (ValueError, RecursionError):
        d = None
    if not isinstance(d, dict):
        raise Unreadable(f"{name} 不是有效的 JSON")
    return d


def _source(x: object) -> bool:
    try:
        return isinstance(x, str) and str(ipaddress.ip_network(x)).removesuffix("/32") == x
    except ValueError:
        return False


def _seen(x: object, begin: float, end: float) -> bool:
    return isinstance(x, dict) and set(x) == {"first", "last", "count"} and all(map(number, x.values())) and begin <= x["first"] <= x["last"] <= end and x["count"] > 0


def _state(d: dict, name: str, placed: dict, now: float, wrong: set[str]) -> dict:
    """The part of state.json that is valid. What is not goes into `wrong`, in our own words."""
    if d.get("version") != 1 or d.get("decoy") != name or not number(d.get("written")) or d["written"] > now + AHEAD or not number(d.get("last_probe")) or d["last_probe"] > now + AHEAD:
        raise Unreadable("state.json 的版本、名称或时间无效")
    if set(d) != {"version", "decoy", "written", "last_probe", "limits", "hours"}:
        wrong.add("state.json 有多余或缺少的字段")
    oldest, out = d["written"] - (HOURS + 1) * 3600, {"written": d["written"], "last_probe": d["last_probe"], "limits": {}, "hours": []}
    for key, x in _pairs(d.get("limits"), "limits", wrong):
        if key in LIMITS and _seen(x, oldest, now + AHEAD):
            out["limits"][key] = x
        else:
            wrong.add("state.json 的 limits 中有无效的一项")
    for hour, steps in _pairs(d.get("hours"), "hours", wrong):
        begin = _begin(hour)
        if begin is None or not oldest <= begin <= now + AHEAD:
            wrong.add("state.json 有无效的小时")
            continue
        for step, x in _pairs(steps, "hours", wrong):
            base, _, credential = step.partition(":")
            if (step in LEVELS and step != "placed" or base == "placed" and credential in placed) and isinstance(x, dict) and set(x) == {"count", "others", "sources"} and number(x["count"]) \
                    and number(x["others"]) and isinstance(x["sources"], dict) and len(x["sources"]) <= VISITORS:
                valid = {s: v for s, v in x["sources"].items() if _source(s) and _seen(v, begin, begin + 3600)}
                if len(valid) < len(x["sources"]):
                    wrong.add("state.json 有无效的来源")
                out["hours"].append((hour, begin, base, credential, x | {"sources": valid}))
            else:
                wrong.add("state.json 有无效的步骤")
    return out


def _begin(hour: str) -> float | None:
    try:
        at = datetime.strptime(hour, "%Y-%m-%dT%H")
    except ValueError:
        return None
    return at.replace(tzinfo=timezone.utc).timestamp() if at.strftime("%Y-%m-%dT%H") == hour else None


def _pairs(x: object, what: str, wrong: set[str]) -> list[tuple]:
    if isinstance(x, dict):
        return sorted(x.items())
    wrong.add(f"state.json 的 {what} 无效")
    return []


SESSION = ("id", "source", "first", "last", "requests", "bytes_sent", "steps", "list_pages", "moves", "level", "known_client")


def _session(line: str, now: float) -> dict | None:
    try:
        s = json.loads(line)
    except (ValueError, RecursionError):
        return None
    ok = isinstance(s, dict) and set(s) == set(SESSION) and isinstance(s["id"], str) and re.fullmatch(r"S-[0-9a-f]{8}", s["id"]) and _source(s["source"]) \
        and all(number(s[k]) for k in ("first", "last", "requests", "bytes_sent", "list_pages", "moves", "level")) and now - (SESSION_DAYS + 2) * 86400 <= s["first"] <= s["last"] <= now + AHEAD \
        and s["level"] <= 3 and isinstance(s["steps"], list) and len(s["steps"]) <= len(LEVELS) and all(isinstance(x, str) and x in LEVELS for x in s["steps"]) \
        and isinstance(s["known_client"], str) and s["known_client"] in ("", *CLIENTS)
    return s if ok else None


def _contacts(site: Site, state: dict, placed: dict) -> list[dict]:
    """What gets an event. On an internal decoy each of the first visitors of a day has their own, everything else is one for the day."""
    out, own = [], {}
    for hour, begin, step, credential, x in state["hours"]:
        day, level = hour[:10], LEVELS[step][site.public]
        make = lambda **more: contact_events.contact(site.name, step, day=day, **{"level": level, "credential": credential, "where": placed.get(credential, ""), **more})
        who = {s: site.registered(s, day) for s in x["sources"]}
        # Of a registered scanner only that it used a credential counts, and one that lies elsewhere counts in full
        counted = {s: v for s, v in x["sources"].items() if step in ("inner", "placed") or not who[s]}
        if not level:
            continue
        if step == "placed" or site.public:
            if x["count"]:  # also when no source of it was valid
                first = next(iter(counted), "")
                out.append(make(source=first, known=bool(first and who[first]), count=max(1, x["count"]), first_seen=min((v["first"] for v in counted.values()), default=begin),
                                last_seen=max((v["last"] for v in counted.values()), default=begin)))
            continue
        mine, rest = own.setdefault((step, day), contact_events.visitors(site.name, step, day) - {OTHERS}), x["others"]
        for s, v in counted.items():
            if s in mine or len(mine) < VISITORS:
                mine.add(s)
                out.append(make(visitor=s, source=s, known=bool(who[s]), level="medium" if who[s] else level, count=v["count"], first_seen=v["first"], last_seen=v["last"]))
            elif not who[s]:
                rest += v["count"]
        if rest:
            out.append(make(visitor=OTHERS, count=rest, first_seen=begin, last_seen=begin))
    return out


def _health(site: Site, state: dict | None, wrong: set[str], broken: bool, now: float) -> list[dict]:
    """Whether the decoy itself works."""
    day, out = today(now).isoformat(), []
    say = lambda step, where, day=day, first=now, last=now, count=1: out.append(contact_events.contact(site.name, step, "medium", day, where=where, count=count, first_seen=first, last_seen=last))
    if wrong:
        say("unreadable", "；".join(sorted(wrong)))
    if state is None:
        if not broken:
            say("silent", "没有 state.json")
        return out
    if now - state["written"] > OLD:
        say("silent", f"state.json 超过 {OLD // 60} 分钟没有更新")
    elif now - state["last_probe"] > QUIET:
        say("silent", f"超过 {QUIET // 60} 分钟没有收到验证请求")
    days = {}
    for name, x in state["limits"].items():
        days.setdefault(today(x["first"]).isoformat(), {})[name] = x
    for d, found in sorted(days.items()):
        say("limited", "、".join(sorted(found)), d, min(x["first"] for x in found.values()), max(x["last"] for x in found.values()), sum(x["count"] for x in found.values()))
    return out


def _keep(c, site: Site, state: dict | None, sessions: list[dict], now: float) -> None:
    """For the report."""
    put = ("INSERT INTO decoy_counts VALUES(?,?,?,?,?,?) ON CONFLICT DO UPDATE SET count=excluded.count, others=excluded.others, sources=excluded.sources WHERE excluded.count>=count")
    for hour, _, step, credential, x in state["hours"] if state else ():
        sources = {s: v | {"known": site.registered(s, hour[:10])} for s, v in x["sources"].items()}
        c.execute(put, (site.name, hour, f"{step}:{credential}" if credential else step, x["count"], x["others"], json.dumps(sources, ensure_ascii=False)))
    for name, x in state["limits"].items() if state else ():
        c.execute(put, (site.name, today(x["first"]).isoformat(), f"limit:{name}", x["count"], 0, "{}"))
    room = {}
    for s in sessions:
        day = today(s["last"]).isoformat()
        if day not in room:
            begin = datetime.fromisoformat(day).replace(tzinfo=timezone.utc).timestamp()
            room[day] = SESSIONS_A_DAY - c.execute("SELECT count(*) FROM decoy_sessions WHERE decoy=? AND last>=? AND last<?", (site.name, begin, begin + 86400)).fetchone()[0]
        if room[day] > 0:  # a decoy that was taken over could send new ones all the time
            room[day] -= c.execute("INSERT OR IGNORE INTO decoy_sessions VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (site.name, *(json.dumps(s[k]) if k == "steps" else s[k] for k in SESSION))).rowcount
    c.execute("DELETE FROM decoy_sessions WHERE last<?", (now - KEEP_DAYS * 86400,))
    c.execute("DELETE FROM decoy_counts WHERE hour<?", ((today(now) - timedelta(days=KEEP_DAYS)).isoformat(),))


def collect(site: Site, folder: Path, now: float | None = None) -> tuple[list[dict], list[str]]:
    """(the new contacts, what could not be read). Running it again, also after it was cut off, gives no event twice."""
    now, wrong, state, broken, sessions = now or time.time(), set(), None, False, []
    os.listdir(folder)  # an error, when the folder is not there: nothing was fetched
    placed = decoy_credentials.placed_for(site.name)
    try:
        if (data := _file(folder, "state.json", STATE_BYTES)) is not None:
            state = _state(_json(data, "state.json"), site.name, placed, now, wrong)
    except Unreadable as e:
        broken = True
        wrong.add(str(e))
    for back in range(SESSION_DAYS + 1):
        name = f"sessions-{(today(now) - timedelta(days=back)).isoformat()}.jsonl"
        try:
            found = [_session(line, now) for line in (_file(folder, name, SESSION_BYTES) or b"").decode("utf-8", "replace").splitlines()]
        except Unreadable as e:
            wrong.add(str(e))
            continue
        sessions += [s for s in found if s]
        if None in found:
            wrong.add(f"{name} 有无效的行")
    with db(SCHEMA) as c:
        _keep(c, site, state, sessions, now)
        return contact_events.record((_contacts(site, state, placed) if state else []) + _health(site, state, wrong, broken, now)), sorted(wrong)


# ---------- for the report ----------

def counts(decoy: str, day: str) -> list[dict]:
    with db(SCHEMA) as c:
        found = rows(c.execute("SELECT hour, step, count, others, sources FROM decoy_counts WHERE decoy=? AND substr(hour, 1, 10)=? ORDER BY hour, step", (decoy, day)))
    return [r | {"sources": json.loads(r["sources"])} for r in found]


def session(decoy: str, sid: str) -> dict | None:
    with db(SCHEMA) as c:
        r = c.execute("SELECT * FROM decoy_sessions WHERE decoy=? AND id=?", (decoy, sid)).fetchone()
    return {**r, "steps": json.loads(r["steps"])} if r else None


def sessions_of(decoy: str, day: str) -> list[dict]:
    begin = datetime.combine(date.fromisoformat(day), datetime.min.time(), timezone.utc).timestamp()
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT id, source, first, last, requests FROM decoy_sessions WHERE decoy=? AND last>=? AND last<? ORDER BY first", (decoy, begin, begin + 86400)))


def arguments(p) -> None:
    p.add_argument("config", type=Path)
    p.add_argument("folder", type=Path, help="取回的事件目录")
    p.set_defaults(fn=run)


def run(a) -> int:
    site = load(a.config)
    new, wrong = collect(site, a.folder)
    for x in new:
        print(f"{x['level']:<10}{x['step']}  {x['credential'] or x['visitor'] or x['source'] or '-'}  {x['day']}  {x['where']}".rstrip())
    if wrong:
        print(f"没有读入：{'；'.join(wrong)}", file=sys.stderr)
    print(f"{site.name}：{len(new)} 个新事件")
    return int(bool(new))

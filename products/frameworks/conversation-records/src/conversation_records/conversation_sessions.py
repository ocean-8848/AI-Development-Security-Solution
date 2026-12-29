"""K06 sessions: which messages of a request are new, which result belongs to which tool call, and one intent event per call.

A client sends the whole history again with every request. Only keyed hashes of it are kept here, never the text.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import time
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from inspection_runtime.local_keys import derive
from inspection_runtime.state_store import canonical, db, emit, new_id, now_iso, rows
from security_policies import tool_call_intent
from security_policies.redaction import redact_sensitive

SCHEMA = """CREATE TABLE IF NOT EXISTS sess(id TEXT PRIMARY KEY, user TEXT, agent TEXT, given TEXT, inferred INTEGER, segment INTEGER, turns INTEGER, first REAL, last REAL);
CREATE TABLE IF NOT EXISTS sess_heads(head TEXT PRIMARY KEY, sess TEXT);
CREATE TABLE IF NOT EXISTS sess_seen(sess TEXT, digest TEXT, PRIMARY KEY(sess, digest));
CREATE TABLE IF NOT EXISTS intents(id TEXT PRIMARY KEY, sess TEXT, user TEXT, agent TEXT, turn INTEGER, call_id TEXT, args TEXT, tool TEXT, action TEXT, target TEXT,
 asset TEXT, level TEXT, stage TEXT, initiator TEXT, result TEXT, verdict TEXT, norm TEXT, at REAL);
CREATE TABLE IF NOT EXISTS sess_turns(id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS sess_records(id TEXT PRIMARY KEY, at REAL);
CREATE TABLE IF NOT EXISTS sess_calls(sess TEXT, action TEXT, asset TEXT, target TEXT);
CREATE INDEX IF NOT EXISTS sess_calls_sess ON sess_calls(sess);
CREATE TABLE IF NOT EXISTS sess_withheld(turn TEXT, id TEXT PRIMARY KEY, sess TEXT);
CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY, until REAL, box BLOB);
CREATE INDEX IF NOT EXISTS intents_user ON intents(user, at);
CREATE INDEX IF NOT EXISTS intents_at ON intents(at);
CREATE INDEX IF NOT EXISTS sess_last ON sess(last);
CREATE INDEX IF NOT EXISTS evidence_until ON evidence(until);
CREATE INDEX IF NOT EXISTS sess_records_at ON sess_records(at);
CREATE INDEX IF NOT EXISTS intents_call ON intents(sess, call_id)"""
EVENT_DAYS = 90  # intent events and the hashes of a session. The pieces of a talk have a limit of their own, `evidence_days`
_FAILED = re.compile(r"exit(?:ed with)?[ _]?(?:code|status)[\"']?\s*[:=]?\s*[1-9]|command not found|traceback \(most recent|permission denied|(?:^|\n)\s*(?:error|fatal|错误)\b\s*[:：]|"
                     r"ADSS 拒绝|\"(?:is_?error|isError)\":\s*true", re.I)
_NOTE = re.compile(r"<system-reminder>.*?</system-reminder>", re.S)  # a client adds project files here; the person did not say them
_DONE = re.compile(r"exit(?:ed with)?[ _]?(?:code|status)[\"']?\s*[:=]?\s*0\b|deployment complete|(?:deployed|published) successfully|successfully (?:deployed|published)|(?<!be )(?<!not )(?:deployed|published) to\b|\"LastUpdateStatus\":\s*\"Successful|部署成功|发布成功|\bready!|(?:production|preview): https?://", re.I)


@lru_cache(maxsize=8)
def _key(home: str, master: str) -> bytes:  # one read of the file for each state directory, not one for each message
    return derive("session")


def _mac(*parts: str) -> str:
    """Keyed, so a short message such as 好的 cannot be found by hashing guesses."""
    return hmac.digest(_key(os.environ.get("ADSS_HOME", ""), os.environ.get("ADSS_MASTER_KEY", "")), canonical(parts).encode("utf-8", "surrogatepass"), "sha256")[:16].hex()


def person_tag(user: str) -> str:
    """The same person always gets the same tag. Nobody can find the name from it."""
    return _mac("person", user)


def pseudonym(user: str) -> str:
    """The name in alerts, cases and every intent event. Who it is: `violation-cases reveal`, with two people (K33)."""
    return "员工-" + person_tag(user)[:6]


def person_of(tag: str) -> str:
    """The person behind a pseudonym, among those whose calls are stored. For a step that works on the person and does not show who it is."""
    with db(SCHEMA) as c:
        found = [r[0] for r in c.execute("SELECT DISTINCT user FROM sess") if pseudonym(r[0]) == tag]
    if len(found) != 1:
        raise ValueError(f"没有找到 {tag}，或者有多个人。先查明是谁，再写人员编号")
    return found[0]


def key_name(alias: str) -> str:
    """The alias of a gateway key. People put their names into it, so it gets a tag as well."""
    return "密钥-" + _mac("key", alias)[:6]


def actions(since: float, until: float, user: str | None = None, action: str | None = None) -> list[dict]:
    """The stored calls that a norm speaks about, oldest first; of everybody, or of one person and one action."""
    sql, args = "SELECT * FROM intents WHERE action<>'' AND at BETWEEN ? AND ?", [since, until]
    for name, value in (("user", user), ("action", action)):
        if value is not None:
            sql, args = f"{sql} AND {name}=?", [*args, value]
    with db(SCHEMA) as c:
        return rows(c.execute(f"{sql} ORDER BY at, rowid", args))


def _text(content) -> str:
    if isinstance(content, str):
        return content
    return "\n".join(p["text"] for p in content or [] if isinstance(p, dict) and isinstance(p.get("text"), str)) if isinstance(content, list) else ""


def _said(m: dict) -> str:
    return _NOTE.sub("", _text(m.get("content")))


def _keep(c, eid: str, days: int, at: float, **parts) -> None:
    """A short redacted piece of the talk, encrypted, for a limited time. Only for calls that a norm speaks about."""
    until = at + days * 86400
    if days <= 0 or until <= time.time():
        return
    text = canonical({k: redact_sensitive(str(v)[:20_000])[0][:800] for k, v in parts.items() if v})
    nonce = os.urandom(12)
    c.execute("INSERT OR REPLACE INTO evidence VALUES(?,?,?)", (eid, until, nonce + AESGCM(derive("evidence")).encrypt(nonce, text.encode("utf-8", "replace"), eid.encode())))


def evidence(ids: list[str]) -> dict[str, dict]:
    """The kept pieces by event id. Whoever calls this decides who may see them."""
    purge()
    out = {}
    with db(SCHEMA) as c:
        for i in ids:
            if r := c.execute("SELECT box FROM evidence WHERE id=?", (i,)).fetchone():
                try:
                    out[i] = json.loads(AESGCM(derive("evidence")).decrypt(r["box"][:12], r["box"][12:], i.encode()))
                except InvalidTag:
                    continue
    return out


def purge(now: float | None = None) -> int:
    """Delete what is over its time: pieces of talk, intent events, and the hashes of sessions. Every request that is stored does it, a service does it when
    it starts and each hour, and `content-protection intent purge` does it for a scheduler. Nothing goes by itself while none of the three runs. Returns how many entries went."""
    now = now or time.time()
    with db(SCHEMA) as c:
        return _purge(c, now)


def _purge(c, now: float) -> int:
    old, n = now - EVENT_DAYS * 86400, c.execute("DELETE FROM evidence WHERE until<=?", (now,)).rowcount
    n += c.execute("DELETE FROM intents WHERE at<?", (old,)).rowcount
    if gone := [(r[0],) for r in c.execute("SELECT id FROM sess WHERE last<?", (old,))]:
        for t in ("sess_heads", "sess_seen", "sess_calls", "sess_withheld"):
            c.executemany(f"DELETE FROM {t} WHERE sess=?", gone)
        c.executemany("DELETE FROM sess WHERE id=?", gone)
    # Rows of an older version have no time. They go when the first row that has one is over its limit: then all of them are.
    if late := c.execute("DELETE FROM sess_records WHERE at<?", (old,)).rowcount:
        c.execute("DELETE FROM sess_turns")
    return n + len(gone) + late


def keep_purging(every: float = 3600) -> None:
    """For a service: purge once before it starts, then each hour, also when nobody sends a request. While no service runs, only the scheduled command does it:
    deploy/services/conversation-purge/conversation-purge.plist and .cron."""
    import threading

    def once() -> None:
        try:
            purge()
        except Exception as e:  # noqa: BLE001 - a busy database: the next round does it
            emit("purge_error", "intent", error=type(e).__name__)

    def loop() -> None:
        while True:
            time.sleep(every)
            once()
    once()
    threading.Thread(target=loop, daemon=True, name="purge").start()


def _calls(m: dict) -> list[tuple[str, str, str]]:
    """(call id, tool, arguments in one spelling). Clients write the same arguments with other spaces or key order."""
    out = []
    for t in m.get("tool_calls") or []:
        f = t.get("function") if isinstance(t, dict) else None
        if not isinstance(f, dict):
            continue
        args = f.get("arguments")
        try:
            args = canonical(json.loads(args) if isinstance(args, str) else args)
        except ValueError:
            args = str(args)
        out.append((str(t.get("id") or ""), str(f.get("name") or ""), args))
    return out


def _logical(m: dict) -> str:
    """What a message says, in one spelling. Clients and protocols cut the same text into other blocks, change line breaks, and add or drop their own notes."""
    content = m.get("content")
    other = [canonical(p) for p in content if isinstance(p, dict) and not isinstance(p.get("text"), str)] if isinstance(content, list) else []
    return unicodedata.normalize("NFC", re.sub(r"\s+", "", _said(m))) + "".join(other)


def _digest(m: dict) -> str:
    return _mac("msg", str(m.get("role")), _logical(m), canonical(_calls(m)), str(m.get("tool_call_id") or ""))


def _heads(head: str, msgs: list[dict]) -> list[str]:
    """The hash of the history up to and with each message. Neighbours of one speaker count as one message: one protocol joins what another one sends apart."""
    out, speaker, before, text, calls = [], None, head, "", []
    for m in msgs:
        who = (str(m.get("role")), str(m.get("tool_call_id") or ""))
        if who != speaker:
            speaker, before, text, calls = who, out[-1] if out else head, "", []
        text, calls = text + _logical(m), calls + _calls(m)
        out.append(_mac("chain", before, *who, text, canonical(calls)))
    return out


def past(messages: list) -> int:
    """How many messages of the request say that they were part of this talk before: all up to the last answer of the model."""
    msgs = _history(messages)[0]
    return max((n for role in ("assistant", "tool") if (n := max((i + 1 for i, m in enumerate(msgs) if m["role"] == role), default=0)) and
                (role == "assistant" or not any(m["role"] == "assistant" for m in msgs))), default=0)


def _result(text: str) -> str:
    """failed and success need a sign in the text. Without one it only says that something came back."""
    return "failed" if _FAILED.search(text) else "success" if _DONE.search(text) else "returned"


def _history(messages: list) -> tuple[list[dict], list[str]]:
    msgs = [m for m in messages if isinstance(m, dict) and m.get("role") in ("user", "assistant", "tool")]  # system text changes with every request
    return msgs, [_digest(m) for m in msgs]


def _find(c, user: str, agent: str, given: str, msgs: list[dict], prev: str) -> tuple[str, str, int, bool]:
    """Returns (session or "", the hash that the history starts from, number of messages already known, `prev` was found)."""
    sid = "S-" + _mac("sid", user, agent, given)[:16] if given else ""
    head = _mac("seed", user, agent, given)
    joined = None
    if prev:  # the request holds only what is new; the answer it follows says where it belongs
        head = _mac("resp", user, prev)
        if joined := c.execute("SELECT sess FROM sess_heads WHERE head=?", (head,)).fetchone():
            sid = joined["sess"]
    start, heads = head, _heads(head, msgs)
    known = 0
    for n in range(len(heads), 0, -1):  # longest first: a sub-agent or an edited question continues its own branch
        if r := c.execute("SELECT sess FROM sess_heads WHERE head=?", (heads[n - 1],)).fetchone():
            known, sid = n, r["sess"]
            break
    return sid, start, known, joined is not None


def locate(user: str, agent: str, messages: list) -> tuple[str, bool]:
    """For a request without a session number: (the session that its history continues, or the number of a new one; whether all of its past was seen here).
    Hand the number to record() or follow(). A past that nobody saw may hold anything, so the caller must not take it for a fresh start."""
    with db(SCHEMA) as c:
        sid, _, known, _ = _find(c, user, agent, "", _history(messages)[0], "")
    return sid or new_id("S"), known >= past(messages)


def follow(user: str, agent: str, sess: str, messages: list, answer: dict) -> None:
    """Remember the history as keyed hashes, so that the next request finds this session. For a gateway without norms: no intent is stored."""
    with db(SCHEMA) as c:
        msgs = _history(messages)[0]
        s, start, _, _ = _open(c, user, agent, "", msgs, "", time.time(), sess)
        c.execute("INSERT OR IGNORE INTO sess_heads VALUES(?,?)", (_heads(start, [*msgs, answer | {"role": "assistant"}])[-1], s["id"]))


def _open(c, user: str, agent: str, given: str, msgs: list[dict], prev: str, now: float, fresh: str = "") -> tuple[dict, str, int, bool]:
    """Find or start the session. Returns (session, the hash that the history starts from, number of messages already known, history was rewritten).
    `fresh` is the number that a new session gets."""
    sid, start, known, joined = _find(c, user, agent, given, msgs, prev)
    row = c.execute("SELECT * FROM sess WHERE id=?", (sid,)).fetchone() if sid else None
    if row is None:
        s = {"id": sid or fresh or new_id("S"), "user": user, "agent": agent, "given": tool_call_intent.clean(given, 64), "inferred": int(not given), "segment": 1, "turns": 0, "first": now}
    else:
        s = dict(row)
    rewritten = row is not None and not known and not joined
    s |= {"turns": s["turns"] + 1, "segment": s["segment"] + rewritten, "last": now}
    c.execute("INSERT OR REPLACE INTO sess(id,user,agent,given,inferred,segment,turns,first,last) VALUES(:id,:user,:agent,:given,:inferred,:segment,:turns,:first,:last)", s)
    return s, start, known, rewritten


@dataclass(repr=False)  # it holds text of the user
class _Request:
    """What record() knows about the request that it stores, and what it collects on the way. `c` is the transaction."""
    c: object
    norms: tool_call_intent.Norms
    user: str
    agent: str
    sess: dict  # the row of the session
    shown: dict  # what every event says about the session
    trust: str
    level: str
    now: float
    asked: str  # the last text of the user
    by_user: set[str]  # targets that the user named
    by_content: set[str]  # targets that a tool result named
    scripts: tool_call_intent.Scripts
    events: list[tuple[str, dict]] = field(default_factory=list)
    links: list[tuple] = field(default_factory=list)  # which script leads where, not stored yet


def _asset_key(name: str) -> str:
    return _mac("asset", name)


def _known_scripts(c, sid: str) -> tool_call_intent.Scripts:
    """The scripts that this session wrote before."""
    scripts = tool_call_intent.Scripts(_asset_key)
    for r in c.execute("SELECT action, asset, target FROM sess_calls WHERE sess=? ORDER BY rowid", (sid,)):
        scripts.note(r["action"], r["asset"], r["target"])
    return scripts


def _initiator(q: _Request, target: str) -> str:
    if target and target in q.by_user:
        return "user"
    return "content" if target and target in q.by_content else "ai"


def _add_intent(q: _Request, call_id: str, tool: str, args: str, i: tool_call_intent.Intent | None, who: str, result: str) -> dict:
    """Store one row with what the norm says, and note its event. `i` is None for a call that does nothing of interest."""
    s = q.sess
    v, nid, guide = q.norms.judge(i) if i else ("allow", "", "")
    e = {"id": new_id("IN"), "sess": s["id"], "user": q.user, "agent": q.agent, "turn": s["turns"], "call_id": _mac("call", call_id) if call_id else "",
         "args": _mac("args", args), "tool": tool_call_intent.clean(tool, 80), "action": i.action if i else "", "target": tool_call_intent.shown(i.target) if i else "",
         "asset": i.asset if i else "", "level": q.level, "stage": i.stage if i else "", "initiator": who, "result": result, "verdict": v, "norm": nid, "at": q.now}
    q.c.execute(f"INSERT INTO intents({','.join(e)}) VALUES({','.join(':' + k for k in e)})", e)
    if i:
        if v != "allow":  # talk about allowed work is nobody's business
            _keep(q.c, e["id"], q.norms.evidence_days, q.now, said=q.asked, call=args if call_id else "")
        q.events.append(("intent", q.shown | {k: e[k] for k in ("id", "tool", "action", "target", "asset", "level", "stage", "initiator", "result", "verdict", "norm")}
                         | {"trust": q.trust, "how": i.how, "finding": tool_call_intent.finding(i, v), "enforced": False}
                         | ({"day": now_iso(q.now)[:10]} if not i.target else {})))  # what nobody can judge is summed up for a person and a day (UC-41)
    return e | {"guide": guide}


def _add_calls(q: _Request, m: dict) -> list[dict]:
    """Store the tool calls of one answer. Their results are not known yet."""
    out, sid = [], q.sess["id"]
    for call_id, tool, args in _calls(m):
        if q.c.execute("SELECT 1 FROM intents WHERE sess=? AND call_id=? AND args=? AND result='pending'", (sid, _mac("call", call_id), _mac("args", args))).fetchone():
            continue  # the client changed its copy of an answer that is already stored
        n = len(out)
        for i in q.scripts.follow(tool_call_intent.of_call(tool, args, True)):
            if i.stage == "prepare" and i.asset:  # kept only when the answer goes out: what is withheld is never written
                q.links.append((sid, i.action, _asset_key(i.asset), _asset_key(i.target) if i.action == "calls" else i.target))
            if i.action in tool_call_intent.ACTIONS:
                out.append(_add_intent(q, call_id, tool, args, i, _initiator(q, i.target), "pending"))
        if len(out) == n:
            out.append(_add_intent(q, call_id, tool, args, None, _initiator(q, ""), "pending"))
    return out


def _keep_links(q: _Request) -> None:
    q.c.executemany("INSERT INTO sess_calls VALUES(?,?,?,?)", q.links)
    q.links.clear()


def _close_call(q: _Request, m: dict) -> None:
    """A tool message: the call that it answers failed, worked, or only returned something."""
    c, sid = q.c, q.sess["id"]
    text = _text(m.get("content"))
    got, where = _result(text), tool_call_intent.of_result(text)
    if isinstance(m.get("is_error"), bool):  # the client says so itself
        got = "failed" if m["is_error"] or got == "failed" else "success"
    if got == "returned" and where:
        got = "success"  # an address of the platform came back, so something runs there
    call = _mac("call", str(m.get("tool_call_id") or ""))
    # An id can come back in a long session, so a result closes the latest open call only.
    last = c.execute("SELECT turn, args FROM intents WHERE sess=? AND call_id=? AND result='pending' ORDER BY at DESC, rowid DESC LIMIT 1", (sid, call)).fetchone()
    for r in rows(c.execute("SELECT * FROM intents WHERE sess=? AND call_id=? AND result='pending' AND turn=? AND args=?",
                            (sid, call, last["turn"], last["args"]))) if last else []:
        new = {"result": got}
        if r["action"] in ("deploy", "upload") and not r["target"] and where:  # `npm run deploy` did not say where to; its output does
            v, nid, _ = q.norms.judge(tool_call_intent.Intent(r["action"], where, r["stage"]))
            new |= {"target": where, "verdict": v, "norm": nid, "initiator": "user" if where in q.by_user else "ai"}
        c.execute(f"UPDATE intents SET {','.join(f'{k}=:{k}' for k in new)} WHERE id=:id", new | {"id": r["id"]})
        if new.get("verdict") == "allow":  # it went to an allowed place after all
            c.execute("DELETE FROM evidence WHERE id=?", (r["id"],))
        if r["action"]:
            q.events.append(("intent_result", q.shown | {"id": r["id"], "action": r["action"], "target": r["target"], "stage": r["stage"], "verdict": r["verdict"],
                                                         "norm": r["norm"]} | new))


def _block_calls(q: _Request, out: list[dict], events: list[tuple[str, dict]], rid: str) -> list[dict]:
    """The answer is withheld: its calls and their events say so. release() finds them by the number of the answer."""
    if rid:
        q.c.executemany("INSERT OR IGNORE INTO sess_withheld VALUES(?,?,?)", [(_mac("turn", q.user, rid), e["id"], q.sess["id"]) for e in out])
    q.c.executemany("UPDATE intents SET result='blocked' WHERE id=?", [(e["id"],) for e in out])
    for _, e in events:
        e |= {"result": "blocked", "enforced": True}
    return [e | {"result": "blocked"} for e in out]


def record(norms: tool_call_intent.Norms, user: str, agent: str, given: str, messages: list, answer: dict, trust: str = "T1", level: str = "L1", *,
           prev: str = "", rid: str = "", at: float | None = None, component: str = "modelgw", enforce: bool = False, ahead: str = "", sess: str = "") -> list[dict] | None:
    """Store what is new in this request and its answer. Returns the intents of the answer, or None when this very record was stored before.
    `rid` and `prev` are the numbers of this answer and of the one it follows; `at` is when it happened. `verdict` is what the norm says.
    With `enforce`, one call that the norm blocks withholds the whole answer: its calls are stored as blocked, and the caller must send intent.refusal() instead.
    `ahead` is the text of this answer that the client has already; the refusal comes after it. `sess` is what locate() said."""
    msgs, digests = _history(messages)
    said = " \n".join(_said(m) for m in msgs if m["role"] == "user")
    asked = next((t for m in reversed(msgs) if m["role"] == "user" and (t := _said(m).strip())), "")
    now = at or time.time()
    read = " \n".join(_text(m.get("content")) for m in msgs if m["role"] == "tool")
    by_user, by_content = tool_call_intent.named(said), tool_call_intent.named(read)
    with db(SCHEMA) as c:
        _purge(c, time.time())
        if rid and at:
            turn = _mac("turn", user, rid, repr(at))
            if c.execute("SELECT 1 FROM sess_turns WHERE id=?", (turn,)).fetchone() or not c.execute("INSERT OR IGNORE INTO sess_records VALUES(?,?)", (turn, time.time())).rowcount:
                return None
        s, start, known, rewritten = _open(c, user, agent, given, msgs, prev, now, sess)
        sid = s["id"]
        shown = {"session": s["given"] or sid, "sess": sid, "subject": pseudonym(user), "agent": agent, "turn": s["turns"]}
        by_user |= {r[0] for r in c.execute("SELECT DISTINCT target FROM intents WHERE sess=? AND stage='discuss'", (sid,))}  # said before the history was cut
        q = _Request(c, norms, user, agent, s, shown, trust, level, now, asked, by_user, by_content, _known_scripts(c, sid))
        for n, (m, d) in enumerate(zip(msgs, digests)):
            if n < known or c.execute("SELECT 1 FROM sess_seen WHERE sess=? AND digest=?", (sid, d)).fetchone() and rewritten:
                continue
            c.execute("INSERT OR IGNORE INTO sess_seen VALUES(?,?)", (sid, d))
            if m["role"] == "user":
                for i in tool_call_intent.of_text(_said(m)):
                    _add_intent(q, "", "", d, i, "user", "none")
            elif m["role"] == "assistant":
                _add_calls(q, m)
                _keep_links(q)
            else:
                _close_call(q, m)
        mark = len(q.events)
        out = _add_calls(q, answer)
        sent = answer
        if enforce and any(e["verdict"] == "block" for e in out):
            sent = tool_call_intent.refusal(out, ahead)  # the client will send this text back, not the calls it never saw
            out = _block_calls(q, out, q.events[mark:], rid)
        else:
            _keep_links(q)
        d = _digest(sent | {"role": "assistant"})
        c.execute("INSERT OR IGNORE INTO sess_seen VALUES(?,?)", (sid, d))
        heads = _heads(start, [*msgs, sent | {"role": "assistant"}])
        ends = [heads[-1]] + ([heads[-2]] if given and msgs else [])  # with a session id, a repeated request is a retry and not a new history
        if rid:
            ends.append(_mac("resp", user, rid))
        c.executemany("INSERT OR IGNORE INTO sess_heads VALUES(?,?)", [(h, sid) for h in ends])
    for name, e in q.events:  # after the commit: the log never names a row that does not exist
        emit(name, component, **e)
    return out


def release(user: str, agent: str, given: str, messages: list, answer: dict, prev: str, rid: str, component: str) -> bool:
    """The gateway did not hear the verdict in time and let the answer through. What is stored as blocked was in fact sent. False: nothing was stored as blocked."""
    turn = _mac("turn", user, rid)
    with db(SCHEMA) as c:
        held = rows(c.execute("SELECT w.sess, i.* FROM sess_withheld w JOIN intents i ON i.id=w.id WHERE w.turn=?", (turn,)))
        if not held:
            return False
        c.executemany("UPDATE intents SET result='pending' WHERE id=? AND result='blocked'", [(r["id"],) for r in held])
        c.execute("DELETE FROM sess_withheld WHERE turn=?", (turn,))
        head = _heads(_mac("resp", user, prev) if prev else _mac("seed", user, agent, given), [*_history(messages)[0], answer | {"role": "assistant"}])[-1]
        c.execute("INSERT OR IGNORE INTO sess_heads VALUES(?,?)", (head, held[0]["sess"]))  # the next request brings the calls, not the refusal
    for r in held:
        if r["action"]:
            emit("intent_result", component, session=given or r["sess"], sess=r["sess"], subject=pseudonym(user), agent=agent, turn=r["turn"],
                 **{k: r[k] for k in ("id", "action", "target", "stage", "verdict", "norm")}, result="pending", enforced=False, let_through=True)
    return True


def timeline(user: str, days: int = 30, everything: bool = False) -> list[dict]:
    with db(SCHEMA) as c:
        rs = rows(c.execute("SELECT * FROM intents WHERE user=? AND at>=? AND (action<>'' OR ?) ORDER BY at, rowid", (user, time.time() - days * 86400, everything)))
    return [r | {"time": now_iso(r["at"])} for r in rs]

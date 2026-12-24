"""K06 sessions: which messages of a request are new, which result belongs to which tool call, and one intent event per call.

A client sends the whole history again with every request. Only keyed hashes of it are kept here, never the text.
"""
from __future__ import annotations

import hmac
import json
import re
import time

from . import intent
from .keys import derive
from .store import canonical, db, emit, new_id, now_iso, rows

SCHEMA = """CREATE TABLE IF NOT EXISTS sess(id TEXT PRIMARY KEY, user TEXT, agent TEXT, given TEXT, inferred INTEGER, segment INTEGER, turns INTEGER, first REAL, last REAL);
CREATE TABLE IF NOT EXISTS sess_heads(head TEXT PRIMARY KEY, sess TEXT);
CREATE TABLE IF NOT EXISTS sess_seen(sess TEXT, digest TEXT, PRIMARY KEY(sess, digest));
CREATE TABLE IF NOT EXISTS intents(id TEXT PRIMARY KEY, sess TEXT, user TEXT, agent TEXT, turn INTEGER, call_id TEXT, args TEXT, tool TEXT, action TEXT, target TEXT,
 asset TEXT, level TEXT, stage TEXT, initiator TEXT, result TEXT, verdict TEXT, norm TEXT, at REAL);
CREATE INDEX IF NOT EXISTS intents_user ON intents(user, at);
CREATE INDEX IF NOT EXISTS intents_call ON intents(sess, call_id)"""
_FAILED = re.compile(r"exit(?:ed with)?[ _]?(?:code|status)[\"']?\s*[:=]?\s*[1-9]|command not found|traceback \(most recent|permission denied|(?:^|\n)\s*(?:error|fatal|错误)\b\s*[:：]|"
                     r"ADSS 拒绝|\"(?:is_?error|isError)\":\s*true", re.I)
_DONE = re.compile(r"exit(?:ed with)?[ _]?(?:code|status)[\"']?\s*[:=]?\s*0\b|deployment complete|successfully (?:deployed|published)|部署成功|发布成功|\bready!|(?:production|preview): https?://", re.I)


def _mac(*parts: str) -> str:
    """Keyed, so a short message such as 好的 cannot be found by hashing guesses."""
    return hmac.digest(derive("session"), canonical(parts).encode("utf-8", "surrogatepass"), "sha256")[:16].hex()


def _text(content) -> str:
    if isinstance(content, str):
        return content
    return "\n".join(p["text"] for p in content or [] if isinstance(p, dict) and isinstance(p.get("text"), str)) if isinstance(content, list) else ""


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


def _digest(m: dict) -> str:
    return _mac("msg", str(m.get("role")), _text(m.get("content")).strip(), canonical(_calls(m)), str(m.get("tool_call_id") or ""))


def _result(text: str) -> str:
    """failed and success need a sign in the text. Without one it only says that something came back."""
    return "failed" if _FAILED.search(text) else "success" if _DONE.search(text) else "returned"


def _open(c, user: str, agent: str, given: str, digests: list[str]) -> tuple[dict, str, int, bool]:
    """Find or start the session. Returns (session, hash of the whole history, number of messages already known, history was rewritten)."""
    now = time.time()
    sid = "S-" + _mac("sid", user, agent, given)[:16] if given else ""
    head = _mac("seed", user, agent, given)
    heads = []
    for d in digests:
        head = _mac("chain", head, d)
        heads.append(head)
    known = 0
    for n in range(len(heads), 0, -1):  # longest first: a sub-agent or an edited question continues its own branch
        if r := c.execute("SELECT sess FROM sess_heads WHERE head=?", (heads[n - 1],)).fetchone():
            known, sid = n, r["sess"]
            break
    row = c.execute("SELECT * FROM sess WHERE id=?", (sid,)).fetchone() if sid else None
    if row is None:
        s = {"id": sid or new_id("S"), "user": user, "agent": agent, "given": intent.clean(given, 64), "inferred": int(not given), "segment": 1, "turns": 0, "first": now}
    else:
        s = dict(row)
    rewritten = row is not None and not known
    s |= {"turns": s["turns"] + 1, "segment": s["segment"] + rewritten, "last": now}
    c.execute("INSERT OR REPLACE INTO sess(id,user,agent,given,inferred,segment,turns,first,last) VALUES(:id,:user,:agent,:given,:inferred,:segment,:turns,:first,:last)", s)
    return s, head, known, rewritten


def record(norms: intent.Norms, user: str, agent: str, given: str, messages: list, answer: dict, trust: str = "T1", level: str = "L1") -> list[dict]:
    """Store what is new in this request and its answer. Returns the intents of the answer. It decides nothing: `verdict` is what the norm says."""
    msgs = [m for m in messages if isinstance(m, dict) and m.get("role") in ("user", "assistant", "tool")]  # system text changes with every request
    digests = [_digest(m) for m in msgs]
    said = " \n".join(_text(m.get("content")) for m in msgs if m["role"] == "user")
    read = " \n".join(_text(m.get("content")) for m in msgs if m["role"] == "tool")
    by_user, by_content = intent.named(said), intent.named(read)
    events: list[tuple[str, dict]] = []
    with db(SCHEMA) as c:
        s, head, known, rewritten = _open(c, user, agent, given, digests)
        sid = s["id"]
        shown = {"session": s["given"] or sid, "sess": sid, "user": user, "agent": agent, "turn": s["turns"]}

        def initiator(target: str) -> str:
            if target and target in by_user:
                return "user"
            return "content" if target and target in by_content else "ai"

        def add(call_id: str, tool: str, args: str, i: intent.Intent | None, who: str, result: str) -> dict:
            if i and not i.target and i.asset:  # the script was written earlier in this session, and that showed where it goes
                r = c.execute("SELECT target FROM intents WHERE sess=? AND asset=? AND target<>'' ORDER BY at DESC LIMIT 1", (sid, i.asset)).fetchone()
                i = intent.replace(i, target=r["target"]) if r else i
                who = initiator(i.target) if r else who
            v, nid, guide = norms.judge(i) if i else ("allow", "", "")
            e = {"id": new_id("IN"), "sess": sid, "user": user, "agent": agent, "turn": s["turns"], "call_id": _mac("call", call_id) if call_id else "",
                 "args": _mac("args", args), "tool": intent.clean(tool, 80), "action": i.action if i else "", "target": intent.clean(i.target) if i else "",
                 "asset": i.asset if i else "", "level": level, "stage": i.stage if i else "", "initiator": who, "result": result, "verdict": v, "norm": nid, "at": time.time()}
            c.execute(f"INSERT INTO intents({','.join(e)}) VALUES({','.join(':' + k for k in e)})", e)
            if i:
                events.append(("intent", shown | {k: e[k] for k in ("id", "tool", "action", "target", "asset", "level", "stage", "initiator", "result", "verdict", "norm")}
                               | {"trust": trust, "how": i.how, "enforced": False}))
            return e | {"guide": guide}

        def calls(m: dict) -> list[dict]:
            out = []
            for call_id, tool, args in _calls(m):
                if c.execute("SELECT 1 FROM intents WHERE sess=? AND call_id=? AND args=? AND result='pending'", (sid, _mac("call", call_id), _mac("args", args))).fetchone():
                    continue  # the client changed its copy of an answer that is already stored
                found = intent.of_call(tool, args)
                out += [add(call_id, tool, args, i, initiator(i.target if i else ""), "pending") for i in found or [None]]
            return out

        for n, (m, d) in enumerate(zip(msgs, digests)):
            if n < known or c.execute("SELECT 1 FROM sess_seen WHERE sess=? AND digest=?", (sid, d)).fetchone() and rewritten:
                continue
            c.execute("INSERT OR IGNORE INTO sess_seen VALUES(?,?)", (sid, d))
            if m["role"] == "user":
                for i in intent.of_text(_text(m.get("content"))):
                    add("", "", d, i, "user", "none")
            elif m["role"] == "assistant":
                calls(m)
            else:
                text = _text(m.get("content"))
                got, where = _result(text), intent.of_result(text)
                call = _mac("call", str(m.get("tool_call_id") or ""))
                # An id can come back in a long session, so a result closes the latest open call only.
                last = c.execute("SELECT turn, args FROM intents WHERE sess=? AND call_id=? AND result='pending' ORDER BY at DESC, rowid DESC LIMIT 1", (sid, call)).fetchone()
                for r in rows(c.execute("SELECT * FROM intents WHERE sess=? AND call_id=? AND result='pending' AND turn=? AND args=?",
                                        (sid, call, last["turn"], last["args"]))) if last else []:
                    new = {"result": got}
                    if r["action"] and not r["target"] and where:  # `npm run deploy` did not say where to; its output does
                        v, nid, _ = norms.judge(intent.Intent(r["action"], where, r["stage"]))
                        new |= {"target": where, "verdict": v, "norm": nid, "initiator": "user" if where in by_user else "ai"}
                    c.execute(f"UPDATE intents SET {','.join(f'{k}=:{k}' for k in new)} WHERE id=:id", new | {"id": r["id"]})
                    if r["action"]:
                        events.append(("intent_result", shown | {"id": r["id"], "action": r["action"], "target": r["target"], "stage": r["stage"], "verdict": r["verdict"],
                                                                 "norm": r["norm"]} | new))
        out = calls(answer)
        d = _digest(answer | {"role": "assistant"})
        c.execute("INSERT OR IGNORE INTO sess_seen VALUES(?,?)", (sid, d))
        ends = [_mac("chain", head, d)] + ([head] if given and digests else [])  # with a session id, a repeated request is a retry and not a new history
        c.executemany("INSERT OR IGNORE INTO sess_heads VALUES(?,?)", [(h, sid) for h in ends])
    for name, e in events:  # after the commit: the log never names a row that does not exist
        emit(name, "modelgw", **e)
    return out


def timeline(user: str, days: int = 30, everything: bool = False) -> list[dict]:
    with db(SCHEMA) as c:
        rs = rows(c.execute("SELECT * FROM intents WHERE user=? AND at>=? AND (action<>'' OR ?) ORDER BY at, rowid", (user, time.time() - days * 86400, everything)))
    return [r | {"time": now_iso(r["at"])} for r in rs]

"""K20 objections: a developer says that a finding is wrong, and the security team answers within a time limit. Until then the merge request stays as it is."""
from __future__ import annotations

import re
import time

from human_approval import reviewers
from inspection_runtime.data_types import printable
from inspection_runtime.state_store import db, emit, new_id, rows
from security_policies.redaction import redact_sensitive

SCHEMA = """CREATE TABLE IF NOT EXISTS mr_objections(id TEXT PRIMARY KEY, project TEXT, path TEXT, iid INTEGER, finding TEXT, person TEXT, reason TEXT, at REAL, due REAL, state TEXT, answered_by TEXT, answer TEXT, told INTEGER, late INTEGER);"""
DAYS = 3                      # to answer; a proposal
FORM = "异议 编号：理由"
WRITTEN = re.compile(r"\s*异议[ \t]*[:：]?[ \t]*`?([0-9a-f]{8,20})(?![0-9a-f])`?[ \t]*[:：,，]?[ \t]*([^\s:：,，].*)", re.S)
STATES = {"open": "等安全团队答复", "accepted": "异议成立", "rejected": "异议不成立", "unknown": "没有登记"}


def written(event: dict) -> tuple[str, str, int, str, str, str, str] | None:
    """(project, path, iid, commit, person, finding, reason) when a comment on a merge request begins with 异议. GitLab says who wrote it."""
    a, mr = event.get("object_attributes") or {}, event.get("merge_request") or {}
    text = str(a.get("note") or "")
    if event.get("object_kind") != "note" or a.get("noteable_type") != "MergeRequest" or not text.lstrip().startswith("异议"):
        return None
    m = WRITTEN.match(text)
    return (str(event["project"]["id"]), str(event["project"].get("path_with_namespace", "")), int(mr["iid"]), str((mr.get("last_commit") or {}).get("id", "")), str((event.get("user") or {}).get("username", "")),
            m[1] if m else "", m[2] if m else "")


def add(project: str, path: str, iid: int, person: str, finding: str, reason: str, report: dict | None) -> dict:
    """A request: it changes nothing about the merge request. `report`: the last audit of the commit, which knows the finding."""
    hits = [x for x in (report or {}).get("findings", []) if finding and x["id"].startswith(finding)]
    known, now = len(hits) == 1 and bool(reason.strip()), time.time()
    with db(SCHEMA) as c:
        if known and (old := rows(c.execute("SELECT * FROM mr_objections WHERE project=? AND iid=? AND finding=? AND state='open'", (project, iid, hits[0]["id"])))):
            return old[0]
        x = {"id": new_id("OBJ"), "project": project, "path": path, "iid": iid, "finding": hits[0]["id"] if known else finding, "person": printable(person, 80), "reason": printable(redact_sensitive(reason)[0], 500),
             "at": now, "due": now + DAYS * 86400, "state": "open" if known else "unknown", "answered_by": "", "answer": "", "told": 0, "late": 0}
        c.execute(f"INSERT INTO mr_objections VALUES({','.join('?' * len(x))})", tuple(x.values()))
    if known:
        emit("mr_objection", "mraudit", id=x["id"], state="open", project=path, mr=iid, finding=x["finding"], rule=hits[0]["rule"])
    return x


def listing(open_only: bool = True) -> list[dict]:
    with db(SCHEMA) as c:
        got = rows(c.execute("SELECT * FROM mr_objections ORDER BY due"))
    return [x for x in got if x["state"] == "open" or not open_only and x["state"] != "unknown"]


def answer(oid: str, person: str, accept: bool, note: str, author: str = "") -> dict:
    """Somebody of the security team decides. An accepted objection counts for this finding in this merge request only; an exception for longer belongs into the standard."""
    who = reviewers.require(person, "答复审计发现的异议", "security", "admin")
    if not note.strip():
        raise ValueError("写明依据，开发者会在合并请求中看到")
    with db(SCHEMA) as c:
        got = rows(c.execute("SELECT * FROM mr_objections WHERE id=? AND state='open'", (oid,)))
        if not got:
            raise ValueError(f"没有等待答复的异议 {oid}。用 merge-request objections 查看")
        if who["id"] in (got[0]["person"], author):
            raise ValueError("提出异议的人和合并请求的作者不能自己答复")
        state = "accepted" if accept else "rejected"
        c.execute("UPDATE mr_objections SET state=?, answered_by=?, answer=?, told=0 WHERE id=?", (state, who["id"], printable(redact_sensitive(note)[0], 500), oid))
    x = {**got[0], "state": state}
    if accept:
        reviewers.record_approval("finding_dismissed", f"{x['path']}!{x['iid']}:{x['finding'][:10]}", who["id"], "mraudit", objection=oid)
    emit("mr_objection", "mraudit", id=oid, state=state, project=x["path"], mr=x["iid"], finding=x["finding"])
    return x


def accepted(path: str, iid: int) -> dict[str, str]:
    """{finding: objection} that the security team accepted for one merge request."""
    if not path or not iid:
        return {}
    with db(SCHEMA) as c:
        return {r["finding"]: r["id"] for r in rows(c.execute("SELECT finding, id FROM mr_objections WHERE path=? AND iid=? AND state='accepted'", (path, iid)))}


def _day(t: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t))


def reply(x: dict, code) -> str:
    """What the merge request gets to read. `code` makes a code span of text that somebody chose."""
    if x["state"] == "unknown":
        return f"没有登记这条异议：没有找到编号，或者没有写理由。写法：{code(FORM)}。编号在报告的“编号”一栏，至少写前 8 位。"
    if x["state"] == "open":
        return (f"已登记异议 {code(x['id'])}，发现 {code(x['finding'][:10])}。安全团队在 {_day(x['due'])} 之前答复。\n\n"
                "答复之前合并请求的状态不变：“必须修复”的问题仍然阻断合并，“需要人判断”的讨论保持打开。")
    after = "这条发现不再阻断本合并请求，审计会自动重跑一次并更新状态。" if x["state"] == "accepted" else "合并请求的状态不变。请修复后再推送。"
    return f"异议 {code(x['id'])} 的答复：{STATES[x['state']]}。理由：{code(x['answer'], 500)}\n\n{after}"


def untold(now: float) -> tuple[list[dict], list[dict]]:
    """(objections whose newest state the merge request has not been told, open ones that are over the limit for the first time)"""
    with db(SCHEMA) as c:
        new, late = rows(c.execute("SELECT * FROM mr_objections WHERE told=0")), rows(c.execute("SELECT * FROM mr_objections WHERE state='open' AND late=0 AND due<?", (now,)))
        c.execute("UPDATE mr_objections SET late=1 WHERE state='open' AND due<?", (now,))
    for x in late:
        emit("mr_objection", "mraudit", id=x["id"], state="late", project=x["path"], mr=x["iid"], finding=x["finding"])
    return new, late


def told(x: dict) -> None:
    with db(SCHEMA) as c:
        c.execute("UPDATE mr_objections SET told=1 WHERE id=? AND state=?", (x["id"], x["state"]))

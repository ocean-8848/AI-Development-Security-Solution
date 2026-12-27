"""K02 After a notice about a poisoned component: tell each person what to do, and follow every computer until the component is no longer where it was seen and its credentials are changed.

A report says that the place where it was seen does not have it any more, and only a complete one that a registered collector made after the case began. Nobody can click that. It does not say that the component is gone:
it can be in a place, or behind a start command, that nobody reads. So a person looks at the rest of the computer and says so, and what is seen again later makes that void. That a credential was changed is what a person says,
and it counts only when the component was not seen after that: a credential that was changed while the component still ran is known to it, too."""
from __future__ import annotations

import csv
import io
import os
import time
from pathlib import Path

from human_approval import reviewers, task_identity
from inspection_runtime import result_outlet
from inspection_runtime.data_types import Severity, printable
from inspection_runtime.state_store import db, emit, new_id, now_iso, rows, timestamp
from . import collector_health, device_registry, impact_query, report_store

SCHEMA = """CREATE TABLE IF NOT EXISTS removal_cases(id TEXT PRIMARY KEY, ref TEXT, todo TEXT, by TEXT, created REAL);
CREATE TABLE IF NOT EXISTS removal_marks(case_id TEXT, device TEXT, mark TEXT, by TEXT, note TEXT, at REAL, PRIMARY KEY(case_id, device, mark));
CREATE TABLE IF NOT EXISTS inventory_contacts(person TEXT PRIMARY KEY, contact TEXT, imported REAL);"""
MARKS = {"notified": "已通知", "acknowledged": "已确认收到", "credentials-changed": "相关凭证已更换", "credentials-not-needed": "没有需要更换的凭证",
         "places-checked": "已由人检查这台设备的其他位置"}
STATE = {"present": "仍在", "unsure": "不能确定", "unconfirmed": "没有再读到，但来源未确认", "cleared": "原来的位置没有再读到"}
TODO = "卸载这个组件，再更换这台电脑上它能读到的凭证（Git、npm、云和模型的密钥）。先卸载，后更换"
FIELDS = {"case": "处置", "person": "使用者", "contact": "联系方式", "device": "设备", "component": "组件", "state": "状态", "why": "说明", "notified": "已通知", "acknowledged": "已确认收到", "credentials": "凭证", "todo": "要做什么"}


# ---------- who can be reached where ----------

def contacts(text: str, by: str | None) -> int:
    """CSV with the columns person and contact: an e-mail address, or the assignee in the ticket system. It replaces the table from before."""
    reviewers.require(by, "替换联系方式对照表", "admin", job=task_identity.running(task_identity.CONTACTS))
    r = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    if not {"person", "contact"} <= set(r.fieldnames or []):
        raise ValueError("CSV 需要 person 和 contact 列")
    found = {device_registry.label((x["person"] or "").strip(), "人员代号"): printable((x["contact"] or "").strip(), 200) for x in r}
    if not found or not all(found.values()):
        raise ValueError("清单是空的，或者有人没有写联系方式。没有替换")
    with db(SCHEMA) as c:
        c.execute("DELETE FROM inventory_contacts")
        c.executemany("INSERT INTO inventory_contacts VALUES(?,?,?)", [(p, x, time.time()) for p, x in found.items()])
        emit("inventory_contacts", "shadow", people=len(found), by=by)
    return len(found)


# ---------- the case ----------

def start(ref: str, todo: str, by: str | None) -> str:
    reviewers.require(by, "开始移除处置", "security", "admin")
    if not impact_query.affected(ref)["enrolled"]:
        raise ValueError(impact_query.NOT_READY)
    case = new_id("RMV")
    with db(SCHEMA) as c:
        c.execute("INSERT INTO removal_cases VALUES(?,?,?,?,?)", (case, ref.strip(), printable(todo or TODO, 600), by, time.time()))
        emit("removal_started", "shadow", case=case, ref=printable(ref, 200), user=by)
    return case


def get(case: str) -> dict:
    with db(SCHEMA) as c:
        found = rows(c.execute("SELECT * FROM removal_cases WHERE id=?", (case,)))
    if not found:
        raise KeyError(f"处置 {case[:40]}。endpoint-inventory removal list 列出全部")
    return found[0]


def listing() -> list[dict]:
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT * FROM removal_cases ORDER BY created DESC"))


def _clean(known: dict, created: float, failed: list[str]) -> str:
    """"" when the last report is new and complete, so that what it does not name was not found where it was. Otherwise what is missing. Who made the report is another question."""
    if known["state"] == "revoked":
        return "设备已停用，不会再上报"
    if known["last"] is None or min(known["last"], known["received"] or 0) <= created:
        return "处置开始以后还没有新的上报"
    return f"最近一次上报有 {len(failed)} 个位置没有读到：{'、'.join(failed[:3])}" if failed else ""


def progress(case: str) -> dict:
    """Made anew from the reports every time: a computer that gets the component later joins, and one where it comes back is open again."""
    k = get(case)
    r, known, failed = impact_query.affected(k["ref"]), device_registry.devices(), report_store.failed_sources()
    strange, open_ = collector_health.unconfirmed(known), {x["device"]: x["reason"] for x in r["unknown"]}
    with db(SCHEMA) as c:
        marks = {(m["device"], m["mark"]): m for m in rows(c.execute("SELECT * FROM removal_marks WHERE case_id=?", (case,)))}
        reach = {x["person"]: x["contact"] for x in rows(c.execute("SELECT person, contact FROM inventory_contacts"))}
    by_device: dict[str, list[dict]] = {}
    for x in r["rows"]:
        by_device.setdefault(x["device"], []).append(x)
    for device, found in by_device.items():  # only Fleet has seen it: no collector has answered, so nothing says that its place does not have it any more
        known.setdefault(device, {"state": "never", "last": None, "received": None, "person": found[0]["person"]})
    out = []
    for device, found in sorted(by_device.items()):
        here = [x for x in found if not x["removed"]]
        why = _clean(known[device], k["created"], failed.get(device, [])) or (open_.get(device, "") if device not in strange else "")  # the answer says that nobody knows, so it is not clean
        state = "present" if any(x["state"] == "present" for x in here) else "unsure" if here or why else "unconfirmed" if device in strange else "cleared"
        note = here[0]["note"] if here and state == "unsure" else {"unsure": why, "unconfirmed": r["next"]}.get(state, "")
        seen = max(timestamp(x["last_seen"] + ":00+00:00") for x in found)  # to the minute
        at = lambda mark: marks.get((device, mark))
        checked = bool(at("places-checked")) and at("places-checked")["at"] >= seen + 60
        if state == "cleared" and not checked:
            note = "还没有人检查这台设备的其他位置"
        changed = at("credentials-changed") or at("credentials-not-needed")
        early = bool(changed and changed["mark"] == "credentials-changed" and changed["at"] < seen)
        told = at("notified")
        out.append({"case": case, "person": known[device]["person"], "contact": reach.get(known[device]["person"], ""), "device": device,
                    "component": "、".join(sorted({f"{x['name']}@{x['version']}" for x in (here or found)})), "state": state, "why": note,
                    "notified": now_iso(told["at"])[:16] if told else "", "acknowledged": now_iso(at("acknowledged")["at"])[:16] if at("acknowledged") else "",
                    "credentials": "" if not changed else "更换以后又发现了这个组件，要再换一次" if early else MARKS[changed["mark"]], "credentials_done": bool(changed) and not early, "places_checked": checked, "todo": k["todo"]})
    unknown = [x | {"contact": reach.get(x["person"], "")} for x in r["unknown"] if x["device"] not in by_device]
    return {**k, "devices": out, "unknown": unknown, "next": r["next"], "note": r["note"]}


def is_open(x: dict) -> bool:
    return x["state"] != "cleared" or not x["credentials_done"] or not x["places_checked"]


def code(p: dict) -> int:
    """2: it is still on a computer. 1: something is not known or not done. 0: for every computer on which it was seen, its place does not have it any more, a person has looked at the rest, and the credentials are settled.
    It says nothing about other computers, and a case that found none is never done."""
    return 2 if any(x["state"] == "present" for x in p["devices"]) else 1 if p["unknown"] or not p["devices"] or any(map(is_open, p["devices"])) else 0


def mark(case: str, devices: list[str], what: str, by: str | None, note: str = "") -> int:
    """What a person knows and no report can tell. That its place does not have it any more is not in the list."""
    reviewers.require(by, "填写移除处置", "security", "admin")
    if what not in MARKS:
        raise ValueError(f"可以填：{'、'.join(MARKS)}。“原来的位置没有再读到”由采集器的下一次完整上报决定，不能填")
    p = progress(case)
    here = {x["device"]: x["state"] for x in p["devices"]}
    if silent := [x["device"] for x in p["unknown"] if x["device"] in devices]:
        raise ValueError(f"状态是“未知”的设备还不能填写，等采集器完整上报一次：{'、'.join(silent[:5])}")
    if wrong := [d for d in devices if d not in here]:
        raise ValueError(f"不在这次处置中：{'、'.join(wrong[:5])}")
    if what == "places-checked" and (early := [d for d in devices if here[d] != "cleared"]):  # before that nobody knows what to look for
        raise ValueError(f"先等采集器的完整上报说明原来的位置没有再读到它，再检查其他位置：{'、'.join(early[:5])}")
    with db(SCHEMA) as c:
        for d in devices:
            if what.startswith("credentials-"):
                c.execute("DELETE FROM removal_marks WHERE case_id=? AND device=? AND mark LIKE 'credentials-%'", (case, d))
            c.execute("INSERT OR REPLACE INTO removal_marks VALUES(?,?,?,?,?,?)", (case, d, what, by, printable(note, 300), time.time()))
        emit("removal_mark", "shadow", case=case, devices=len(devices), mark=what, user=by)
    return len(devices)


# ---------- telling the people ----------

def _envelope(p: dict) -> dict:
    """One finding for each computer that is open. A receiver of tickets opens one for each, and closes it when the computer is settled."""
    found = [{"id": result_outlet.finding_id("endpoint-inventory", p["id"], x["device"]), "rule": "A010", "severity": "HIGH",
              "title": printable(f"{x['person']} 的设备 {x['device']}：{x['component']}（{STATE[x['state']]}）。{x['todo']}", 900),
              "file": x["device"], "line": 0, "control": "SCM-18", "owner": x["contact"], "owner_from": "contacts" if x["contact"] else "", "source": "rule"} for x in p["devices"] if is_open(x)]
    return result_outlet.envelope(new_id("RUN"), "endpoint-inventory", p["id"], "reject" if found else "review" if code(p) else "pass", found)


def notify(case: str, by: str | None) -> dict:
    """Through the outlet that the administrator set up. `sent`: computers whose message was delivered; `queued`: kept, and not delivered yet; `unreachable`: nobody knows where to send it."""
    reviewers.require(by, "通知受影响的人", "security", "admin")
    p = progress(case)
    todo = [x for x in p["devices"] if is_open(x)]
    out = {"outlet": bool(os.environ.get("RESULT_OUTLET")), "sent": [], "queued": [], "unreachable": [x["device"] for x in todo if not x["contact"]]}
    if not out["outlet"]:
        return out
    cfg = result_outlet.load(Path(os.environ["RESULT_OUTLET"]))
    if cfg.keys() == {"tickets"} and cfg["tickets"]["least"] > Severity.HIGH:
        raise ValueError("出口只为 critical 开工单，这些通知是 high，不会送出。把 tickets 的 least 改为 high")
    held = lambda state: sum(x["n"] for x in result_outlet.status() if x["state"] == state)  # the outlet tells numbers, and not which message
    before = held("refused"), held("dropped")
    result_outlet.keep(cfg, _envelope(p), {})
    result_outlet.send(cfg)
    reached = [x["device"] for x in todo if x["contact"]]
    arrived = not held("waiting") and (held("refused"), held("dropped")) == before
    out["sent" if arrived else "queued"] = reached
    if arrived:
        with db(SCHEMA) as c:
            c.executemany("INSERT OR IGNORE INTO removal_marks VALUES(?,?,'notified',?,'',?)", [(case, d, by, time.time()) for d in reached])
    emit("removal_notified", "shadow", case=case, user=by, sent=len(out["sent"]), queued=len(out["queued"]), unreachable=len(out["unreachable"]))
    return out


# ---------- showing ----------

def as_csv(p: dict) -> str:
    """What is still open, one line for each computer, with the ones that nobody knows about."""
    lines = [[p["id"], x["person"], x["contact"], x["device"], x["component"], STATE[x["state"]], x["why"], x["notified"], x["acknowledged"], x["credentials"] or "没有填写", x["todo"]] for x in p["devices"] if is_open(x)]
    lines += [[p["id"], x["person"], x["contact"], x["device"], "", "未知", x["reason"], "", "", "", p["next"] if x["reason"] == collector_health.KINDS["unconfirmed"] else "打开电脑并连接公司网络，等采集器完整上报一次"] for x in p["unknown"]]
    return impact_query.table(list(FIELDS.values()), lines)


def without_names(p: dict) -> dict:
    return p | {"devices": [x | {"person": "", "contact": "", "device": f"设备-{i}", "why": x["why"] if x["state"] == "unconfirmed" else x["why"].partition("：")[0]} for i, x in enumerate(p["devices"], 1)], "unknown": [x | {"person": "", "contact": "", "device": "", "reason": ""} for x in p["unknown"]]}


def text(p: dict, names: bool) -> str:
    d = p["devices"]
    n = {k: sum(x["state"] == k for x in d) for k in STATE}
    out = [f"{p['id']}  {p['ref']}  {now_iso(p['created'])[:16]} UTC 开始，{p['by']}",
           f"涉及 {len(d)} 台：仍在 {n['present']}，不能确定 {n['unsure']}，{STATE['unconfirmed']} {n['unconfirmed']}，{STATE['cleared']} {n['cleared']}；没有完整上报或不知道 {len(p['unknown'])} 台",
           f"已通知 {sum(bool(x['notified']) for x in d)}，已确认收到 {sum(bool(x['acknowledged']) for x in d)}，凭证已处理 {sum(x['credentials_done'] for x in d)}，已由人检查其他位置 {sum(x['places_checked'] for x in d)}"]
    if p["next"]:
        out.append(f"下一步：{p['next']}")
    out.append(f"说明：{p['note']}")
    for x in d if names else []:
        out.append(f"{'⛔' if x['state'] == 'present' else '🟡' if is_open(x) else '✅'} {STATE[x['state']]}  {x['person']}  {x['device']}  {x['component']}  通知 {x['notified'] or '没有'}  确认 {x['acknowledged'] or '没有'}  凭证 {x['credentials'] or '没有填写'}"
                   + (f"  {x['why']}" if x["why"] and x["state"] != "unconfirmed" else ""))
    out += [f"❓ 未知  {x['person']}  {x['device']}  {x['reason']}" for x in p["unknown"]] if names else []
    return "\n".join(out)

"""K22 out-of-band verification. A deceived employee alone cannot complete a payment, payee change or credential reset.

State: waiting -> released -> executed, or frozen / expired at any point before execution.
"""
from __future__ import annotations

import base64
import json
import time
import unicodedata

from . import people
from .keys import derive
from .store import canonical, db, emit, new_id, rows, sha

# Required checks by kind of request (handbook PPL-04, PPL-05). All numbers are example values.
KINDS = {
    "payment": {"approvals": 2, "roles": {"finance"}, "fields": ["payee", "account", "amount"], "cooling_h": 0},
    "payee_change": {"approvals": 2, "roles": {"finance"}, "fields": ["payee", "account"], "cooling_h": 24},
    "credential_reset": {"approvals": 1, "roles": {"helpdesk", "security"}, "fields": ["account"], "cooling_h": 0},
    "data_export": {"approvals": 2, "roles": {"security", "business"}, "fields": ["dataset", "records"], "cooling_h": 0},
}
THIRD_APPROVER_AT = 500_000
TTL_H = 72
TICKET_TTL_MIN = 15          # a released ticket must be redeemed within this time
CONTACT_ROLES = {"finance", "security"}   # who may propose or confirm a vendor callback number
CONTACT_COOLING_H = 24       # a changed number takes effect only after this time; the first number takes effect once confirmed
FREEZE_ROLES = {"finance", "security"}
CHANNELS = {"email", "chat", "video", "phone", "in_person", "system"}
SCHEMA = """CREATE TABLE IF NOT EXISTS oob(id TEXT PRIMARY KEY, kind TEXT, requester TEXT, channel TEXT, subject TEXT, created REAL,
 state TEXT, callback TEXT, callback_by TEXT, callback_channel TEXT, released_at REAL, executed_at REAL, note TEXT);
CREATE TABLE IF NOT EXISTS oob_approvals(request TEXT, person TEXT, at REAL, PRIMARY KEY(request, person));
CREATE TABLE IF NOT EXISTS oob_contacts(payee TEXT PRIMARY KEY, phone TEXT, verified_by TEXT, at REAL);
CREATE TABLE IF NOT EXISTS oob_contact_changes(id TEXT PRIMARY KEY, payee TEXT, phone TEXT, proposed_by TEXT, proposed_at REAL,
 confirmed_by TEXT, effective_at REAL, state TEXT);
CREATE TABLE IF NOT EXISTS oob_frozen(payee TEXT PRIMARY KEY, reason TEXT, at REAL);"""


class VerifyError(ValueError):
    pass


def payee_key(name) -> str:
    """One key per payee, so a space, a case or a full-width letter does not make a frozen or registered payee new:
    NFKC, case folded, and only letters and digits kept (invisible format characters go too)."""
    if not isinstance(name, str):
        raise VerifyError("收款方必须是文字")
    key = "".join(ch for ch in unicodedata.normalize("NFKC", name).casefold() if ch.isalnum())
    if not key:
        raise VerifyError("收款方名称无效")
    return key


def _frozen(c, payee: str):
    key = payee_key(payee)
    return next((r for r in c.execute("SELECT payee, reason FROM oob_frozen") if payee_key(r[0]) == key), None)


def _load(c, rid: str) -> dict:
    r = c.execute("SELECT * FROM oob WHERE id=?", (rid,)).fetchone()
    if not r:
        raise VerifyError("请求不存在")
    r = dict(r)
    r["subject"] = json.loads(r["subject"])
    r["approvers"] = [x[0] for x in c.execute("SELECT person FROM oob_approvals WHERE request=?", (rid,))]
    if r["state"] == "waiting" and r["created"] < time.time() - TTL_H * 3600:
        r["state"] = "expired"
    return r


def _amount(subject: dict) -> float:
    v = subject.get("amount", 0)
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v < 1e15:
        raise VerifyError("金额无效")
    return v


def needed(r: dict) -> int:
    return KINDS[r["kind"]]["approvals"] + (_amount(r["subject"]) >= THIRD_APPROVER_AT)


def _contact_role(by: str) -> dict:
    who = people.get(by)
    if who["role"] not in CONTACT_ROLES:
        raise VerifyError(f"只有 {'、'.join(sorted(CONTACT_ROLES))} 角色可以维护收款方的回拨号码")
    return who


def set_contact(payee: str, phone: str, by: str) -> str:
    """Propose a vendor callback number. The number is the root of trust of a payee change, so one person cannot set it:
    a second person confirms it, and a changed number takes effect only after CONTACT_COOLING_H. Returns the change id."""
    _contact_role(by)
    payee_key(payee)
    if not phone.strip():
        raise VerifyError("号码不能为空")
    cid = new_id("CC")
    with db(SCHEMA) as c:
        c.execute("INSERT INTO oob_contact_changes VALUES(?,?,?,?,?,NULL,NULL,'proposed')", (cid, payee, phone, by, time.time()))
    emit("payee_contact_proposed", "verify", id=cid, user=by, payee=payee)
    return cid


def confirm_contact(cid: str, by: str) -> float:
    """A second person confirms a proposed number. Returns the time it takes effect."""
    _contact_role(by)
    with db(SCHEMA) as c:
        r = c.execute("SELECT * FROM oob_contact_changes WHERE id=?", (cid,)).fetchone()
        if not r or r["state"] != "proposed":
            raise VerifyError("没有待确认的号码变更")
        if r["proposed_by"] == by:
            raise VerifyError("提出变更的人不能自己确认")
        first = _contact(c, r["payee"], at=float("inf")) is None
        effective = time.time() + (0 if first else CONTACT_COOLING_H * 3600)
        c.execute("UPDATE oob_contact_changes SET state='confirmed', confirmed_by=?, effective_at=? WHERE id=? AND state='proposed'",
                  (by, effective, cid))
    emit("payee_contact_confirmed", "verify", id=cid, user=by, payee=r["payee"], effective_at=effective, first=first)
    return effective


def _contact(c, payee: str, at: float | None = None) -> str | None:
    """The callback number in force: the newest confirmed change that has taken effect, else a number from before changes were reviewed."""
    at, key = time.time() if at is None else at, payee_key(payee)
    for r in c.execute("SELECT payee, phone FROM oob_contact_changes WHERE state='confirmed' AND effective_at<=? ORDER BY effective_at DESC", (at,)):
        if payee_key(r[0]) == key:
            return r[1]
    return next((r[1] for r in c.execute("SELECT payee, phone FROM oob_contacts") if payee_key(r[0]) == key), None)


def request(kind: str, requester: str, channel: str, subject: dict) -> str:
    if kind not in KINDS or channel not in CHANNELS:
        raise VerifyError("请求类型或渠道无效")
    if missing := [f for f in KINDS[kind]["fields"] if f not in subject]:
        raise VerifyError(f"缺少字段：{'、'.join(missing)}")
    people.get(requester)
    _amount(subject)
    if "payee" in subject:
        payee_key(subject["payee"])
    rid = new_id("OOB")
    with db(SCHEMA) as c:
        if "payee" in subject and (f := _frozen(c, subject["payee"])):
            raise VerifyError(f"收款方已冻结：{f[1]}")
        c.execute("INSERT INTO oob(id,kind,requester,channel,subject,created,state) VALUES(?,?,?,?,?,?,'waiting')",
                  (rid, kind, requester, channel, canonical(subject), time.time()))
    emit("oob_requested", "verify", id=rid, kind=kind, user=requester, channel=channel)
    return rid


def contact_for(rid: str) -> dict:
    """The number to call. It comes from the directory or the vendor master, never from the request."""
    with db(SCHEMA) as c:
        r = _load(c, rid)
        if r["kind"] == "payee_change":
            v = _contact(c, r["subject"]["payee"])
            if not v:
                raise VerifyError("供应商主数据中没有这个收款方已生效的登记号码，不能用请求中的号码代替")
            return {"who": r["subject"]["payee"], "phone": v, "source": "供应商主数据"}
    p = people.get(r["requester"])
    return {"who": p["name"], "phone": p["phone"], "source": "企业通讯录"}


def callback(rid: str, operator: str, channel: str, result: str, note: str = "") -> str:
    """result: confirmed, denied or unreachable. Only `confirmed` moves the request forward."""
    if result not in ("confirmed", "denied", "unreachable"):
        raise VerifyError("回拨结果无效")
    people.get(operator)
    contact_for(rid)
    with db(SCHEMA) as c:
        r = _load(c, rid)
        if r["state"] != "waiting":
            raise VerifyError(f"请求状态为 {r['state']}")
        if operator == r["requester"]:
            raise VerifyError("请求人不能给自己回拨")
        if channel not in CHANNELS or channel == r["channel"] or channel in ("email", "video"):
            raise VerifyError("回拨渠道必须不同于请求渠道，且不能是邮件或视频")
        c.execute("UPDATE oob SET callback=?, callback_by=?, callback_channel=?, note=? WHERE id=?", (result, operator, channel, note, rid))
    emit("oob_callback", "verify", id=rid, user=operator, channel=channel, result=result)
    if result == "denied":
        freeze(rid, operator, "回拨时本人否认")
    return result


def approve(rid: str, approver: str) -> dict:
    """The caller has authenticated `approver` (terminal or console)."""
    who = people.get(approver)
    with db(SCHEMA) as c:
        r = _load(c, rid)
        if r["state"] != "waiting":
            raise VerifyError(f"请求状态为 {r['state']}")
        if approver == r["requester"]:
            raise VerifyError("请求人不能批准自己的请求")
        if approver == r["callback_by"]:  # the callback is the independent check; whoever made it does not also approve
            raise VerifyError("做回拨核验的人不能再批准这个请求")
        if who["role"] not in KINDS[r["kind"]]["roles"]:
            raise VerifyError("角色无权批准这类请求")
        if r["callback"] != "confirmed":
            raise VerifyError("回拨核验尚未通过")
        c.execute("INSERT OR IGNORE INTO oob_approvals VALUES(?,?,?)", (rid, approver, time.time()))
    people.record_approval("verified_request", rid, approver, "verify")
    return status(rid)


def status(rid: str) -> dict:
    with db(SCHEMA) as c:
        r = _load(c, rid)
    open_at = r["created"] + KINDS[r["kind"]]["cooling_h"] * 3600
    r["missing"] = ([] if r["callback"] == "confirmed" else ["回拨核验"]) \
        + ([f"还需 {n} 人批准"] if (n := needed(r) - len(r["approvers"])) > 0 else []) \
        + ([f"冷静期还剩 {(open_at - time.time()) / 3600:.1f} 小时"] if open_at > time.time() else [])
    return r


def _ticket(r: dict) -> str:
    import hmac
    body = canonical([r["id"], r["kind"], sha(canonical(r["subject"]))])
    return base64.urlsafe_b64encode(hmac.digest(derive("oob-ticket"), body.encode(), "sha256")).decode().rstrip("=")


def release(rid: str, by: str) -> str:
    """Return the ticket that the payment, ERP or identity system must redeem within TICKET_TTL_MIN. `by` has been authenticated
    by the caller, holds a role that may approve this kind of request, and is not the requester."""
    who = people.get(by)
    r = status(rid)
    if who["role"] not in KINDS[r["kind"]]["roles"] or by == r["requester"]:
        raise VerifyError("只有有权批准这类请求的人（不是请求人）可以放行")
    if r["state"] != "waiting" or r["missing"]:
        raise VerifyError("不能放行：" + ("；".join(r["missing"]) if r["state"] == "waiting" else f"状态为 {r['state']}"))
    with db(SCHEMA) as c:
        if c.execute("UPDATE oob SET state='released', released_at=? WHERE id=? AND state='waiting'", (time.time(), rid)).rowcount != 1:
            raise VerifyError("请求状态已变化")
    emit("oob_released", "verify", id=rid, user=by)
    return f"{rid}.{_ticket(r)}"


def redeem(ticket: str, subject: dict) -> str:
    """Called by the executing system with the values it is about to use. One use, exact values only."""
    if 'grant' in subject:
        raise VerifyError('预算订单只能通过预算账本核销')
    return _redeem(ticket, subject)


def _redeem(ticket: str, subject: dict) -> str:
    import hmac
    rid, _, mac = ticket.partition(".")
    with db(SCHEMA) as c:
        r = _load(c, rid)
        ok = hmac.compare_digest(mac.encode(), _ticket(r).encode()) and canonical(subject) == canonical(r["subject"])
        fresh = r["released_at"] is not None and time.time() - r["released_at"] <= TICKET_TTL_MIN * 60
        done = ok and fresh and c.execute("UPDATE oob SET state='executed', executed_at=? WHERE id=? AND state='released'",
                                          (time.time(), rid)).rowcount == 1
    emit("oob_redeemed", "verify", id=rid, ok=bool(done))
    if not done:
        raise VerifyError("放行凭证无效、已使用、已过期，或执行内容与批准内容不一致")
    return rid


def _same_payee(a, b) -> bool:
    try:
        return payee_key(a) == payee_key(b)
    except VerifyError:
        return False


def freeze(rid: str, by: str, reason: str) -> list[str]:
    """Stop this request and every open request to the same payee. `by` is an active person in finance or security, or a person
    who took part in this request (requester, callback operator, approver): a stranger cannot stop payments to a vendor."""
    who = people.get(by)
    with db(SCHEMA) as c:
        r = _load(c, rid)
        if who["role"] not in FREEZE_ROLES and by not in (r["requester"], r["callback_by"], *r["approvers"]):
            raise VerifyError("只有财务、安全或参与这个请求的人可以冻结")
        payee = r["subject"].get("payee")
        ids = [rid] if not payee else [x["id"] for x in rows(c.execute("SELECT id, subject FROM oob WHERE state IN ('waiting','released')"))
                                       if _same_payee(_load(c, x["id"])["subject"].get("payee"), payee)] or [rid]
        done = [i for i in ids if c.execute("UPDATE oob SET state='frozen', note=? WHERE id=? AND state IN ('waiting','released')", (reason, i)).rowcount]
        if payee:
            c.execute("INSERT OR REPLACE INTO oob_frozen VALUES(?,?,?)", (payee_key(payee), reason, time.time()))
    emit("oob_frozen", "verify", id=rid, user=by, payee=payee or "", requests=done, reason=reason,
         executed_before=r["state"] == "executed")
    return done


def listing() -> list[dict]:
    with db(SCHEMA) as c:
        ids = [x[0] for x in c.execute("SELECT id FROM oob ORDER BY created DESC LIMIT 200")]
    return [status(i) for i in ids]


def register(sub) -> None:
    p = sub.add_parser("verify", help="K22 关键操作带外核验")
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("request")
    x.add_argument("kind", choices=sorted(KINDS))
    x.add_argument("--by", required=True)
    x.add_argument("--channel", choices=sorted(CHANNELS), required=True, help="收到请求的渠道")
    x.add_argument("--subject", type=json.loads, required=True, help='JSON，例如 {"payee":"A","account":"…","amount":100}')
    x = s.add_parser("contact", help="提出收款方回拨号码的登记或变更，需要另一人确认")
    x.add_argument("payee")
    x.add_argument("--phone", required=True)
    x.add_argument("--by", required=True)
    x = s.add_parser("confirm-contact", help="确认另一人提出的号码；变更在冷静期后生效")
    x.add_argument("id")
    x.add_argument("--by", required=True)
    for n in ("callback", "approve", "release", "freeze", "show"):
        x = s.add_parser(n)
        x.add_argument("id")
        if n in ("callback", "approve", "release", "freeze"):
            x.add_argument("--by", required=True)
        if n == "callback":
            x.add_argument("--channel", default="phone")
            x.add_argument("--result", choices=["confirmed", "denied", "unreachable"], required=True)
        if n == "freeze":
            x.add_argument("--reason", required=True)
    s.add_parser("list")
    from . import spend
    spend.register(s)

    def run(a) -> int:
        if a.action == 'budget':
            return spend.run(a)
        if a.action == "request":
            people.login(a.by)
            rid = request(a.kind, a.by, a.channel, a.subject)
            print(rid, "→ 回拨：", canonical(contact_for(rid)))
        elif a.action == "contact":
            people.login(a.by)
            print(set_contact(a.payee, a.phone, a.by), "→ 需要另一人运行 verify confirm-contact")
        elif a.action == "confirm-contact":
            people.login(a.by)
            print("生效时间：", time.strftime("%Y-%m-%d %H:%M", time.localtime(confirm_contact(a.id, a.by))))
        elif a.action == "callback":
            people.login(a.by)
            print(callback(a.id, a.by, a.channel, a.result))
        elif a.action == "approve":
            r = status(a.id)
            print(f"{r['kind']}  请求人 {r['requester']}  内容 {canonical(r['subject'])}")
            people.login(a.by)
            print("还缺：", "；".join(approve(a.id, a.by)["missing"]) or "无，可以放行")
        elif a.action == "release":
            people.login(a.by)
            print(release(a.id, a.by))
        elif a.action == "freeze":
            people.login(a.by)
            print("已冻结：", "、".join(freeze(a.id, a.by, a.reason)) or "没有未执行的请求；收款方已加入冻结名单")
        else:
            for r in [status(a.id)] if a.action == "show" else listing():
                print(f"{r['id']}  {r['state']:<9}{r['kind']:<17}{canonical(r['subject'])}  {'；'.join(r['missing']) if r['state'] == 'waiting' else ''}")
        return 0
    p.set_defaults(fn=run)

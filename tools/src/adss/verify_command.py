"""K22 command `verify`: requests checked by callback, and the budgets that use them."""
from __future__ import annotations

import json
import time

from . import people, spend, verify
from .store import canonical


def register(sub) -> None:
    p = sub.add_parser("verify", help="K22 关键操作带外核验")
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("request")
    x.add_argument("kind", choices=sorted(verify.KINDS))
    x.add_argument("--by", required=True)
    x.add_argument("--channel", choices=sorted(verify.CHANNELS), required=True, help="收到请求的渠道")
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
    spend.register(s)

    def run(a) -> int:
        if a.action == 'budget':
            return spend.run(a)
        if a.action == "request":
            people.login(a.by)
            rid = verify.request(a.kind, a.by, a.channel, a.subject)
            print(rid, "→ 回拨：", canonical(verify.contact_for(rid)))
        elif a.action == "contact":
            people.login(a.by)
            print(verify.set_contact(a.payee, a.phone, a.by), "→ 需要另一人运行 verify confirm-contact")
        elif a.action == "confirm-contact":
            people.login(a.by)
            print("生效时间：", time.strftime("%Y-%m-%d %H:%M", time.localtime(verify.confirm_contact(a.id, a.by))))
        elif a.action == "callback":
            people.login(a.by)
            print(verify.callback(a.id, a.by, a.channel, a.result))
        elif a.action == "approve":
            r = verify.status(a.id)
            print(f"{r['kind']}  请求人 {r['requester']}  内容 {canonical(r['subject'])}")
            people.login(a.by)
            print("还缺：", "；".join(verify.approve(a.id, a.by)["missing"]) or "无，可以放行")
        elif a.action == "release":
            people.login(a.by)
            print(verify.release(a.id, a.by))
        elif a.action == "freeze":
            people.login(a.by)
            print("已冻结：", "、".join(verify.freeze(a.id, a.by, a.reason)) or "没有未执行的请求；收款方已加入冻结名单")
        else:
            for r in [verify.status(a.id)] if a.action == "show" else verify.listing():
                print(f"{r['id']}  {r['state']:<9}{r['kind']:<17}{canonical(r['subject'])}  {'；'.join(r['missing']) if r['state'] == 'waiting' else ''}")
        return 0
    p.set_defaults(fn=run)

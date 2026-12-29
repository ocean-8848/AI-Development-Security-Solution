"""K22 command `action-verification`: requests checked by callback, and the budgets that use them."""
from __future__ import annotations

import json

from human_approval import reviewers
from inspection_runtime.state_store import canonical, now_iso
from . import budget_ledger, out_of_band


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("request")
    x.add_argument("kind", choices=sorted(out_of_band.KINDS))
    x.add_argument("--by", required=True)
    x.add_argument("--channel", choices=sorted(out_of_band.CHANNELS), required=True, help="收到请求的渠道")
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
    budget_ledger.arguments(s.add_parser("budget", help="离线共享额度与支付对账"))

    def run(a) -> int:
        if a.action == 'budget':
            return budget_ledger.run(a)
        if a.action == "request":
            reviewers.login(a.by)
            rid = out_of_band.request(a.kind, a.by, a.channel, a.subject)
            print(rid, "→ 回拨：", canonical(out_of_band.contact_for(rid)))
        elif a.action == "contact":
            reviewers.login(a.by)
            print(out_of_band.set_contact(a.payee, a.phone, a.by), "→ 需要另一人运行 action-verification confirm-contact <编号> --by <核对人>")
        elif a.action == "confirm-contact":
            reviewers.login(a.by)
            print("生效时间：", now_iso(out_of_band.confirm_contact(a.id, a.by)))
        elif a.action == "callback":
            reviewers.login(a.by)
            print(out_of_band.callback(a.id, a.by, a.channel, a.result))
        elif a.action == "approve":
            r = out_of_band.status(a.id)
            print(f"{r['kind']}  请求人 {r['requester']}  内容 {canonical(r['subject'])}")
            reviewers.login(a.by)
            print("还缺：", "；".join(out_of_band.approve(a.id, a.by)["missing"]) or "无，可以放行")
        elif a.action == "release":
            reviewers.login(a.by)
            print(out_of_band.release(a.id, a.by))
        elif a.action == "freeze":
            reviewers.login(a.by)
            print("已冻结：", "、".join(out_of_band.freeze(a.id, a.by, a.reason)) or "没有未执行的请求；收款方已加入冻结名单")
        else:
            for r in [out_of_band.status(a.id)] if a.action == "show" else out_of_band.listing():
                print(f"{r['id']}  {r['state']:<9}{r['kind']:<17}{canonical(r['subject'])}  {'；'.join(r['missing']) if r['state'] == 'waiting' else ''}")
        return 0
    p.set_defaults(fn=run)

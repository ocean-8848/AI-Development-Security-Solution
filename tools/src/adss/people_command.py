"""Command `people`: the directory of people, and what is left over when one of them leaves."""
from __future__ import annotations

import getpass
import sys

from . import offboarding, people


def register(sub) -> None:
    p = sub.add_parser("people", help="人员与审批身份")
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("add")
    x.add_argument("id")
    x.add_argument("--name", required=True)
    x.add_argument("--role", choices=sorted(people.ROLES), required=True)
    x.add_argument("--phone", required=True, help="登记的回拨号码")
    x.add_argument("--manager", default="")
    x.add_argument("--by", help="办理的管理员；目录为空时，第一个人必须是 admin，不需要 --by")
    s.add_parser("list")
    x = s.add_parser("deactivate")
    x.add_argument("id")
    x.add_argument("--by", required=True, help="办理的管理员")

    def admin(by: str | None) -> None:
        """Roles and callback numbers are the roots of trust of approvals (K22): only a logged-in admin changes the directory."""
        if not by:
            raise people.PeopleError("需要 --by <管理员>")
        if people.login(by)["role"] != "admin":
            raise people.PeopleError("只有 admin 可以增加或停用人员")

    def run(a) -> int:
        if a.action == "add":
            if not sys.stdin.isatty():
                raise people.PeopleError("口令必须由本人在终端中输入")
            if people.listing():
                admin(a.by)
            elif a.role != "admin":
                raise people.PeopleError("目录为空：第一个人必须是 admin")
            first = getpass.getpass("设置口令：")
            if first != getpass.getpass("再输入一次："):
                raise people.PeopleError("两次输入不一致")
            people.add(a.id, a.name, a.role, a.phone, first, a.manager)
        elif a.action == "deactivate":
            admin(a.by)
            if left := offboarding.deactivate(a.id):
                print(f"还有 {len(left)} 项没有核销，其中的身份和任务已不能使用。查看：adss offboard list {a.id}")
        else:
            for r in people.listing():
                print(f"{r['id']:<14}{r['name']:<12}{r['role']:<10}{r['phone']:<18}{'' if r['active'] else '已停用'}")
        return 0
    p.set_defaults(fn=run)

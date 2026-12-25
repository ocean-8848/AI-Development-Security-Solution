"""Command `reviewer-directory`: the directory of people, and what is left over when one of them leaves."""
from __future__ import annotations

import getpass
import sys

from human_approval import reviewers
from inspection_runtime.tool_links import MissingTool
from .other_tools import offboarding


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("add")
    x.add_argument("id")
    x.add_argument("--name", required=True)
    x.add_argument("--role", choices=sorted(reviewers.ROLES), required=True)
    x.add_argument("--phone", required=True, help="登记的回拨号码")
    x.add_argument("--manager", default="")
    x.add_argument("--by", help="办理的管理员；目录为空时，第一个人必须是 admin，不需要 --by")
    s.add_parser("list")
    x = s.add_parser("deactivate")
    x.add_argument("id")
    x.add_argument("--by", required=True, help="办理的管理员")

    x = s.add_parser("change-role", help="调岗：用旧角色批准、新角色无权批准的事项立即失效")
    x.add_argument("id")
    x.add_argument("--role", choices=sorted(reviewers.ROLES), required=True)
    x.add_argument("--by", required=True, help="办理的管理员")

    def admin(by: str | None) -> None:
        """Roles and callback numbers are the roots of trust of approvals (K22): only a logged-in admin changes the directory."""
        if not by:
            raise reviewers.PeopleError("需要 --by <管理员>")
        if reviewers.login(by)["role"] != "admin":
            raise reviewers.PeopleError("只有 admin 可以增加、停用人员或改变角色")

    def settled(with_offboarding, alone) -> list[dict]:
        """The person is switched off in any case. What they leave behind is only known to the offboarding of nonhuman-identity."""
        try:
            offboarding()
        except MissingTool as e:
            left = alone(lambda person: [])
            print(f"人员目录已更新。没有核对此人名下的身份、密钥、任务和批准。{e}", file=sys.stderr)
            return left
        left = with_offboarding()
        if gaps := offboarding().unseen():
            print(f"没有核对：{'；'.join(gaps)}", file=sys.stderr)
        return left

    def run(a) -> int:
        if a.action == "add":
            if not sys.stdin.isatty():
                raise reviewers.PeopleError("口令必须由本人在终端中输入")
            if reviewers.listing():
                admin(a.by)
            elif a.role != "admin":
                raise reviewers.PeopleError("目录为空：第一个人必须是 admin")
            first = getpass.getpass("设置口令：")
            if first != getpass.getpass("再输入一次："):
                raise reviewers.PeopleError("两次输入不一致")
            reviewers.add(a.id, a.name, a.role, a.phone, first, a.manager, a.by or "")
        elif a.action == "change-role":
            admin(a.by)
            left = settled(lambda: offboarding().change_role(a.id, a.role, a.by), lambda none: reviewers.change_role(a.id, a.role, a.by, none))
            print(f"{a.id} 的角色改为 {a.role}")
            for x in left:
                print(f"不再有效，要由有权的人重新确认：{x['kind']}  {x['id']}")
            if left:
                print(f"处理方法：nonhuman-identity offboarding list {a.id}")
        elif a.action == "deactivate":
            admin(a.by)
            if left := settled(lambda: offboarding().deactivate(a.id, a.by), lambda none: reviewers.deactivate(a.id, a.by, none)):
                print(f"还有 {len(left)} 项没有核销，其中的身份和任务已不能使用。查看：nonhuman-identity offboarding list {a.id}")
        else:
            for r in reviewers.listing():
                print(f"{r['id']:<14}{r['name']:<12}{r['role']:<10}{r['phone']:<18}{'' if r['active'] else '已停用'}")
        return 0
    p.set_defaults(fn=run)

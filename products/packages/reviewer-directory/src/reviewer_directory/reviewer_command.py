"""Command `reviewer-directory`: the directory of people, their passphrases, the identities of jobs, and what is left over when somebody leaves."""
from __future__ import annotations

import getpass
import sys
from pathlib import Path

from human_approval import reviewers, task_identity
from inspection_runtime.data_types import printable
from inspection_runtime.state_store import Audit, today
from inspection_runtime.tool_links import MissingTool
from .other_tools import offboarding


LOGINS = {"login": "登录", "login_failed": "口令或恢复码错误", "passphrase_reset": "口令已重置", "task_identity_used": "定时任务", "task_identity_refused": "定时任务被拒绝"}


def new_passphrase(who: str = "") -> str:
    """The person types it here, twice. Not an argument: that would be in the history of the shell and in the list of processes."""
    if not sys.stdin.isatty():
        raise reviewers.PeopleError("口令必须由本人在终端中输入。经 ssh 运行时写 ssh -t")
    first = getpass.getpass(f"{who}设置口令（至少 12 个字符）：")
    if first != getpass.getpass("再输入一次："):
        raise reviewers.PeopleError("两次输入不一致")
    return first


def show_code(code: str) -> None:
    print(f"恢复码：{code}\n只显示这一次。写在纸上，锁在两个人能取到的地方。忘记口令时运行 reviewer-directory recover <编号>。用过一次就作废，并换成新的")


def logins(count: int) -> None:
    """There is no list of open sessions, because a login ends with the command. What can be seen is who logged in when."""
    for e in [e for e in Audit().read() if e.get("event") in LOGINS][-count:]:
        print(f"{e['time'][:16]} UTC  {e.get('user') or 'task:' + str(e.get('task')):<18}{LOGINS[e['event']]}  {printable(' '.join(str(e[k]) for k in ('how', 'command', 'reason', 'host') if e.get(k)))}")
    for who in reviewers.locked():
        print(f"锁定中：{who}。最多 15 分钟后自动解除")
    print("登录只在一条命令中有效，命令结束就退出。没有需要手工退出的会话")


def task(a) -> int:
    if a.do == "issue":
        reviewers.login(a.by)
        path = task_identity.issue(a.name, a.command, a.hours, a.days, a.out, a.by, a.host)
        print(f"{path}\n只有账号 {reviewers.account()} 能读，也只能由它使用。定时任务运行：\n  {a.command} --task-identity {path}\n{a.days} 天后失效。停用：reviewer-directory task-identity revoke {a.name} --reason <原因>")
    elif a.do == "revoke":
        task_identity.revoke(a.name, a.reason)
        print(f"{a.name} 已吊销，这个任务下一次运行时被拒绝")
    else:
        found = task_identity.listing()
        for r in found:
            print(f"{r['name']:<20}{r['state']}  到期 {today(r['expires'])}  签发人 {r['by']}  {r['account']}@{r['host']}  UTC {r['hours']} 时  上次使用 {r['used'][:16] or '没有'}\n    {r['line']}")
        if not found:
            print("没有任务身份。能交给任务身份的命令：")
            for command, x in task_identity.ALLOWED.items():
                print(f"  {command}  {x.does}")
    return 0


def _person_arguments(s) -> None:
    """Who is in the directory."""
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


def _passphrase_arguments(s) -> None:
    """Passphrases, recovery codes and logins."""
    x = s.add_parser("recover", help="admin 忘了口令：用恢复码设置新的口令")
    x.add_argument("id")
    x = s.add_parser("reset-passphrase", help="别人忘了口令：由一名 admin 办理，本人输入新的口令")
    x.add_argument("id")
    x.add_argument("--by", required=True, help="办理的管理员，不能是本人")
    x = s.add_parser("recovery-code", help="给自己生成新的恢复码，旧的作废")
    x.add_argument("--by", required=True, help="管理员本人")
    x = s.add_parser("logins", help="最近谁登录过、谁被锁定")
    x.add_argument("--last", type=int, default=20, help="显示多少条")


def _task_arguments(s) -> None:
    """The identities of jobs that run without a person."""
    x = s.add_parser("task-identity", help="没有人在场的定时任务：签发、查看和吊销它的身份")
    t = x.add_subparsers(dest="do", required=True)
    y = t.add_parser("issue", help="允许一个任务运行一条命令，参数固定。只有搬运数据的命令可以")
    y.add_argument("name", help="任务的名称")
    y.add_argument("--command", required=True, help="完整的命令，加引号。文件写绝对路径")
    y.add_argument("--hours", required=True, help="预计运行的时段，UTC，例如 18-19。在别的时间使用时告警")
    y.add_argument("--host", default="", help="预计运行的机器，默认是这一台。在别的机器上使用时告警")
    y.add_argument("--days", type=int, default=90, help="有效期，最多 180 天")
    y.add_argument("--out", type=Path, required=True, help="凭证写到哪个文件")
    y.add_argument("--by", required=True, help="签发的管理员")
    t.add_parser("list", help="列出任务身份：能做什么、何时到期、上次使用")
    y = t.add_parser("revoke", help="立即停用一个任务身份，不需要登录")
    y.add_argument("name")
    y.add_argument("--reason", required=True)


def _role_arguments(s) -> None:
    """Somebody gets another job."""
    x = s.add_parser("change-role", help="调岗：用旧角色批准、新角色无权批准的事项立即失效")
    x.add_argument("id")
    x.add_argument("--role", choices=sorted(reviewers.ROLES), required=True)
    x.add_argument("--by", required=True, help="办理的管理员")


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    _person_arguments(s)
    _passphrase_arguments(s)
    _task_arguments(s)
    _role_arguments(s)
    p.set_defaults(fn=run)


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
            raise reviewers.PeopleError("口令必须由本人在终端中输入。经 ssh 运行时写 ssh -t")
        if reviewers.listing():
            admin(a.by)
        elif a.role != "admin":
            raise reviewers.PeopleError("目录为空：第一个人必须是 admin")
        code = reviewers.add(a.id, a.name, a.role, a.phone, new_passphrase(f"{a.id} "), a.manager, a.by or "")
        print(f"已登记 {a.id}，角色 {a.role}")
        if code:
            show_code(code)
    elif a.action == "recover":
        if not sys.stdin.isatty():
            raise reviewers.PeopleError("恢复码必须由本人在终端中输入。经 ssh 运行时写 ssh -t")
        typed = getpass.getpass("恢复码：")
        show_code(reviewers.recover(a.id, typed, new_passphrase()))
    elif a.action == "reset-passphrase":
        admin(a.by)
        reviewers.reset_passphrase(a.id, new_passphrase(f"{a.id} "), a.by)
        print(f"{a.id} 的口令已更换。这件事写入审计日志，并产生告警（UC-43）")
    elif a.action == "recovery-code":
        admin(a.by)
        show_code(reviewers.recovery_code(a.by))
    elif a.action == "logins":
        logins(a.last)
    elif a.action == "task-identity":
        return task(a)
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
        stops = [r["name"] for r in task_identity.listing() if r["by"] == a.id and r["state"] == "有效"]
        if left := settled(lambda: offboarding().deactivate(a.id, a.by), lambda none: reviewers.deactivate(a.id, a.by, none)):
            print(f"还有 {len(left)} 项没有核销，其中的身份和任务已不能使用。查看：nonhuman-identity offboarding list {a.id}")
        if stops:
            print(f"由此人签发的任务身份同时失效，要由另一名管理员重新签发：{'、'.join(stops)}")
    else:
        for r in reviewers.listing():
            print(f"{r['id']:<14}{r['name']:<12}{r['role']:<10}{r['phone']:<18}{'' if r['active'] else '已停用'}")
    return 0

"""K20 command `merge-request`: one audit on this computer or in a pipeline, and the service for GitLab."""
from __future__ import annotations

import json
import os
from pathlib import Path

from human_approval import reviewers
from security_policies import coding_rules
from . import audit_skills, gitlab_adapter, merge_request_audit


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("run", help="审计一个提交范围，写出报告")
    x.add_argument("base"), x.add_argument("head", nargs="?", default="HEAD")
    x.add_argument("--repo", type=Path, default=Path(".")), x.add_argument("--out", type=Path, help="报告目录；不写时只打印")
    x.add_argument("--no-ai", action="store_true", help="只用规则，代码不发给模型")
    x.add_argument("--project", default="", help="项目路径，用来匹配登记的例外")
    x.add_argument("--mr", type=int, default=0, help="合并请求的 IID，写进送出的结果"), x.add_argument("--author", default="", help="合并请求的作者；CODEOWNERS 没有写负责人时用")
    x.add_argument("--requirement", type=Path, action="append", default=[], metavar="文件", help="需求文字，用来找出偏离，可以写多次；它不能减少检查")
    m = s.add_parser("prompt", help="打印模型审计用的提示，给员工自己的 Agent 使用")
    y = s.add_parser("publish", help="把 report.json 写到 GitLab 的合并请求")
    y.add_argument("report", type=Path), y.add_argument("--project", required=True, help="项目 ID"), y.add_argument("--mr", type=int, required=True, help="合并请求的 IID")
    y.add_argument("--no-status", action="store_true", help="不写提交状态；在流水线中由任务的退出码表示")
    z = s.add_parser("serve", help="常驻服务：接收 GitLab 的 Webhook，审计，写回报告")
    z.add_argument("--project", action="append", default=[], help="允许的项目 ID，可以写多次")
    z.add_argument("--host", default="127.0.0.1"), z.add_argument("--port", type=int, default=8795)
    z.add_argument("--sweep", type=int, default=300, help="每隔多少秒补查遗漏的合并请求；0 表示不补查")
    w = s.add_parser("setup", help="为项目添加 Webhook；只有 --mode gate 才修改合并检查。不加 --apply 时只显示要改什么")
    w.add_argument("--project", action="append", default=[], help="项目 ID，可以写多次"), w.add_argument("--hook", required=True, help="https://<代理>/gitlab/webhook")
    w.add_argument("--apply", action="store_true", help="执行修改"), w.add_argument("--undo", action="store_true", help="恢复本工具改过的合并检查，并删除 Webhook")
    w.add_argument("--keep-checks", action="store_true", help="与 --undo 一起用：只删除 Webhook，不改合并检查")
    reviewers.by_option(w)
    v = s.add_parser("accept-gaps", help="安全人员补审了没有完成的部分：把提交状态改为通过。必须修复的问题不能这样放行")
    v.add_argument("report_id", metavar="审计编号"), v.add_argument("--project", required=True, help="项目 ID"), v.add_argument("--by", required=True, help="security 或 admin，在终端登录"), v.add_argument("--note", required=True, help="怎样补审的")
    for q in (y, z, w):
        q.add_argument("--mode", choices=("advise", "gate"), default="advise", help="advise（默认）：只提醒，不影响合并；gate：高危问题阻断合并")
    for q in (z, w):
        q.add_argument("--group", action="append", default=[], help="群组 ID，包括子群组中的全部项目，可以写多次")
    for q in (x, z, m):
        q.add_argument("--standard", type=Path), q.add_argument("--skill", type=Path, action="append", default=[], metavar="目录", help="公司的审计 Skill，可以写多次；只增加发现")
    for q in (x, z):
        q.add_argument("--model", action="append"), q.add_argument("--online", action="store_true", help="向 npm 和 PyPI 查询新增依赖")
        q.add_argument("--registered-only", action="store_true", help="只使用资产清单中批准处理 L3 的模型")
    for q in (y, z, w, v):
        q.add_argument("--gitlab", default=os.environ.get("CI_SERVER_URL", ""), help="GitLab 地址，默认取 CI_SERVER_URL")

    def go(a) -> int:
        if a.action in ("run", "serve", "prompt"):
            std, skills = coding_rules.load(a.standard), [audit_skills.load(f) for f in a.skill]
        if a.action == "prompt":
            print("\n\n".join(merge_request_audit.task(std, k) for k in [None, *(k for k in skills if not k.program)]))
            return 0
        if a.action == "run":
            asked = {"mr": a.mr, "author": a.author, "requirement": [{"source": f.name, "text": f.read_text("utf-8")} for f in a.requirement]}
            r = merge_request_audit.audit(a.repo, a.base, a.head, std, a.model, ai=not a.no_ai, online=a.online, project=a.project, registered_only=a.registered_only, skills=skills, about=asked)
            if a.out:
                merge_request_audit.write(r, a.out)
            print(merge_request_audit.markdown(r))
            return merge_request_audit.exit_code(r)
        token, secret = os.environ.get("ADSS_GITLAB_TOKEN", ""), os.environ.get("ADSS_GITLAB_WEBHOOK_SECRET", "")
        if a.action == "accept-gaps":
            gl = gitlab_adapter.GitLab(a.gitlab, token)
            reviewers.login(a.by)
            r = merge_request_audit.accept_gaps(a.report_id, a.by, a.note)
            gitlab_adapter.tell(gl, a.project, r)
            print(f"已记录。{merge_request_audit.HEAD[r['conclusion']]}；提交 {r['head'][:12]} 的状态已更新")
            return 0
        if a.action == "setup" and (a.apply or a.undo):
            reviewers.login_as(a.by)
        if a.action == "setup":  # needs a Maintainer; the service does not, so it is another token
            gl = gitlab_adapter.GitLab(a.gitlab, os.environ.get("ADSS_GITLAB_ADMIN_TOKEN", ""))
            todo = list(dict.fromkeys(a.project + gitlab_adapter.in_groups(gl, a.group)))
            if not todo:
                raise ValueError("没有项目：写 --project 或 --group")
            say = lambda line: print(line, flush=True)
            try:
                if a.undo:
                    return 1 if any(gitlab_adapter.ASK in line for line in gitlab_adapter.undo(gl, todo, a.hook, a.keep_checks, say)) else 0
                gitlab_adapter.setup(gl, todo, a.hook, secret, a.apply, a.mode == "gate", say)
            except gitlab_adapter.Unfinished as e:
                print(e)
                return 3
            if not a.apply:
                print("只显示，没有修改。确认后加 --apply")
            return 0
        if a.action == "publish":
            r = json.loads(a.report.read_text("utf-8"))
            print(gitlab_adapter.publish(gitlab_adapter.GitLab(a.gitlab, token), a.project, a.mr, r, status=not a.no_status, gate=a.mode == "gate"))
            return 0
        if not a.project and not a.group:
            raise ValueError("没有项目：写 --project 或 --group")
        run = lambda repo, base, head, project, asked: merge_request_audit.audit(repo, base, head, std, a.model, online=a.online, project=project, registered_only=a.registered_only,
                                                                                          skills=skills, about=asked)
        gl = gitlab_adapter.GitLab(a.gitlab, token)
        return gitlab_adapter.serve(gl, secret, list(dict.fromkeys(a.project + gitlab_adapter.in_groups(gl, a.group))), run, a.host, a.port, a.sweep, a.group, a.mode == "gate")
    p.set_defaults(fn=go)

"""K20 command `merge-request`: one audit on this computer or in a pipeline, and the service for GitLab."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from human_approval import reviewers
from security_policies import coding_rules
from security_policies.model_review import ask, models
from . import audit_skills, change_checks, finding_objections, gitlab_adapter, merge_request_audit, unfinished_audit
from .model_patience import answers


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("run", help="审计一个提交范围，写出报告")
    x.add_argument("base"), x.add_argument("head", nargs="?", default="HEAD")
    x.add_argument("--repo", type=Path, default=Path(".")), x.add_argument("--out", type=Path, help="报告目录；不写时只打印")
    x.add_argument("--no-ai", action="store_true", help="只用规则，代码不发给模型。不算完成的审计：没有发现问题时退出码也是 1")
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
    z.add_argument("--policy", type=lambda x: Path(x) if x else None, metavar="文件", help="管理员的策略：哪些项目在审计没有完成时可以先合并，以及找谁。不写或为空时全部阻断。见 examples/merge-request-policy.yaml")
    w = s.add_parser("setup", help="为项目添加 Webhook（合并请求和评论）；只有 --mode gate 才修改合并检查。不加 --apply 时只显示要改什么")
    w.add_argument("--project", action="append", default=[], help="项目 ID，可以写多次"), w.add_argument("--hook", required=True, help="https://<代理>/gitlab/webhook")
    w.add_argument("--apply", action="store_true", help="执行修改"), w.add_argument("--undo", action="store_true", help="恢复本工具改过的合并检查，并删除 Webhook")
    w.add_argument("--keep-checks", action="store_true", help="与 --undo 一起用：只删除 Webhook，不改合并检查")
    reviewers.by_option(w)
    v = s.add_parser("accept-gaps", help="安全人员补审了没有完成的部分：把提交状态改为通过。必须修复的问题不能这样放行")
    v.add_argument("report_id", metavar="审计编号"), v.add_argument("--project", required=True, help="项目 ID"), v.add_argument("--by", required=True, help="security 或 admin，在终端登录"), v.add_argument("--note", required=True, help="怎样补审的"), reviewers.change_option(v)
    t = s.add_parser("show", help="打印一次审计的完整报告，或者写到目录")
    t.add_argument("report_id", metavar="审计编号"), t.add_argument("--out", type=Path, help="报告目录")
    f = s.add_parser("follow-ups", help="列出待补审：模型审计没有完成的合并请求")
    f.add_argument("--all", action="store_true", help="也列出已经结束的")
    o = s.add_parser("objections", help="列出开发者对发现的异议，最先到期的在前")
    o.add_argument("--all", action="store_true", help="也列出已经答复的")
    n = s.add_parser("answer-objection", help="安全人员答复一条异议，结果写回合并请求")
    n.add_argument("objection_id", metavar="异议编号"), n.add_argument("decision", choices=("accept", "reject"), help="accept：异议成立，这条发现不再阻断这个合并请求；reject：不成立")
    n.add_argument("--by", required=True, help="security 或 admin，在终端登录"), n.add_argument("--note", required=True, help="依据，开发者会看到")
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
            change_checks.need_changes(a.repo, a.base, a.head)
            asked = {"mr": a.mr, "author": a.author, "requirement": [{"source": f.name, "text": f.read_text("utf-8")} for f in a.requirement]}
            r = merge_request_audit.audit(a.repo, a.base, a.head, std, a.model, ai=not a.no_ai, online=a.online, project=a.project, registered_only=a.registered_only, skills=skills, about=asked)
            if a.out:
                merge_request_audit.write(r, a.out)
            print(merge_request_audit.markdown(r))
            return merge_request_audit.exit_code(r)
        if a.action == "show":
            r = merge_request_audit.stored(a.report_id)
            if a.out:
                merge_request_audit.write(r, a.out)
            print(f"已写到 {a.out}" if a.out else merge_request_audit.markdown(r))
            return 0
        day = lambda t: time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t))
        if a.action == "follow-ups":
            for x in (found := unfinished_audit.listing(not a.all)):
                print(f"{x['path']}!{x['iid']}  {x['sha'][:12]}  {x['audit']}  {x['state']}  {merge_request_audit.CAUSES.get(x['cause'], '')}  {'已允许合并' if x['allowed'] else '没有允许合并'}  登记于 {day(x['at'])}  {x['note']}{'  ' + x['ticket'] if x['ticket'] else ''}")
            print(f"共 {len(found)} 个" + ("。模型恢复后由审计服务自动重跑；state 是 stuck 时要由人补审，再运行 merge-request accept-gaps" if found else ""))
            return 0
        if a.action == "objections":
            for x in (found := finding_objections.listing(not a.all)):
                print(f"{x['id']}  {x['path']}!{x['iid']}  发现 {x['finding'][:10]}  {finding_objections.STATES[x['state']]}  期限 {day(x['due'])}  {x['person']}：{x['reason']}{'  答复：' + x['answer'] if x['answer'] else ''}")
            print(f"共 {len(found)} 条" + ("。答复：merge-request answer-objection 编号 accept 或 reject --by 自己的编号 --note 依据" if found else ""))
            return 0
        if a.action == "answer-objection":
            reviewers.login(a.by)
            x = finding_objections.answer(a.objection_id, a.by, a.decision == "accept", a.note)
            print(f"已记录：{finding_objections.STATES[x['state']]}。审计服务会把答复写到 {x['path']}!{x['iid']}{'，并重跑审计' if x['state'] == 'accepted' else ''}")
            return 0
        token, secret = os.environ.get("ADSS_GITLAB_TOKEN", ""), os.environ.get("ADSS_GITLAB_WEBHOOK_SECRET", "")
        if a.action == "accept-gaps":
            gl = gitlab_adapter.GitLab(a.gitlab, token)
            reviewers.login(a.by)
            r = merge_request_audit.accept_gaps(a.report_id, a.by, a.note, a.change)
            gitlab_adapter.tell(gl, a.project, r)
            print(f"已记录。{merge_request_audit.headline(r)}；提交 {r['head'][:12]} 的状态已更新")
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
        gl, policy = gitlab_adapter.GitLab(a.gitlab, token), unfinished_audit.load(a.policy)
        use = list(a.model or models()[:2])
        ready = lambda: bool(use) and all(answers(ask, m) for m in use)
        return gitlab_adapter.serve(gl, secret, list(dict.fromkeys(a.project + gitlab_adapter.in_groups(gl, a.group))), run, a.host, a.port, a.sweep, a.group, a.mode == "gate", policy, ready)
    p.set_defaults(fn=go)

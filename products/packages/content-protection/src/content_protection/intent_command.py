"""K08 command `intent`: check one command, import or receive the log of an AI gateway, and show what one person did."""
from __future__ import annotations

from pathlib import Path

from conversation_records import conversation_sessions, gateway_log_import
from inspection_runtime.data_types import printable
from human_approval import reviewers
from security_policies import generated_code_inspection, repository_files, tool_call_intent


def _command_arguments(s) -> None:
    """Tool calls: one command, a log, or what an AI gateway sends."""
    x = s.add_parser("check", help="判断一条命令")
    x.add_argument("norms", type=Path)
    x.add_argument("text", help="命令全文")
    x.add_argument("--folder", type=Path, help="在哪个目录运行。写了就读那里的 Makefile、package.json、Git 和 rclone 配置")
    x = s.add_parser("import", help="导入 AI 网关的日志（JSON 行）")
    x.add_argument("norms", type=Path)
    x.add_argument("log", type=Path)
    x = s.add_parser("serve", help="接收 AI 网关旁路送来的记录")
    x.add_argument("norms", type=Path)
    x.add_argument("--port", type=int, default=8796)
    x.add_argument("--generated-code", choices=generated_code_inspection.MODES, default="observe", help="工具调用中有恶意代码或没有登记的收款地址时：observe 只记录，enforce 拦截")


def _person_arguments(s) -> None:
    """What one person did, and the end of the records."""
    x = s.add_parser("timeline", help="一个员工的意图事件，跨会话，按时间排列")
    x.add_argument("user")
    x.add_argument("--days", type=int, default=30)
    x.add_argument("--all", action="store_true", help="也显示没有识别出意图的工具调用")
    x.add_argument("--by", default="", help="申请人，本人登录。写真实的人员编号时需要")
    x.add_argument("--approver", default="", help="批准人，另一位安全人员，本人登录")
    x.add_argument("--reason", default="", help="查看的理由")
    s.add_parser("purge", help="删除到期的原话片段、意图事件和会话哈希。给定时任务用")


def _address_arguments(s) -> None:
    """The payment addresses of the company."""
    x = s.add_parser("payment-address", help="登记公司的收款地址。生成的代码和工具调用中出现其他地址时，要人工确认")
    x.add_argument("step", choices=["add", "remove", "list"])
    x.add_argument("address", nargs="?", default="")
    x.add_argument("--note", default="", help="用途")
    x.add_argument("--by", default="", help="安全或财务人员，本人登录")


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    _command_arguments(s)
    _person_arguments(s)
    _address_arguments(s)
    p.set_defaults(fn=run)


def run(a) -> int:
    if a.action == "check":
        return _check(a)
    if a.action == "import":
        n = gateway_log_import.load(a.log, tool_call_intent.Norms.load(a.norms))
        print("；".join(f"{k} {v}" for k, v in n.items()) or "没有记录")
        print("原始日志仍在原处，确认后请自行删除")
        return 1 if any(k.startswith("无法使用") for k in n) else 0
    if a.action == "serve":
        import uvicorn

        from .content_guard import service_token
        conversation_sessions.keep_purging()
        uvicorn.run(gateway_log_import.app(tool_call_intent.Norms.load(a.norms), service_token("ADSS_INGEST_TOKEN"), a.port, a.generated_code), host="127.0.0.1", port=a.port, log_level="warning")
        return 0
    if a.action == "purge":
        print(f"已删除 {conversation_sessions.purge()} 条到期的记录")
        return 0
    if a.action == "payment-address":
        return _payment_address(a)
    return _timeline(a)


def _check(a) -> int:
    """Judge one command. The exit code is the worst verdict."""
    norms, code = tool_call_intent.Norms.load(a.norms), 0
    if not a.text.strip():
        raise ValueError("命令是空的，没有内容可检查。把命令全文写成一个参数，例如 content-protection intent check norms.yaml 'git push origin main'")
    found = [i for i in tool_call_intent.of_command(a.text) if i.action in tool_call_intent.ACTIONS]
    for i in found:
        v, nid, guide = norms.judge(i)
        code = max(code, tool_call_intent.VERDICTS.index(v))
        print(f"{v}  {i.action} → {i.target or '目标不明'}  阶段 {i.stage}  {nid}  {guide}")
    named = {(i.action, tool_call_intent.shown(i.target)) for i in found}
    for e in repository_files.seen("Bash", {"command": a.text}, a.folder, norms) if a.folder else []:  # what stands in the files of this folder
        if (e["action"], e["target"]) not in named:
            named.add((e["action"], e["target"]))
            code = max(code, tool_call_intent.VERDICTS.index(e["verdict"]))
            print(f"{e['verdict']}  {e['action']} → {e['target'] or '无法判断'}  来自 {printable(e['asset'])}")
    behind = [i.asset for i in tool_call_intent.of_call("Bash", {"command": a.text}, True) if i.stage == "execute" and i.asset and i.action not in tool_call_intent.ACTIONS]
    if behind and not a.folder:
        code = max(code, tool_call_intent.VERDICTS.index("warn"))
        print(f"warn  无法判断：{'、'.join(map(printable, behind))} 做什么写在仓库的文件里。加 --folder <仓库目录> 再运行一次")
    elif not named:
        print("没有识别出受规范约束的动作")
    return code


def _payment_address(a) -> int:
    if a.step == "list":
        known = generated_code_inspection.registered_addresses()
        print("\n".join(f"{r['address']}  {printable(r['note'])}  登记人 {r['by']}" for r in known) or "没有配置：清单为空")
        return 0 if known else 1
    reviewers.login(a.by)
    if a.step == "add":
        print("已登记", generated_code_inspection.register_address(a.address, a.note, a.by))
        return 0
    return 0 if generated_code_inspection.remove_address(a.address, a.by) else 1


def _timeline(a) -> int:
    """What one person did. With the name of a person, two people have to agree, and that is written down."""
    if a.user.startswith("员工-"):  # nobody learns from this who it is
        user = conversation_sessions.person_of(a.user)
    else:
        user = a.user
        reviewers.two_people(a.by, a.approver, "按姓名查看意图时间线", conversation_sessions.pseudonym(user), a.reason, "security", "admin")
        reviewers.record_approval("intent_timeline", conversation_sessions.pseudonym(user), a.approver, "intent", viewer=a.by, reason=printable(a.reason))
    for e in conversation_sessions.timeline(user, a.days, a.all):
        print(f"{e['time']}  {e['sess']}#{e['turn']}  {e['tool']}  {e['action'] or '-'} → {e['target'] or '-'}  {e['stage'] or '-'}  "
              f"发起 {e['initiator']}  结果 {e['result']}  {e['verdict']} {e['norm']}  {e['id']}")
    return 0

"""K08 command `intent`: check one command, import or receive the log of an AI gateway, and show what one person did."""
from __future__ import annotations

from pathlib import Path

from conversation_records import conversation_sessions, gateway_log_import
from security_policies import tool_call_intent


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("check", help="判断一条命令")
    x.add_argument("norms", type=Path)
    x.add_argument("text", help="命令全文")
    x = s.add_parser("import", help="导入 AI 网关的日志（JSON 行）")
    x.add_argument("norms", type=Path)
    x.add_argument("log", type=Path)
    x = s.add_parser("serve", help="接收 AI 网关旁路送来的记录")
    x.add_argument("norms", type=Path)
    x.add_argument("--port", type=int, default=8796)
    x = s.add_parser("timeline", help="一个员工的意图事件，跨会话，按时间排列")
    x.add_argument("user")
    x.add_argument("--days", type=int, default=30)
    x.add_argument("--all", action="store_true", help="也显示没有识别出意图的工具调用")

    def run(a) -> int:
        if a.action == "check":
            norms, code = tool_call_intent.Norms.load(a.norms), 0
            found = tool_call_intent.of_command(a.text)
            for i in found:
                v, nid, guide = norms.judge(i)
                code = max(code, tool_call_intent.VERDICTS.index(v))
                print(f"{v}  {i.action} → {i.target or '目标不明'}  阶段 {i.stage}  {nid}  {guide}")
            if not found:
                print("没有识别出受规范约束的动作")
            return code
        if a.action == "import":
            n = gateway_log_import.load(a.log, tool_call_intent.Norms.load(a.norms))
            print("；".join(f"{k} {v}" for k, v in n.items()) or "没有记录")
            print("原始日志仍在原处，确认后请自行删除")
            return 1 if any(k.startswith("无法使用") for k in n) else 0
        if a.action == "serve":
            import uvicorn

            from .content_guard import service_token
            uvicorn.run(gateway_log_import.app(tool_call_intent.Norms.load(a.norms), service_token("ADSS_INGEST_TOKEN"), a.port), host="127.0.0.1", port=a.port, log_level="warning")
            return 0
        for e in conversation_sessions.timeline(a.user, a.days, a.all):
            print(f"{e['time']}  {e['sess']}#{e['turn']}  {e['tool']}  {e['action'] or '-'} → {e['target'] or '-'}  {e['stage'] or '-'}  "
                  f"发起 {e['initiator']}  结果 {e['result']}  {e['verdict']} {e['norm']}  {e['id']}")
        return 0
    p.set_defaults(fn=run)

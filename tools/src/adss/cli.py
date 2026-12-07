"""adss: one command for every component. The components with their own module add their own subcommand."""
from __future__ import annotations

import argparse
import asyncio
import getpass
import importlib
import json
import os
import sys
from pathlib import Path

from .models import Report, Verdict, printable

# Each module has register(subparsers). They load when the command starts, so a broken one is found at once.
COMPONENTS = ["assets", "people", "shadow", "modelgw", "rag", "dlp", "secretstore", "identity", "sandbox", "egress", "verify", "deploy", "workflow", "runtime", "cloudenv",
              "admission", "modelfile", "registry", "gwaudit", "baseline",
              "redteam", "prgate", "design", "proto", "auditai", "siem", "playbook", "decision", "label", "phish", "console"]
ICON = {"PASS": "✅", "REVIEW": "🟡", "REJECT": "⛔"}


def show(r: Report) -> None:
    v = r.verdict.name
    print(f"{ICON[v]} {v}  {r.kind}  {printable(r.target)}")
    for f in sorted(r.findings, key=lambda f: -f.severity):
        print(f"   [{f.severity.name}] {f.rule} {f.title}  {f.file}:{f.line}  ({f.control})")
        if f.evidence:
            print(f"        {f.evidence}")
    for g in r.gaps:
        print(f"   [未覆盖] {g}")
    if r.llm_summary:
        print(f"   大模型（{r.llm}）：{r.llm_summary}")


def sarif(reports: list[Report], root: Path) -> dict:
    level = {4: "error", 3: "error", 2: "warning", 1: "note"}
    rules, results = {}, []
    for r in reports:
        base = Path(r.target)
        for f in r.findings:
            rules[f.rule] = {"id": f.rule, "shortDescription": {"text": f.title if f.engine == "rules" else f.rule}}
            path = base / f.file if base.is_dir() else base
            try:
                uri = path.resolve().relative_to(root.resolve()).as_posix()
            except ValueError:
                uri = path.name
            results.append({"ruleId": f.rule, "level": level[int(f.severity)], "message": {"text": f"{f.title}：{f.evidence}（{f.control}）"},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": f.line}}}]})
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "adss", "rules": list(rules.values())}}, "results": results}]}


def discover(root: Path) -> list[tuple[Path, str]]:
    """Find every agent component in a repository."""
    out: list[tuple[Path, str]] = []
    skip = {".git", "node_modules", ".venv", "samples"}
    for cur, dirs, files in os.walk(root):
        here = Path(cur)
        dirs[:] = [d for d in dirs if d not in skip]
        if "SKILL.md" in files:
            out.append((here, "skill"))
            dirs.clear()
            continue
        in_agent_dir = any(p in (".claude", ".codex", ".agents") for p in here.parts)
        for n in files:
            if n in ("CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "AGENTS.override.md"):
                out.append((here / n, "rule"))
            elif n == ".mcp.json" or (n == "config.toml" and here.name == ".codex"):
                out.append((here / n, "mcp-config"))
            elif in_agent_dir and n.endswith((".md", ".json", ".sh", ".py", ".js")):
                out.append((here / n, "rule"))
    return out


def cmd_scan(a) -> int:
    from .scan import scan_path
    path = Path(a.path)
    if a.kind == "auto":
        if path.is_dir():
            targets = [(path, "skill")] if (path / "SKILL.md").exists() else discover(path)
        else:
            targets = [(path, "mcp-config" if path.suffix in (".json", ".toml") else "rule")]
    else:
        targets = [(path, a.kind)]
    reports = [scan_path(p, k, a.llm, not a.no_cache) for p, k in targets]
    if a.format == "json":
        print(json.dumps([r.to_dict() for r in reports], ensure_ascii=False, indent=2))
    elif a.format == "sarif":
        print(json.dumps(sarif(reports, Path.cwd()), ensure_ascii=False, indent=2))
    else:
        for r in reports:
            show(r)
        if not reports:
            print("没有找到 Agent 组件")
    worst = max((r.verdict for r in reports), default=Verdict.PASS)
    return int(worst) if worst >= Verdict[a.fail_on.upper()] else 0


def cmd_install(a) -> int:
    from .install import InstallError, install_mcp, install_skill
    try:
        if a.what == "skill":
            print(f"已安装：{install_skill(a.source, a.client, a.scope, a.llm, a.accept_risk, show)}")
        else:
            if bool(a.url) == bool(a.command):
                raise InstallError("在 --url 和 -- <启动命令> 中选择一个")
            server = {"url": a.url} if a.url else {"command": a.command[0], "args": a.command[1:]}
            install_mcp(a.name, server, a.client, a.scope, a.llm, a.accept_risk, show)
            print(f"已安装：{a.name}")
        return 0
    except InstallError as e:
        print(f"⛔ {e}", file=sys.stderr)
        return 2


def cmd_status(a) -> int:
    from .install import status
    rows = status(Path.cwd())
    for s in rows:
        print({"ok": "✅ 已登记", "changed": "⛔ 已变更", "unregistered": "🟡 未登记"}[s["state"]], printable(str(s["path"])))
    from .store import emit
    emit("component_status", "install", changed=[s["path"].name for s in rows if s["state"] == "changed"], unregistered=[s["path"].name for s in rows if s["state"] == "unregistered"])
    return 2 if any(s["state"] == "changed" for s in rows) else 0


def cmd_gate(a) -> int:
    from . import gate
    from .install import at_terminal, human_confirms, human_types
    state, audit = gate.State(), gate.Audit()
    if a.action in ("run", "pin"):
        policy = gate.Policy.load(a.policy)
        if a.action == "run":
            gate.build(policy).run(show_banner=False)
            return 0
        from .scan import scan_tools, tool_fingerprint
        tools = asyncio.run(gate.fetch_tools(policy))
        report = scan_tools(tools, a.llm)
        show(report)
        for s, ts in tools.items():
            for t in ts:
                tp = policy.tools.get(f"{s}.{t['name']}")
                print(f"   {s}.{t['name']}: {tp.risk + ' → 结果 ' + tp.result_trust if tp else '不在白名单，将被隐藏'}")
        if report.verdict != Verdict.PASS and not human_confirms("pin", f"⚠️  裁决为 {report.verdict.name}。"):
            print("未登记", file=sys.stderr)
            return 2
        p = gate.pins_path(policy)
        p.parent.mkdir(exist_ok=True)
        p.write_text(json.dumps({s: {t["name"]: tool_fingerprint(t) for t in ts} for s, ts in tools.items()}, indent=2), "utf-8")
        audit.write(event="pin", agent=policy.agent, verdict=report.verdict.name)
        print(f"已登记 {sum(map(len, tools.values()))} 个工具")
    elif a.action == "pending":
        for rid, d, _ in state.pending():
            print(f"{rid}  {d['tool']}  {d['trust']} × {d['risk']}  {printable(json.dumps(d['args'], ensure_ascii=False))}")
    elif a.action in ("approve", "reject"):
        item = next((d for rid, d, _ in state.pending() if rid == a.id), None)
        if not item:
            print("请求不存在或已过期", file=sys.stderr)
            return 2

        def ask(d: dict) -> str | None:
            for k in ("agent", "tool", "trust", "risk"):
                print(f"{k:>6}: {printable(str(d[k]))}")
            print(f"  原因: {printable('；'.join(d['reasons']), 400)}")
            for k, v in d["args"].items():  # full parameters, never shortened
                print(f"  参数 {printable(str(k))} = {printable(json.dumps(v, ensure_ascii=False), 1_000_000)}")
            return human_types(d["tool"], "只批准这一次、这一组参数。") if a.action == "approve" else None

        # Without a terminal this may be the agent. It must not see the test: it could tell the approver.
        if a.action == "approve" and at_terminal() and (drill := state.drill(a.id)):
            test, why = drill
            outcome = gate.drill_outcome(ask(test), test["tool"])
            if state.finish_drill(a.id, outcome):  # no approver here: the rate is for the process, not for a person
                audit.write(event="drill_result", agent=test["agent"], tool=test["tool"], outcome=outcome, why=why)
            print({"caught": "\n✅ 这是一条测试请求，你拦住了它。", "missed": "\n⚠️  这是一条测试请求，应该拒绝。没有执行任何操作。",
                   "unclear": "\n这是一条测试请求。输入不是工具名，也不是拒绝，所以不计入统计。"}[outcome] + f"\n   应该拒绝的原因：{printable(why, 400)}\n\n下面是真正的请求：")
        typed = ask(item)
        if a.action == "approve" and typed != item["tool"]:
            print("未批准。批准必须由本人在终端中完成。", file=sys.stderr)
            return 2
        ok = state.resolve(a.id, a.action == "approve")
        audit.write(event=a.action, id=a.id, agent=item["agent"], tool=item["tool"], ok=ok, approver=getpass.getuser())
        print("已处理" if ok else "请求已过期")
    elif a.action == "drills":
        c = state.drill_counts()
        rate, low, high = gate.catch_rate(c["caught"], c["missed"])
        print(f"测试请求：拦住 {c['caught']}，漏过 {c['missed']}，不计入 {c['unclear']}")
        if not c["caught"] + c["missed"]:
            print("还没有结果。在策略中配置 drills。")
            return 0
        print(f"拦截率 {rate:.0%}，95% 区间 {low:.0%} 至 {high:.0%}，下限 {a.min:.0%}")
        if c["caught"] + c["missed"] < gate.MIN_DRILLS:
            print(f"样本少于 {gate.MIN_DRILLS} 条，不下结论。继续收集。")
            return 0
        print("低于下限。减少需要确认的请求，或者把这类操作改为拒绝。不要只增加第二位审批人。" if high < a.min else
              "达到下限。" if low >= a.min else "样本还不能说明是否达到下限。继续收集。")
        return 1 if high < a.min else 0
    elif a.action == "kill":
        state.kill(a.agent, a.reason)
        audit.write(event="kill", agent=a.agent, reason=a.reason)
        print(f"已停止 {a.agent}")
    elif a.action == "resume":
        if not human_confirms(a.agent, "恢复前，确认事件已经处理。"):
            print("未恢复", file=sys.stderr)
            return 2
        state.resume(a.agent)
        audit.write(event="resume", agent=a.agent)
    elif a.action == "verify":
        n, bad = audit.verify()
        print(f"审计日志 {n} 条，" + (f"第 {bad} 条处链条断裂" if bad else "链条完整"))
        return 2 if bad else 0
    return 0


def guard_app(llm: bool = False, allow_hosts: list[str] | None = None):
    from starlette.applications import Starlette
    from starlette.concurrency import run_in_threadpool
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    from .guard import check

    async def handle(request):
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > 1_000_000:
                return JSONResponse({"error": "内容过大"}, 413)
        try:
            data = json.loads(body)
            text, direction = data["text"], data.get("direction", "input")
            if not isinstance(text, str) or direction not in ("input", "output"):
                raise ValueError
        except (ValueError, KeyError, TypeError, AttributeError):
            return JSONResponse({"error": "需要 text（字符串）和 direction（input 或 output）"}, 400)
        judge = None
        if llm:
            from .llm import judge_content as judge
        r = await run_in_threadpool(check, text, direction, allow_hosts, judge)
        return JSONResponse({"action": r.action, "text": r.text, "data_level": r.data_level, "hits": r.hits})

    return Starlette(routes=[Route("/v1/check", handle, methods=["POST"]),
                             Route("/healthz", lambda r: JSONResponse({"ok": True}))])


def cmd_guard(a) -> int:
    hosts = a.allow_host or []
    if a.action == "serve":
        import uvicorn
        uvicorn.run(guard_app(a.llm == "on", hosts), host="127.0.0.1", port=a.port, log_level="warning")
        return 0
    from .guard import check
    judge = None
    if a.llm == "on" and a.direction == "input":
        from .llm import judge_content as judge
    r = check(sys.stdin.read(), a.direction, hosts, judge)
    print(json.dumps({"action": r.action, "text": r.text, "data_level": r.data_level, "hits": r.hits}, ensure_ascii=False, indent=2))
    return 2 if r.action == "block" else 0


def main() -> None:
    p = argparse.ArgumentParser(prog="adss", description="ADSS 工具 MVP")
    sub = p.add_subparsers(dest="cmd", required=True)

    def llm(x, default="on"):
        x.add_argument("--llm", choices=["on", "off"], default=default, help="大模型判定；on 时不可用则裁决为 REVIEW")

    s = sub.add_parser("scan", help="扫描 Skill、MCP 配置、规则文件、插件或整个仓库")
    s.add_argument("path")
    s.add_argument("--kind", choices=["auto", "skill", "plugin", "rule", "mcp-config", "package"], default="auto")
    s.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    s.add_argument("--fail-on", choices=["review", "reject"], default="review")
    s.add_argument("--no-cache", action="store_true")
    llm(s)
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("install", help="先扫描，再安装扫描过的副本")
    w = s.add_subparsers(dest="what", required=True)
    for what in ("skill", "mcp"):
        x = w.add_parser(what)
        x.add_argument("source" if what == "skill" else "name")
        x.add_argument("--client", choices=["claude", "codex"], default="claude")
        x.add_argument("--scope", choices=["user", "project"], default="user")
        x.add_argument("--accept-risk", action="store_true", help="人工接受风险，只能在终端中使用")
        llm(x)
        if what == "mcp":
            x.add_argument("--url")
        x.set_defaults(fn=cmd_install, command=[])

    sub.add_parser("status", help="比对已安装的 Skill 与登记记录").set_defaults(fn=cmd_status)

    s = sub.add_parser("gate", help="MCP 策略网关")
    g = s.add_subparsers(dest="action", required=True)
    for n in ("run", "pin"):
        x = g.add_parser(n)
        x.add_argument("policy", type=Path)
        llm(x)
    for n in ("approve", "reject"):
        g.add_parser(n).add_argument("id")
    x = g.add_parser("kill")
    x.add_argument("agent", help="Agent 名称，* 表示全部")
    x.add_argument("--reason", default="人工停止")
    g.add_parser("resume").add_argument("agent")
    g.add_parser("pending")
    g.add_parser("verify")
    g.add_parser("drills", help="审批人拦住了多少测试请求").add_argument("--min", type=float, default=0.8, help="拦截率的下限，默认 0.8")
    s.set_defaults(fn=cmd_gate)

    s = sub.add_parser("guard", help="输入输出护栏")
    g = s.add_subparsers(dest="action", required=True)
    for n in ("check", "serve"):
        x = g.add_parser(n)
        x.add_argument("--allow-host", action="append")
        llm(x, "off")
        if n == "serve":
            x.add_argument("--port", type=int, default=8790)
        else:
            x.add_argument("--direction", choices=["input", "output"], default="input")
    s.set_defaults(fn=cmd_guard)

    s = sub.add_parser("hook", help="供 Claude Code 和 Codex 调用")
    s.add_argument("--client", choices=["claude", "codex"], required=True)
    llm(s)
    s.set_defaults(fn=lambda a: __import__("adss.hook", fromlist=["main"]).main(a.client, a.llm))

    s = sub.add_parser("eval", help="在样本集上统计漏报和误报")
    s.add_argument("samples", type=Path)
    llm(s)
    s.set_defaults(fn=lambda a: __import__("adss.evaluate", fromlist=["main"]).main(a.samples, a.llm))

    for m in COMPONENTS:
        importlib.import_module(f"adss.{m}").register(sub)

    argv, command = sys.argv[1:], []
    if "--" in argv:
        i = argv.index("--")
        argv, command = argv[:i], argv[i + 1:]
    a = p.parse_args(argv)
    if command:
        a.command = command
    try:
        code = a.fn(a)
    except (OSError, ValueError, KeyError, RuntimeError, PermissionError) as e:
        print(f"错误：{printable(str(e), 400)}", file=sys.stderr)
        code = 3
    sys.exit(code)


if __name__ == "__main__":
    main()

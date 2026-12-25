"""K02 command `endpoint-inventory`: the logs, this computer, and snapshots of a fleet with their risks and tickets."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from inspection_runtime.state_store import emit
from . import macos_collection, risk_trends, service_discovery, snapshot_history, snapshot_inventory


def _import_batch(args) -> int:
    try:
        with args.batch.open('rb') as stream:
            raw = stream.read(8_388_609)
        if len(raw) > 8_388_608:
            raise ValueError('oversize')
        data = json.loads(raw)
        if args.check_result:
            risk_trends.attach(data, args.check_result)
        result = snapshot_inventory.inventory(data)
        if args.observed:
            result["batch"] = snapshot_history.save(data, args.observed)
    except (OSError, ValueError, OverflowError, RecursionError, KeyError, TypeError, AttributeError):
        print(f'错误：{args.batch}：批次无效。请检查文件大小、字段、设备范围和策略冲突。', file=sys.stderr)
        return 3
    print(json.dumps(result, indent=2))
    return int(bool(result['unknown']) or any(snapshot_inventory.needs_review(r) for r in result['observations']))


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("report", help="分析 Squid、dnsmasq 或 CSV 日志；不给文件时分析出站代理的记录")
    x.add_argument("log", type=Path, nargs="?")
    x.add_argument("--format", choices=["text", "json"], default="text")
    local = s.add_parser('local', help='macOS 本机只读盘点并保存快照')
    local.add_argument('--skill-dir', action='append', default=[], metavar='CLIENT=DIR', help='只读检查指定目录的一级子目录 SKILL.md')
    local.add_argument('--mcp-config', action='append', default=[], metavar='CLIENT=FILE', help='只读检查指定 JSON/TOML MCP 配置')
    local.add_argument('--model-config', action='append', default=[], metavar='CLIENT=FILE', help='仅盘点指定配置中的模型端点')
    local.add_argument('--policy', type=Path, help='可信管理员提供的版本规则 JSON')
    local.add_argument('--console', action='store_true', help='盘点后启动只读控制台')
    local.add_argument('--port', type=int, default=8795)
    fleet_parser = s.add_parser("fleet", help="只读汇总授权终端快照，反查组件影响范围")
    fleet_parser.add_argument("batch", type=Path)
    fleet_parser.add_argument("--observed", help="指定带时区的采集时间并保存批次")
    for parser in (local, fleet_parser):
        parser.add_argument('--check-result', action='append', default=[], metavar='DEVICE,CLIENT,KEY,MODULE=FILE', help='关联静态检查 JSON 结果')
    s.add_parser('risks', help='输出风险体检报告 JSON').add_argument('--batch', type=int)
    s.add_parser("history", help="查询盘点、变化与工单")
    task = s.add_parser("assign", help="分派移除工单")
    for field in ('device', 'key', 'owner', 'due'):
        task.add_argument(field)
    verify = s.add_parser("retest", help="复测移除工单")
    verify.add_argument("ticket", type=int)
    verify.add_argument("reviewer")
    s.add_parser("blocklist", help="输出未批准服务的域名")
    s.add_parser("host", help="列出本机安装过的 AI 工具")

    def run(a) -> int:
        if a.action == 'risks':
            return risk_trends.command(a)
        if a.action == 'local':
            return macos_collection.run(a)
        if a.action in ('assign', 'history', 'retest'):
            return snapshot_history.command(a)
        if a.action == "fleet":
            return _import_batch(a)
        if note := service_discovery.unchecked():
            print(note, file=sys.stderr)
        if a.action == "blocklist":
            print("\n".join(service_discovery.blocklist()))
        elif a.action == "host":
            for t in service_discovery.local_tools(Path.home()):
                print("✅ 已批准" if t["approved"] else "🟡 未登记", t["tool"], t["path"])
        else:
            r = service_discovery.report(service_discovery.parse(a.log.read_text("utf-8", "replace")) if a.log else service_discovery.egress_records())
            bad = [x for x in r["apps"] if not x["approved"]]
            emit("shadow_report", "shadow", events=r["events"], unapproved=[x["app"] for x in bad], unknown=len(r["unknown"]))
            if a.format == "json":
                print(json.dumps(r, ensure_ascii=False, indent=2))
            else:
                for x in r["apps"]:
                    print(f"{'✅' if x['approved'] else '⛔'} {x['app']:<18}{x['category']:<12}风险 {x['risk']}  用户 {len(x['users'])}  请求 {x['requests']}  上传 {x['bytes_up'] / 1e6:.1f} MB")
                for h, u in r["unknown"].items():
                    print(f"❓ {h}  用户 {len(u)}（不在目录中，名称像 AI 服务）")
            return 1 if bad or r["unknown"] else 0
        return 0
    p.set_defaults(fn=run)

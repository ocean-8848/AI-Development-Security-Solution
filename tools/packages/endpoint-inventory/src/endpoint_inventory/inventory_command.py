"""K02 command `endpoint-inventory`: the logs, this computer, and snapshots of a fleet with their risks and tickets."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from human_approval import reviewers
from inspection_runtime.state_store import emit
from security_policies import service_catalog
from . import endpoint_commands, fleetdm_results, macos_collection, risk_trends, service_discovery, snapshot_history, snapshot_inventory


SHOWN = 30  # unknown hosts in the text output


def _import_batch(args) -> int:
    try:
        with args.batch.open('rb') as stream:
            raw = stream.read(8_388_609)
        if len(raw) > 8_388_608:
            raise ValueError('oversize')
        data = json.loads(raw)
        notes = fleetdm_results.merge(data, args.fleetdm, args.observed) if args.fleetdm else []
        if args.check_result:
            risk_trends.attach(data, args.check_result)
        result = snapshot_inventory.inventory(data)
        if args.observed:
            result["batch"] = snapshot_history.save(data, args.observed)
    except snapshot_history.BatchRefused as e:
        print(f'错误：{args.batch}：{e}', file=sys.stderr)
        return 3
    except (OSError, ValueError, OverflowError, RecursionError, KeyError, TypeError, AttributeError):
        print(f'错误：{args.batch}：批次无效。请检查文件大小、字段、设备范围和策略冲突。', file=sys.stderr)
        return 3
    print(json.dumps(result, indent=2))
    print(*notes, sep='\n', end='\n' if notes else '', file=sys.stderr)
    return int(bool(notes or result['unknown'] or result['problems']) or any(snapshot_inventory.needs_review(r) for r in result['observations']))


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("report", help="分析 Squid、dnsmasq 或 CSV 日志；不给文件时分析出站代理的记录")
    x.add_argument("log", type=Path, nargs="?")
    x.add_argument("--format", choices=["text", "json"], default="text")
    x.add_argument("--known", type=Path, metavar="FILE", help="公司已知的域名，每行一个，包括它的子域名；不再列为未知")
    x.add_argument("--upload-limit", type=float, default=5, metavar="MB", help="一个未知域名的上传达到这个量时返回 1（默认 5，建议值）")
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
    fleet_parser.add_argument("--fleetdm", type=Path, action="append", default=[], metavar="FILE", help="并入 Fleet（fleetdm.com）导出的 JSON 结果，可以写多次。查询和导出方法见 examples/fleetdm-queries.sql")
    for parser in (local, fleet_parser):
        parser.add_argument('--check-result', action='append', default=[], metavar='DEVICE,CLIENT,KEY,MODULE=FILE', help='关联静态检查 JSON 结果')
    s.add_parser('risks', help='输出风险体检报告 JSON').add_argument('--batch', type=int)
    s.add_parser("history", help="查询盘点、变化与工单")
    task = s.add_parser("assign", help="分派移除工单")
    for field in ('device', 'key', 'owner', 'due'):
        task.add_argument(field)
    reviewers.by_option(task)
    verify = s.add_parser("retest", help="复测移除工单")
    verify.add_argument("ticket", type=int)
    verify.add_argument("reviewer", help="复核人，本人在终端登录；角色是 security 或 admin，不能是工单的负责人")
    s.add_parser("blocklist", help="输出未批准服务的域名")
    s.add_parser("services", help="列出 AI 服务目录：名称、类别、风险、域名和来源")
    s.add_parser("host", help="列出本机安装过的 AI 工具")
    endpoint_commands.arguments(s)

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
        elif a.action == "services":
            for x in service_catalog.catalogue():
                print(x["app"], x["category"], f"风险 {x['risk']}", " ".join(x["domains"]), f"来源 {x['source']}", sep="\t")
        elif a.action == "host":
            for t in service_discovery.local_tools(Path.home()):
                print("✅ 已批准" if t["approved"] else "🟡 未登记", t["tool"], t["path"])
        else:
            r = service_discovery.report(service_discovery.parse(a.log.read_text("utf-8", "replace")) if a.log else service_discovery.egress_records(),
                                         service_discovery.known_domains(a.known))
            large = [x["host"] for x in r["unlisted"] if x["bytes_up"] >= a.upload_limit * 1e6]
            bad = [x for x in r["apps"] if not x["approved"]]
            emit("shadow_report", "shadow", events=r["events"], unapproved=[x["app"] for x in bad], unknown=len(r["unknown"]), unlisted=len(r["unlisted"]), large_uploads=large[:50])
            if a.format == "json":
                print(json.dumps(r, ensure_ascii=False, indent=2))
            else:
                for x in r["apps"]:
                    print(f"{'✅' if x['approved'] else '⛔'} {x['app']:<18}{x['category']:<12}风险 {x['risk']}  用户 {len(x['users'])}  请求 {x['requests']}  上传 {x['bytes_up'] / 1e6:.1f} MB")
                for h, u in r["unknown"].items():
                    print(f"❓ {h}  用户 {len(u)}（不在目录中，名称像 AI 服务）")
                if r["unlisted"]:
                    print(f"\n目录中没有的域名 {len(r['unlisted'])} 个，按上传量排序。中转站的名字不像 AI 服务，先看上传多的：")
                for x in r["unlisted"][:SHOWN]:
                    print(f"{'⛔' if x['host'] in large else '❓'} {x['host']}  用户 {len(x['users'])}  请求 {x['requests']}  上传 {x['bytes_up'] / 1e6:.1f} MB")
                if (left := len(r["unlisted"]) - SHOWN) > 0:
                    print(f"还有 {left} 个没有显示，用 --format json 查看全部")
            return 1 if bad or r["unknown"] or large else 0
        return 0
    p.set_defaults(fn=run)

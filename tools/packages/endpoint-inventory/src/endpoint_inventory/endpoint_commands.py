"""K02 The commands for the collector on computers, the central service, and the questions to it."""
from __future__ import annotations

import getpass
import json
import os
import sys
from collections import Counter
from pathlib import Path

from inspection_runtime.data_types import printable
from inspection_runtime.finding_output import conclude
from inspection_runtime.state_store import emit
from . import collector_package, device_directory, device_registry, endpoint_alerts, impact_query, report_service, usage_reconciliation
from .endpoint_collector import usable


def asked(question: str, ref: str = "") -> None:
    """Who asked is a part of the record, also at the command line."""
    emit("inventory_read", "shadow", reader=f"local:{getpass.getuser()}", question=question, ref=printable(ref, 200))


def package(a) -> int:
    digest = collector_package.build(a.out)
    print(f"{a.out}  SHA-256 {digest}")
    return 0


def enroll(a) -> int:
    path = device_registry.enroll(a.device, a.person, usable(a.server), a.out)
    print(f"{path}\n这个文件含有设备凭证。用 MDM 只发给这一台设备，发送后删除。再次登记同一设备时，旧凭证停用")
    return 0


def revoke(a) -> int:
    device_registry.revoke(a.device)
    print(f"{a.device} 的凭证已停用。它以前的记录保留")
    return 0


def expect(a) -> int:
    if bool(a.csv) == bool(a.jamf):
        raise ValueError("写一个 CSV 文件，或者用 --jamf 写 Jamf Pro 的地址")
    if a.jamf:
        who, secret = os.environ.get("JAMF_CLIENT_ID"), os.environ.get("JAMF_CLIENT_SECRET")
        if not who or not secret:
            raise ValueError("在环境变量 JAMF_CLIENT_ID 和 JAMF_CLIENT_SECRET 中写 API 客户端的编号和密钥")
        found, notes = device_directory.jamf(a.jamf, who, secret, a.token_path, a.inventory_path)
        n = device_registry.replace(found)
        print(*notes, sep="\n", end="\n" if notes else "")
    else:
        n = device_registry.expect(a.csv.read_text("utf-8"))
    print(f"公司共有 {n} 台设备。以前的清单已替换")
    return 0


def reader(a) -> int:
    if a.remove:
        device_registry.remove_reader(a.name)
        print(f"{a.name} 的读取令牌已停用")
    else:
        print(device_registry.add_reader(a.name, a.days))
        print(f"只显示这一次。{a.days} 天后失效", file=sys.stderr)
    return 0


def serve(a) -> int:
    local = a.host in ("127.0.0.1", "::1", "localhost")
    if bool(a.tls_cert) != bool(a.tls_key):
        raise ValueError("--tls-cert 和 --tls-key 要一起写")
    if not local and not a.tls_cert:
        raise ValueError("对外监听需要 --tls-cert 和 --tls-key。前面有 HTTPS 代理时，监听 127.0.0.1")
    import uvicorn
    print(f"{'https' if a.tls_cert else 'http'}://{a.host}:{a.port}", flush=True)
    uvicorn.run(report_service.app(), host=a.host, port=a.port, log_level="warning", ssl_certfile=a.tls_cert, ssl_keyfile=a.tls_key)
    return 0


def affected(a) -> int:
    asked("affected", a.ref)
    r = impact_query.affected(a.ref, a.fresh_hours)
    if a.alert:
        print(f"已写入 {impact_query.announce(r)} 条告警事件。下一步：incident-response detection run", file=sys.stderr)
    print({"text": impact_query.text, "csv": lambda x: impact_query.as_csv(x).rstrip("\n"), "json": lambda x: json.dumps(impact_query.as_check(x), ensure_ascii=False, indent=2)}[a.format](r))
    return impact_query.code(r)

STANDARD_SAYS = {"missing": "没有安装", "changed": "与安装的规则文件不是同一个版本", "overridden": "被 AGENTS.override.md 覆盖", "unreadable": "文件不能读取"}


def coverage(a) -> int:
    asked("coverage")
    c = report_service.coverage(a.fresh_hours)
    if a.alert:
        late = [{"rule": "SILENT", "device": x["device"], "user": x["person"], "severity": "medium", "subject": {"never": "从来没有上报", "silent": "停止上报"}[x["state"]]} for x in c["late"]]
        print(f"新增 {endpoint_alerts.update('endpoint_silent', ('SILENT',), late)} 条告警事件", file=sys.stderr)
    wrong = [(s["device"], x) for s in c["standard"] for x in s["places"] if x["state"] != "current"]
    if a.format == "json":
        print(json.dumps(c, ensure_ascii=False, indent=2))
    else:
        print(f"覆盖率 {c['percent']}%：{c['fresh']}/{c['expected']} 台设备在 {a.fresh_hours:g} 小时内上报" if c["expected"] else "不知道覆盖率：还没有导入设备总数，用 expected-devices 导入")
        for x in c["late"]:
            print(f"❓ {x['device']}  {x['person']}  " + (f"最近上报 {x['last']} UTC" if x["last"] else "从来没有上报"))
        for d in c["unlisted"]:
            print(f"🟡 {d}  已登记，但不在公司的设备清单中")
        for d, x in c["failed"].items():
            print(f"🟡 {d}  {len(x)} 个位置没有读到：{'、'.join(x[:5])}")
        for device, x in wrong:
            print(f"🟡 {device}  {x['client']} 的公司编码规范：{STANDARD_SAYS[x['state']]}")
        for (version, digest), n in sorted(Counter((x["version"] or "版本不明", x["sha256"][:12]) for x in c["standard"] if x["origin"] == "managed").items()):
            print(f"✅ 编码规范的规则文件 {version}（哈希 {digest}）：{n} 份")
    return 1 if c["late"] or c["failed"] or c["unlisted"] or wrong or not c["expected"] else 0


def reconcile(a) -> int:
    asked("reconcile")
    used, source = usage_reconciliation.usage(a.days, a.usage)
    f, notes, flags = usage_reconciliation.check(a.gateway, used, source, a.fresh_hours)
    if a.alert:
        notes.append(f"新增 {usage_reconciliation.alert(flags)} 条告警事件")
    return conclude(f, "shadow", "设备配置和网关使用记录", a.format, notes)


def arguments(s) -> None:
    def add(name, fn, text):
        x = s.add_parser(name, help=text)
        x.set_defaults(fn=fn)
        return x
    add("collector-package", package, "生成采集器：一个文件，由 MDM 下发").add_argument("--out", type=Path, default=Path("endpoint-collector.pyz"))
    x = add("enroll", enroll, "登记一台设备，生成它的采集器配置和凭证")
    x.add_argument("device"), x.add_argument("--person", required=True, help="使用者的人员代号，和网关的用户名一致时才能对账")
    x.add_argument("--server", required=True, help="中心服务的 https 地址"), x.add_argument("--out", type=Path, required=True, metavar="DIR")
    add("revoke-device", revoke, "停用一台设备的凭证").add_argument("device")
    x = add("expected-devices", expect, "导入 MDM 的设备总表，用来计算覆盖率")
    x.add_argument("csv", type=Path, nargs="?", help="含 device 和 person 列")
    x.add_argument("--jamf", metavar="URL", help="从 Jamf Pro 的 API 读取，设备编号是序列号")
    x.add_argument("--token-path", default=device_directory.TOKEN_PATH, help="Jamf Pro 取令牌的路径，旧版本不同")
    x.add_argument("--inventory-path", default=device_directory.INVENTORY_PATH, help="Jamf Pro 设备清单的路径，旧版本不同")
    x = add("reader", reader, "生成或停用读取令牌")
    x.add_argument("name"), x.add_argument("--days", type=int, default=90), x.add_argument("--remove", action="store_true")
    x = add("serve", serve, "启动中心服务，接收终端的报告")
    x.add_argument("--host", default="127.0.0.1"), x.add_argument("--port", type=int, default=8796), x.add_argument("--tls-cert"), x.add_argument("--tls-key")
    x = add("affected", affected, "查一个组件影响了谁：人、设备、安装时间、是否还在、哪些设备不知道")
    x.add_argument("ref", help="npm:postmark-mcp@1.0.16、插件市场/插件名，或内容指纹")
    x.add_argument("--format", choices=["text", "json", "csv"], default="text", help="csv 是处置清单，可以导入工单系统")
    x.add_argument("--alert", action="store_true", help="给每台仍有它的设备写一条告警事件")
    y = add("coverage", coverage, "列出多久没有上报的设备和覆盖率")
    y.add_argument("--format", choices=["text", "json"], default="text"), y.add_argument("--alert", action="store_true", help="给新出现的失联设备写告警事件")
    z = add("reconcile", reconcile, "对账：装有编码 Agent 却没有网关使用记录，或者配置指向外部地址")
    z.add_argument("--gateway", action="append", required=True, help="公司网关的地址，可以写多次")
    z.add_argument("--usage", type=Path, metavar="CSV", help="其他网关导出的使用记录，含 user 列；不写时读本机网关的审计日志")
    z.add_argument("--days", type=float, default=14, help="看最近多少天的使用记录（默认 14，建议值）")
    z.add_argument("--format", choices=["text", "json"], default="text"), z.add_argument("--alert", action="store_true", help="给新出现的问题写告警事件")
    for p in (x, y, z):
        p.add_argument("--fresh-hours", type=float, default=device_registry.FRESH_HOURS, help="多少小时内上报过才算最新（默认 48，建议值）")

"""K02 The commands for the collector on computers, the central service, and the questions to it."""
from __future__ import annotations

import getpass
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

from human_approval import reviewers, task_identity
from inspection_runtime.data_types import printable
from inspection_runtime.finding_output import conclude
from inspection_runtime.state_store import emit, now_iso
from . import approved_standard, collector_health, collector_package, device_directory, device_registry, endpoint_alerts, impact_query, removal_cases, report_service, usage_reconciliation
from .endpoint_collector import usable


def asked(question: str, ref: str = "", names_for: str = "") -> None:
    """Who asked is a part of the record, also at the command line."""
    emit("inventory_read", "shadow", reader=names_for or f"local:{getpass.getuser()}", question=question, ref=printable(ref, 200), names=bool(names_for))


def with_names(a) -> str:
    """The person who logged in to see names, or "". Without --names an answer has nobody in it."""
    if not a.names:
        return ""
    if not a.by:
        raise ValueError("--names 要同时写 --by，并在终端登录")
    reviewers.login(a.by)
    device_registry.may_see_names(a.by)
    return a.by


def package(a) -> int:
    digest = collector_package.build(a.out)
    print(f"{a.out}  SHA-256 {digest}\n下发之前登记它：endpoint-inventory approved-collector {a.out} --by <管理员>")
    return 0


def enroll(a) -> int:
    reviewers.login(a.by)
    path = device_registry.enroll(a.device, a.person, usable(a.server), a.out, a.by)
    print(f"{path}\n这个文件含有设备凭证。用 MDM 只发给这一台设备，发送后删除。再次登记同一设备时，旧凭证停用")
    return 0


def revoke(a) -> int:
    reviewers.login(a.by)
    device_registry.revoke(a.device, a.by)
    print(f"{a.device} 的凭证已停用。它以前的记录保留")
    return 0


def expect(a) -> int:
    if bool(a.csv) == bool(a.jamf):
        raise ValueError("写一个 CSV 文件，或者用 --jamf 写 Jamf Pro 的地址")
    who = task_identity.who_runs(a, task_identity.EXPECTED)
    if a.jamf:
        client, secret = os.environ.get("JAMF_CLIENT_ID"), os.environ.get("JAMF_CLIENT_SECRET")
        if not client or not secret:
            raise ValueError("在环境变量 JAMF_CLIENT_ID 和 JAMF_CLIENT_SECRET 中写 API 客户端的编号和密钥")
        found, notes = device_directory.jamf(a.jamf, client, secret, a.token_path, a.inventory_path)
        n = device_registry.replace(found, who)
        print(*notes, sep="\n", end="\n" if notes else "")
    else:
        n = device_registry.expect(a.csv.read_text("utf-8"), who)
    print(f"公司共有 {n} 台设备。以前的清单已替换")
    return 0


def contacts(a) -> int:
    who = task_identity.who_runs(a, task_identity.CONTACTS)
    print(f"已导入 {removal_cases.contacts(a.csv.read_text('utf-8'), who)} 人的联系方式。以前的对照表已替换")
    return 0


def tokens(a) -> int:
    if a.device and a.task_identity:
        raise ValueError("让登记过的设备再登记一次，要由管理员办理：写 --by，不写 --task-identity")
    who = task_identity.who_runs(a, task_identity.TOKENS)
    n = device_registry.issue_tokens(a.out, a.hours, who, tuple(a.device or ()))
    print(f"{a.out}：{n} 台设备的登记令牌，{a.hours:g} 小时内有效，每个只能由它的设备用一次。发送后删除这个文件")
    return 0


def batch(a) -> int:
    if a.do == "end":
        device_registry.end_batch(a.name)
        print(f"批量登记口令 {a.name} 已停用。已经登记的设备不受影响")
    elif a.do == "issue":
        reviewers.login(a.by)
        print(device_registry.issue_batch(a.name, a.uses, a.days, a.by))
        print(f"只显示这一次。最多 {a.uses} 台，{a.days} 天内有效。填到 Jamf 策略的参数 5。用完后运行 endpoint-inventory enrollment-batch end {a.name}", file=sys.stderr)
    else:
        for x in device_registry.batches():
            print(f"{x['name']:<24}{'已停用' if x['revoked'] else '有效' if x['expires'] > time.time() and x['left_uses'] else '已到期或用完'}  用了 {x['uses'] - x['left_uses']}/{x['uses']} 次  到期 {now_iso(x['expires'])[:16]} UTC  {x['by']}")
    return 0


def approve_collector(a) -> int:
    reviewers.login(a.by)
    if a.remove:
        collector_health.remove(a.file, a.by)
        print("已取消登记。还在用它的设备列为“来源未确认”")
        return 0
    d = collector_health.approve(Path(a.file), a.by)
    print(f"已登记采集器 {d['version']}（哈希 {d['digest'][:12]}）。上报中写了别的哈希的设备，列为“来源未确认”")
    return 0


def removal(a) -> int:
    if a.do == "list":
        for x in removal_cases.listing():
            print(f"{x['id']}  {now_iso(x['created'])[:16]} UTC  {x['ref']}")
        return 0
    names = a.do in ("export", "notify") or getattr(a, "names", False)
    if a.do in ("start", "mark") or names:
        if not a.by:
            raise ValueError("--names 要同时写 --by，并在终端登录")
        reviewers.login(a.by)
    if a.do == "start":
        case = removal_cases.start(a.ref, a.todo, a.by)
        print(f"处置编号 {case}\n通知受影响的人：endpoint-inventory removal notify {case} --by {a.by}\n看进度：endpoint-inventory removal show {case}")
        return 0
    if a.do == "mark":
        print(f"已填写 {removal_cases.mark(a.id, a.device, a.state, a.by, a.note)} 台：{removal_cases.MARKS[a.state]}")
        return 0
    if names:
        device_registry.may_see_names(a.by)
    asked(f"removal {a.do}", a.id, a.by if names else "")
    if a.do == "notify":
        r = removal_cases.notify(a.id, a.by)
        if r["unreachable"]:
            print(f"{len(r['unreachable'])} 台设备的使用者没有联系方式，没有单独通知到：{'、'.join(r['unreachable'][:10])}。用 endpoint-inventory contacts <CSV> --by <管理员> 导入", file=sys.stderr)
        if r["outlet"]:
            print(f"已送出 {len(r['sent'])} 台" if not r["queued"] else f"没有送达：{len(r['queued'])} 台的通知已保存，等接收端恢复。原因：python -m inspection_runtime.result_outlet status。恢复后再运行一次这条命令")
            return 1 if r["queued"] or r["unreachable"] else 0
        print("没有送出任何通知：没有配置结果出口（变量 RESULT_OUTLET）。下面是要通知的人，由你转发；转发后用 endpoint-inventory removal mark … 填 notified", file=sys.stderr)
    p = removal_cases.progress(a.id)
    if a.do in ("export", "notify"):
        text = removal_cases.as_csv(p)
        if a.out:
            device_registry.write_private(a.out, text)
            print(f"{a.out}：{text.count(chr(10)) - 1} 台没有完成")
        else:
            print(text, end="")
        return 1 if a.do == "notify" else removal_cases.code(p)
    p = p if names else removal_cases.without_names(p)
    print(json.dumps(p, ensure_ascii=False, indent=2) if a.format == "json" else removal_cases.text(p, names))
    if not names:
        print("没有列出人名和设备编号。需要时加 --names --by <人员代号>", file=sys.stderr)
    return removal_cases.code(p)


def reader(a) -> int:
    reviewers.login(a.by)
    if a.remove:
        device_registry.remove_reader(a.name, a.by)
        print(f"{a.name} 的读取令牌已停用")
    else:
        print(device_registry.add_reader(a.name, a.days, a.by, tuple(a.scope or ())))
        print(f"只显示这一次。{a.days} 天后失效", file=sys.stderr)
    return 0


def approve_standard(a) -> int:
    reviewers.login(a.by)
    d = approved_standard.approve(a.folder, a.by)
    print(f"已登记批准的规范 {printable(d['version'], 40)}（哈希 {d['sha256'][:12]}）。以前登记的版本从现在起算作旧版本")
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
    who = with_names(a)
    asked("affected", a.ref, who)
    r = impact_query.affected(a.ref, a.fresh_hours)
    if a.alert:
        print(f"已写入 {impact_query.announce(r)} 条告警事件。下一步：incident-response detection run", file=sys.stderr)
    r = r if who else impact_query.without_names(r)
    if not who and r["enrolled"]:
        print("没有列出人名和设备编号。需要时加 --names --by <人员代号>", file=sys.stderr)
    print({"text": impact_query.text, "csv": lambda x: impact_query.as_csv(x).rstrip("\n"), "json": lambda x: json.dumps(impact_query.as_check(x), ensure_ascii=False, indent=2)}[a.format](r))
    return impact_query.code(r)

STANDARD_SAYS = {"missing": "没有安装", "changed": "内容不是批准的规范", "outdated": "是以前批准的版本", "overridden": "被 AGENTS.override.md 覆盖", "unreadable": "文件不能读取"}


def coverage(a) -> int:
    who = with_names(a)
    asked("coverage", names_for=who)
    c = report_service.coverage(a.fresh_hours, a.unread_times)
    if a.alert:
        why = {x["device"]: collector_health.KINDS[x["kind"]] for x in c["troubles"] if x["kind"] in ("credential", "error")}
        late = [{"rule": "SILENT", "device": x["device"], "user": x["person"], "severity": "medium", "subject": {"never": "从来没有上报", "silent": "停止上报"}[x["state"]] + (f"：{why[x['device']]}" if x["device"] in why else "")} for x in c["late"]]
        new = endpoint_alerts.update('endpoint_silent', ('SILENT',), late) + endpoint_alerts.update('endpoint_unread', ('UNREAD',), collector_health.as_alerts(c["troubles"]))
        print(f"新增 {new} 条告警事件", file=sys.stderr)
    wrong = [(s["device"], x) for s in c["standard"] for x in s["places"] if x["state"] != "current"]
    if a.format == "json":
        print(json.dumps(c if who else report_service.counts(c), ensure_ascii=False, indent=2))
    else:
        print(f"覆盖率 {c['percent']}%：{c['fresh']}/{c['expected']} 台设备在 {a.fresh_hours:g} 小时内上报" if c["expected"] else "不知道覆盖率：还没有导入设备总数，用 expected-devices 导入")
        if not who:
            n = report_service.counts(c)
            print(f"没有按时上报 {n['late']} 台，不在公司清单中 {n['unlisted']} 台，有位置没有读到 {n['failed']} 台。加 --names --by <人员代号> 列出是哪些")
            for x, count in n["standard"].items():
                client, _, state = x.partition(":")
                if state in STANDARD_SAYS:
                    print(f"🟡 {client} 的公司编码规范：{STANDARD_SAYS[state]}，{count} 份")
        for x in c["collectors"]:
            print(f"{ {'confirmed': '✅', 'unconfirmed': '🟡'}[x['source']]} 采集器 {x['version']}（{ {'confirmed': '已登记', 'unconfirmed': '来源未确认'}[x['source']]}）：{x['devices']} 台")
        if any(x["source"] == "unconfirmed" for x in c["collectors"]):
            print(f"下一步：{collector_health.next_step()}")
        for k, n in report_service.counts(c)["troubles"].items():
            print(f"🟡 {collector_health.KINDS[k]}：{n} 台")
        for x in (x for x in c["troubles"] if who and x["kind"] not in ("never", "silent")):
            print(f"🟡 {x['device']}  {x['person']}  {collector_health.KINDS[x['kind']]}  {x['note']}")
        for x in c["late"] if who else []:
            print(f"❓ {x['device']}  {x['person']}  " + (f"最近上报 {x['last']} UTC" if x["last"] else "从来没有上报"))
        for d in c["unlisted"] if who else []:
            print(f"🟡 {d}  已登记，但不在公司的设备清单中")
        for d, x in c["failed"].items() if who else []:
            print(f"🟡 {d}  {len(x)} 个位置没有读到：{'、'.join(x[:5])}")
        if any(x["state"] == "unverified" for _, x in wrong):
            print("❓ 中心没有登记批准的编码规范，不能判断设备上的是不是它：endpoint-inventory approved-standard <规范目录> --by <管理员>")
        for device, x in wrong if who else []:
            if x["state"] in STANDARD_SAYS:
                print(f"🟡 {device}  {x['client']} 的公司编码规范：{STANDARD_SAYS[x['state']]}")
        for (version, digest), n in sorted(Counter((x["version"] or "版本不明", x["sha256"][:12]) for x in c["standard"] if x["origin"] == "managed").items()):
            print(f"{'✅' if digest == (c['approved_standard'] or '')[:12] else '❓'} 编码规范的规则文件 {version}（哈希 {digest}）：{n} 份")
    return 1 if c["late"] or c["failed"] or c["unlisted"] or wrong or c["troubles"] or not c["expected"] else 0


def reconcile(a) -> int:
    asked("reconcile")
    used, source, strangers = usage_reconciliation.usage(a.days, a.usage)
    f, notes, flags = usage_reconciliation.check(a.gateway, used, source, a.fresh_hours, strangers)
    if a.alert:
        notes.append(f"新增 {usage_reconciliation.alert(flags)} 条告警事件")
    return conclude(f, "shadow", "设备配置和网关使用记录", a.format, notes)


def arguments(s) -> None:
    def add(name, fn, text):
        x = s.add_parser(name, help=text)
        x.set_defaults(fn=fn)
        return x

    def admin(x):
        x.add_argument("--by", required=True, metavar="ADMIN", help="办理的管理员，要在终端登录")
    add("collector-package", package, "生成采集器：一个文件，由 MDM 下发").add_argument("--out", type=Path, default=Path("endpoint-collector.pyz"))
    x = add("enroll", enroll, "登记一台设备，生成它的采集器配置和凭证")
    x.add_argument("device"), x.add_argument("--person", required=True, help="使用者的人员代号，和网关的用户名一致时才能对账")
    x.add_argument("--server", required=True, help="中心服务的 https 地址"), x.add_argument("--out", type=Path, required=True, metavar="DIR")
    admin(x)
    x = add("revoke-device", revoke, "停用一台设备的凭证")
    x.add_argument("device"), admin(x)
    x = add("expected-devices", expect, "导入 MDM 的设备总表，用来计算覆盖率")
    x.add_argument("csv", type=Path, nargs="?", help="含 device 和 person 列")
    x.add_argument("--jamf", metavar="URL", help="从 Jamf Pro 的 API 读取，设备编号是序列号")
    x.add_argument("--token-path", default=device_directory.TOKEN_PATH, help="Jamf Pro 取令牌的路径，旧版本不同")
    x.add_argument("--inventory-path", default=device_directory.INVENTORY_PATH, help="Jamf Pro 设备清单的路径，旧版本不同")
    task_identity.option(x)
    x = add("enrollment-tokens", tokens, "给总表中还没有登记的设备各生成一个登记令牌，每个只能用一次")
    x.add_argument("--out", type=Path, required=True, metavar="CSV", help="写到这个文件：设备编号和令牌"), x.add_argument("--hours", type=float, default=24, help="有效期，最多 168 小时")
    x.add_argument("--device", action="append", metavar="SERIAL", help="只给这一台，可以写多次。登记过的设备重装后用它，旧凭证在登记时停用")
    task_identity.option(x)
    t = add("enrollment-batch", batch, "批量登记口令：MDM 策略给所有设备同一个口令，限台数、限期").add_subparsers(dest="do", required=True)
    x = t.add_parser("issue", help="生成一个，只显示一次")
    x.add_argument("name"), x.add_argument("--uses", type=int, required=True, help="最多登记多少台"), x.add_argument("--days", type=int, default=7, help="有效期，最多 30 天")
    admin(x)
    t.add_parser("end", help="立即停用，不需要登录").add_argument("name")
    t.add_parser("list", help="列出：用了几次、何时到期")
    x = add("contacts", contacts, "导入人员代号和联系方式的对照表，用来通知受影响的人")
    x.add_argument("csv", type=Path, help="含 person 和 contact 列：邮箱，或工单系统的受理人"), task_identity.option(x)
    x = add("approved-collector", approve_collector, "登记下发的采集器。中心用哈希判断上报来自哪个版本")
    x.add_argument("file", help="collector-package 生成的文件；和 --remove 一起时写哈希"), x.add_argument("--remove", action="store_true", help="取消登记一个旧版本"), admin(x)
    t = add("removal", removal, "收到投毒通报以后：通知每个人，跟踪到原来的位置没有再读到它、有人检查过其他位置、凭证已更换").add_subparsers(dest="do", required=True)
    x = t.add_parser("start", help="从一条通报开始一次处置")
    x.add_argument("ref", help="和 affected 相同：包名、版本或版本范围、内容指纹"), x.add_argument("--todo", default="", help="要每个人做什么；不写时用默认的说明")
    x.add_argument("--by", required=True, help="security 或 admin，在终端登录")
    x = t.add_parser("notify", help="经结果出口通知；没有配置出口时输出清单，并说明没有送出")
    x.add_argument("id"), x.add_argument("--out", type=Path, metavar="CSV"), x.add_argument("--by", required=True, help="security 或 admin，在终端登录")
    x = t.add_parser("mark", help="填写人才知道的事")
    x.add_argument("id"), x.add_argument("state", choices=list(removal_cases.MARKS), help="、".join(f"{k} {v}" for k, v in removal_cases.MARKS.items()))
    x.add_argument("device", nargs="+"), x.add_argument("--note", default=""), x.add_argument("--by", required=True, help="security 或 admin，在终端登录")
    x = t.add_parser("show", help="看进度")
    x.add_argument("id"), x.add_argument("--format", choices=["text", "json"], default="text"), x.add_argument("--names", action="store_true", help="列出人和设备。要写 --by"), x.add_argument("--by", help="security 或 admin，在终端登录")
    x = t.add_parser("export", help="导出还没有完成的设备，CSV")
    x.add_argument("id"), x.add_argument("--out", type=Path, metavar="CSV"), x.add_argument("--by", required=True, help="security 或 admin，在终端登录")
    t.add_parser("list", help="列出全部处置")
    x = add("reader", reader, "生成或停用读取令牌")
    x.add_argument("name"), x.add_argument("--days", type=int, default=90), x.add_argument("--remove", action="store_true")
    x.add_argument("--scope", action="append", choices=list(device_registry.SCOPES), help="可以问什么，可以写多次：coverage 覆盖率的统计，affected 影响范围，names 回答中含人名和设备编号（默认不含）")
    admin(x)
    x = add("approved-standard", approve_standard, "登记批准的编码规范。中心用它的指纹判断每台设备上的规范")
    x.add_argument("folder", type=Path, help="development-review coding-standard compile … 的输出目录"), admin(x)
    x = add("serve", serve, "启动中心服务，接收终端的报告")
    x.add_argument("--host", default="127.0.0.1"), x.add_argument("--port", type=int, default=8796), x.add_argument("--tls-cert"), x.add_argument("--tls-key")
    x = add("affected", affected, "查一个组件影响了谁：人、设备、安装时间、是否还在、哪些设备不知道")
    x.add_argument("ref", help="npm:postmark-mcp、npm:postmark-mcp@1.0.16、\"npm:postmark-mcp@>=1.0.0 <1.0.17\"、\"pypi:pkg>=1.0,<2.0\"、plugin:市场/名称、editor:发布者.名称，或内容指纹。也可以写 mcp:名称、skill:名称、client:名称、endpoint:主机名、browser:浏览器插件的编号。没有找到时，只说明读过的位置里没有，退出码是 1")
    x.add_argument("--format", choices=["text", "json", "csv"], default="text", help="csv 是处置清单，可以导入工单系统")
    x.add_argument("--alert", action="store_true", help="给每台仍有它的设备写一条告警事件")
    y = add("coverage", coverage, "列出多久没有上报的设备和覆盖率")
    y.add_argument("--format", choices=["text", "json"], default="text"), y.add_argument("--alert", action="store_true", help="给新出现的失联设备写告警事件")
    y.add_argument("--unread-times", type=int, default=collector_health.UNREAD_RUNS, metavar="N", help="连续 N 次上报都有位置没有读到时告警（默认 3，建议值）")
    for p in (x, y):
        p.add_argument("--names", action="store_true", help="列出人员代号、设备编号和位置。要写 --by"), p.add_argument("--by", metavar="PERSON", help="和 --names 一起写：security 或 admin，要在终端登录")
    z = add("reconcile", reconcile, "对账：装有编码 Agent 却没有网关使用记录，或者配置指向外部地址")
    z.add_argument("--gateway", action="append", required=True, help="公司网关的地址，可以写多次")
    z.add_argument("--usage", type=Path, metavar="CSV", help="其他网关导出的使用记录，含 user 列；不写时读本机审计日志中自研网关和 LiteLLM 的记录")
    z.add_argument("--days", type=float, default=14, help="看最近多少天的使用记录（默认 14，建议值）")
    z.add_argument("--format", choices=["text", "json"], default="text"), z.add_argument("--alert", action="store_true", help="给新出现的问题写告警事件")
    for p in (x, y, z):
        p.add_argument("--fresh-hours", type=float, default=device_registry.FRESH_HOURS, help="多少小时内上报过才算最新（默认 48，建议值）")

"""K11 command `credential-management`: the vault, the scanner, and the audit of the keys of AI applications."""
from __future__ import annotations

import getpass
import json
import sys
import time
from pathlib import Path

from human_approval import reviewers
from inspection_runtime.data_types import existing, printable
from inspection_runtime.state_store import emit
from . import application_key_audit, credential_vault, external_vault
from .secret_errors import BackendError


def _check_external() -> int:
    linked, bad = credential_vault.externals(), 0
    for r in linked:
        try:
            print(f"{r['name']}  正常  版本 {external_vault.client().read(r['mount'], r['path'], r['field'])[1]}")
        except BackendError as e:
            bad += 1
            print(f"{r['name']}  {e}")
    print(f"{len(linked)} 个外部条目，{bad} 个问题")
    return 2 if bad else 0


def _link_arguments(s) -> None:
    x = s.add_parser("link-external", help="登记外部 HashiCorp Vault（KV v2）中的条目。值留在那里，这里只保存引用。连接写在状态目录的 external-vault.yaml")
    x.add_argument("name")
    x.add_argument("--path", required=True, help="条目在挂载点中的路径，不带 data/")
    x.add_argument("--field", required=True)
    x.add_argument("--mount", default="secret")
    x.add_argument("--agent", action="append", required=True)
    x.add_argument("--max-age", type=int, default=90, help="轮换周期（天）")
    x.add_argument("--tenant", default="", help="客户自带的密钥：客户编号")
    for k in sorted(credential_vault.META):
        x.add_argument(f"--{k}")
    reviewers.by_option(x)
    s.add_parser("check-external", help="登录外部 Vault，逐个读取登记的条目。只显示版本，不显示值")


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("put", help="保存或轮换。值从终端或标准输入读取，不作为参数")
    x.add_argument("name")
    x.add_argument("--agent", action="append", required=True)
    x.add_argument("--max-age", type=int, default=90, help="轮换周期（天）")
    x.add_argument("--grace", type=int, default=24, help="轮换后旧值可以恢复的时间（小时）")
    x.add_argument("--tenant", default="", help="客户自带的密钥：客户编号")
    for k, h in (("asset", "AI 应用"), ("env", "环境：dev、test、prod"), ("owner", "负责人"), ("provider", "提供方"), ("upstream", "提供方控制台中的密钥编号，不是值"),
                 ("revoke", "吊销地址或步骤"), ("cap", "提供方设置的月消费上限")):
        x.add_argument(f"--{k}", help=h)
    reviewers.by_option(x)
    x = s.add_parser("disable")
    x.add_argument("name")
    x.add_argument("--reason", required=True)
    x = s.add_parser("rollback", help="新值不可用时恢复旧值")
    x.add_argument("name"), reviewers.by_option(x)
    s.add_parser("pending-revocations", help="等待在提供方吊销的旧值")
    x = s.add_parser("confirm-revocation", help="确认旧值已在提供方吊销")
    x.add_argument("id"), reviewers.by_option(x)
    x = s.add_parser("purge-tenant", help="删除一个客户的全部密钥")
    x.add_argument("tenant"), reviewers.by_option(x)
    s.add_parser("overdue")
    x = s.add_parser("scan")
    x.add_argument("path", type=Path)
    x.add_argument("--history", action="store_true", help="同时扫描 Git 历史")
    x.add_argument("--baseline", type=Path, help="已处理发现的指纹文件")
    x.add_argument("--write-baseline", action="store_true")
    application_key_audit.add_actions(s)
    _link_arguments(s)

    def run(a) -> int:
        if a.action in application_key_audit.ACTIONS:
            return application_key_audit.ACTIONS[a.action](a)
        if a.action in ("put", "rollback", "confirm-revocation", "purge-tenant", "link-external"):
            reviewers.login_as(a.by)
        if a.action == "put":
            credential_vault.put(a.name, getpass.getpass("密钥的值：") if sys.stdin.isatty() else sys.stdin.read().strip(), a.agent, a.max_age, a.tenant, a.grace * 3600,
                **{k: getattr(a, k) for k in credential_vault.META if getattr(a, k)})
        elif a.action == "link-external":
            v = credential_vault.link_external(a.name, a.path, a.field, a.agent, a.mount, a.max_age, a.tenant, **{k: getattr(a, k) for k in credential_vault.META if getattr(a, k)})
            print(f"已登记 {a.name}，外部 Vault 中的版本 {v}")
        elif a.action == "check-external":
            return _check_external()
        elif a.action == "disable":
            print("已停用。24 小时内使用过它的 Agent：", "、".join(credential_vault.disable(a.name, a.reason)) or "无")
            print("还要在提供方吊销。停用保险库中的条目不会让已泄露的值失效")
        elif a.action == "rollback":
            credential_vault.rollback(a.name)
            print("已恢复旧值。失败的新值仍要在提供方吊销")
        elif a.action == "pending-revocations":
            for r in credential_vault.retired():
                print(f"{r['id']}  {r['name']}  {({'grace': '已轮换', 'leaked': '已泄露', 'moved': '已改用外部 Vault', 'failed': '不可用'})[r['state']]}  提供方编号 {r['upstream'] or '未登记'}")
        elif a.action == "confirm-revocation":
            credential_vault.confirm_revoked(a.id)
        elif a.action == "purge-tenant":
            print(f"已删除 {credential_vault.purge_tenant(a.tenant)} 个密钥。提醒客户在提供方吊销")
        elif a.action == "overdue":
            for r in credential_vault.overdue():
                print(f"{r['name']}  {(time.time() - r['rotated']) / 86400:.0f} 天未轮换")
        else:
            skipped = []
            found = credential_vault.scan_tree(existing(a.path), skipped) + (credential_vault.scan_history(a.path) if a.history else [])
            known = set(json.loads(a.baseline.read_text())) if a.baseline and a.baseline.exists() else set()
            if a.write_baseline and a.baseline:
                a.baseline.write_text(json.dumps(sorted(known | {fp for _, fp in found}), indent=1))
                print(f"基线已写入 {len(found)} 条")
                return 0
            new = [(f, fp) for f, fp in found if fp not in known]
            for f, fp in new:
                print(f"[{f.severity.name}] {f.rule}  {f.file}:{f.line}  {f.evidence}  指纹 {fp}")
            if not found and not a.history and not credential_vault.anything_in(a.path):
                print("没有内容可检查，不表示没有密钥：这个路径下没有文件，或文件都是空的。核对路径")
                return 0
            print(f"发现 {len(new)} 处" + (f"，基线忽略 {len(found) - len(new)} 处" if known else ""))
            if skipped:
                print(f"没有扫描 {len(skipped)} 个文件（大于 2 MB、二进制或无法读取），例如 {'、'.join(map(printable, skipped[:3]))}")
            emit("secret_scan", "secrets", found=len(new), skipped=len(skipped), history=a.history)
            return 2 if new else 0
        return 0
    p.set_defaults(fn=run)

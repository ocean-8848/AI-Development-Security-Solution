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
from . import application_key_audit, credential_vault, provider_revocation
from .secret_errors import SecretError


def _check_external() -> int:
    linked, bad = credential_vault.externals(), 0
    for r in linked:
        try:
            version, why = credential_vault.look_external(r["name"])
            bad += bool(why)
            print(f"{r['name']}  {why or '正常'}  版本 {version}")
        except SecretError as e:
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
    s.add_parser("check-external", help="登录外部 Vault，逐个读取登记的条目。记录值的指纹，只显示版本，不显示值")


def _place_arguments(s) -> None:
    x = s.add_parser("revoke-at-provider", help="在 OpenAI 或 Anthropic 吊销密钥：显示、由人确认、调用，再读回状态")
    x.add_argument("item", help="pending-revocations 中的编号，或已停用条目的名称"), reviewers.by_option(x)
    x = s.add_parser("add-place", help="登记密钥用在哪个平台。不写密钥的值")
    x.add_argument("name")
    for k, h in (("platform", "平台，例如 dify"), ("purpose", "用途"), ("owner", "负责人")):
        x.add_argument(f"--{k}", required=True, help=h)
    reviewers.by_option(x)
    x = s.add_parser("places", help="密钥的使用位置")
    x.add_argument("--key", help="只看这个条目")
    x.add_argument("--platform", help="只看这个平台")
    x.add_argument("--open", action="store_true", help="只看吊销后还没有确认更换的位置")
    for name, h in (("confirm-place", "确认这个位置已换成新的密钥"), ("remove-place", "密钥不再用在这个位置")):
        x = s.add_parser(name, help=h)
        x.add_argument("id"), reviewers.by_option(x)


def _revoke(a) -> int:
    why = provider_revocation.revoke(a.item)
    print(f"没有确认吊销：{why}。它仍在 pending-revocations 中。重新运行时会先读取状态" if why else "已吊销，提供方确认")
    if n := len(credential_vault.places(waiting=True)):
        print(f"{n} 处使用位置等待更换：credential-management places --open")
    return 2 if why else 0


def _add_place(a) -> int:
    pid = credential_vault.add_place(a.name, a.platform, a.purpose, a.owner)
    print(f"已登记 {pid}")
    if any(p["id"] == pid for p in credential_vault.places(waiting=True)):
        print("这个条目的密钥已经吊销或开始吊销，这个位置列为等待更换：credential-management places --open")
    elif credential_vault.had_another_key(a.name):
        print("这个条目换过密钥。以前的吊销没有跟踪这个位置：现在核对它用的是不是新值，不是就更换")
    if next(s["state"] for s in credential_vault.listing() if s["name"] == a.name) == "disabled" and not any(p["id"] == pid for p in credential_vault.places(waiting=True)):
        print("这个条目已停用。开始吊销，或确认吊销后，这个位置列为等待更换")
    return 0


def _places(a) -> int:
    found = [p for p in credential_vault.places(waiting=a.open) if a.key in (None, p["name"]) and (not a.platform or a.platform.lower() == p["platform"].lower())]
    for p in found:
        print(f"{p['id']}  {p['name']}  {p['platform']}  {p['purpose']}  负责人 {p['owner']}{'  ⛔ 等待更换' if p['open'] else ''}")
    print(f"{len(found)} 处" if found else "没有登记的位置符合条件。没有登记，不表示没有使用")
    return 0


def _pending() -> int:
    for r in credential_vault.retired():
        if r["state"] == "unread":
            print(f"{r['id']}  {r['name']}  {r['upstream']}，其中的值可能已泄露。在提供方控制台核对旧的密钥都已吊销")
            continue
        print(f"{r['id']}  {r['name']}  {({'grace': '已轮换', 'leaked': '已泄露', 'moved': '已改用外部 Vault', 'failed': '不可用'})[r['state']]}  提供方编号 {credential_vault.shown_number(r['upstream'])}")
    for s in credential_vault.unrevoked():
        print(f"{s['name']}  已停用，没有换成新值，也没有在提供方吊销  提供方编号 {credential_vault.shown_number(s.get('upstream'))}")
    for name in credential_vault.unread():  # a line of its own: it stays when the revocation of the known value began or was confirmed
        print(f"{name}  已停用，没有读完 Vault 中停用时的值，泄露的可能是没有列出的值。Vault 恢复后运行 check-external")
    for s in credential_vault.ended_in_use():
        print(f"{s['name']}  还在使用，但它的值或提供方编号属于已停用、泄露或吊销的密钥（可能登记在别的条目中）。写入新值；确定只是编号写错时，改正编号{'。两者都用 link-external 登记' if s['external'] else ''}")
    if n := len(credential_vault.places(waiting=True)):
        print(f"吊销后还有 {n} 处使用位置没有确认更换：credential-management places --open")
    return 0


def _disable(a) -> None:
    print("已停用。24 小时内使用过它的 Agent：", "、".join(credential_vault.disable(a.name, a.reason)) or "无")
    entry = next(s for s in credential_vault.listing() if s["name"] == a.name)
    if entry.get("unread"):
        print("没有读完 Vault 中现在和以前的值，不知道泄露的是哪一个。Vault 恢复后运行 check-external")
    elif entry["external"]:
        note = credential_vault.not_read(a.name)
        print(f"Vault 中{'读到的' if note else '每个版本的'}值都当作已泄露，列在 pending-revocations 中，不能再次使用{'。' + note if note else ''}")
    print("还要在提供方吊销。停用保险库中的条目不会让已泄露的值失效")


def _purge(a) -> None:
    names = {s["name"] for s in credential_vault.listing() if s["tenant"] == a.tenant}
    left = [r for r in [*credential_vault.retired(), *credential_vault.unrevoked()] if r["name"] in names]
    unread = [n for n in credential_vault.unread() if n in names]
    lines = [f"  {r['name']}  提供方编号 {credential_vault.shown_number(r.get('upstream'))}" for r in left]  # before the fingerprints go
    print(f"已删除 {credential_vault.purge_tenant(a.tenant)} 个密钥。提醒客户在提供方吊销")
    if lines:
        print(f"其中 {len(lines)} 项还没有确认吊销。它们不再列入待办，这里也不再识别它们的值：", *lines, sep="\n")
    if unread:
        print(f"没有读完 {'、'.join(unread)} 在 Vault 中的值，泄露的可能是没有列出的值")


def _entry_arguments(s) -> None:
    """The value of a credential: write it, stop it, take the old one back."""
    x = s.add_parser("put", help="保存或轮换。值从终端或标准输入读取，不作为参数")
    x.add_argument("name")
    x.add_argument("--agent", action="append", required=True)
    x.add_argument("--max-age", type=int, default=90, help="轮换周期（天）")
    x.add_argument("--grace", type=int, default=24, help="轮换后旧值可以恢复的时间（小时）")
    x.add_argument("--tenant", default="", help="客户自带的密钥：客户编号")
    for k, h in (("asset", "AI 应用"), ("env", "环境：dev、test、prod"), ("owner", "负责人"), ("provider", "提供方"), ("upstream", "提供方的密钥编号，不是值。OpenAI 写 proj_…/key_…，Anthropic 写 apikey_…"),
                 ("revoke", "吊销地址或步骤"), ("cap", "提供方设置的月消费上限")):
        x.add_argument(f"--{k}", help=h)
    reviewers.by_option(x)
    x = s.add_parser("disable")
    x.add_argument("name")
    x.add_argument("--reason", required=True)
    x = s.add_parser("rollback", help="新值不可用时恢复旧值")
    x.add_argument("name"), reviewers.by_option(x)


def _end_arguments(s) -> None:
    """Old values that the provider still accepts, and the end of a customer."""
    s.add_parser("pending-revocations", help="等待在提供方吊销的旧值")
    x = s.add_parser("confirm-revocation", help="确认旧值已在提供方吊销")
    x.add_argument("id", help="pending-revocations 中的编号，或已停用条目的名称"), reviewers.by_option(x)
    x = s.add_parser("purge-tenant", help="删除一个客户的全部密钥")
    x.add_argument("tenant"), reviewers.by_option(x)


def _scan_arguments(s) -> None:
    """What is overdue, and secrets in files."""
    s.add_parser("overdue")
    x = s.add_parser("scan")
    x.add_argument("path", type=Path)
    x.add_argument("--history", action="store_true", help="同时扫描 Git 历史")
    x.add_argument("--baseline", type=Path, help="已处理发现的指纹文件")
    x.add_argument("--write-baseline", action="store_true")


def _scan(a) -> int:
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


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    _entry_arguments(s)
    _end_arguments(s)
    _scan_arguments(s)
    application_key_audit.add_actions(s)
    _link_arguments(s)
    _place_arguments(s)
    p.set_defaults(fn=run)


def run(a) -> int:
    if a.action in application_key_audit.ACTIONS:
        return application_key_audit.ACTIONS[a.action](a)
    if a.action in ("put", "rollback", "confirm-revocation", "purge-tenant", "link-external", "revoke-at-provider", "add-place", "confirm-place", "remove-place"):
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
        _disable(a)
    elif a.action == "rollback":
        credential_vault.rollback(a.name)
        print("已恢复旧值。失败的新值仍要在提供方吊销")
    elif a.action == "pending-revocations":
        return _pending()
    elif a.action == "revoke-at-provider":
        return _revoke(a)
    elif a.action == "places":
        return _places(a)
    elif a.action == "add-place":
        return _add_place(a)
    elif a.action == "confirm-place":
        credential_vault.confirm_place(a.id)
    elif a.action == "remove-place":
        credential_vault.remove_place(a.id)
    elif a.action == "confirm-revocation":
        credential_vault.confirm_revoked(a.id)
        print("已按你的确认记为吊销。工具没有核对。值在外部 Vault 中时，Vault 中现在和以前的每个值都要在提供方吊销")
    elif a.action == "purge-tenant":
        _purge(a)
    elif a.action == "overdue":
        for r in credential_vault.overdue():
            print(f"{r['name']}  {(time.time() - r['rotated']) / 86400:.0f} 天未轮换")
    else:
        return _scan(a)
    return 0

"""K11 secrets: an encrypted vault with leases, a broker that injects at call time, and a scanner for every AI carrier."""
from __future__ import annotations

import getpass
import hmac
import json
import math
import os
import re
import secrets
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .guard import SECRETS
from .keys import derive
from .models import SKIP_DIRS, Finding, Severity, printable
from .store import db, emit, in_transaction, new_id, rows, sha

SCHEMA = """CREATE TABLE IF NOT EXISTS vault(name TEXT PRIMARY KEY, box BLOB, allow TEXT, rotated REAL, max_age_days INTEGER, state TEXT);
CREATE TABLE IF NOT EXISTS leases(id TEXT PRIMARY KEY, name TEXT, agent TEXT, until REAL, state TEXT);
CREATE TABLE IF NOT EXISTS vault_meta(name TEXT PRIMARY KEY, fp TEXT, tenant TEXT, created REAL, meta TEXT);
CREATE TABLE IF NOT EXISTS vault_old(id TEXT PRIMARY KEY, name TEXT, box BLOB, fp TEXT, retired REAL, until REAL, state TEXT, upstream TEXT);
CREATE TABLE IF NOT EXISTS vault_ext(name TEXT PRIMARY KEY, mount TEXT, path TEXT, field TEXT, version INTEGER, stopped REAL);"""
# asset: the AI application. upstream: key id at the provider (not the value). revoke: where to revoke it. cap: monthly limit set at the provider.
META = {"asset", "env", "owner", "provider", "upstream", "revoke", "cap"}
REF = re.compile(r"vault://([A-Za-z0-9_./-]+)")


class SecretError(ValueError):
    pass


# ---------- vault ----------

def _aes(tenant: str) -> AESGCM:
    return AESGCM(derive(f"vault:{tenant}" if tenant else "vault"))


def fingerprint(value: str) -> str:
    return hmac.new(derive("vault-fp"), value.encode(), "sha256").hexdigest()


def put(name: str, value: str, allow: list[str], max_age_days: int = 90, tenant: str = "", grace: int = 86400, **meta) -> None:
    """Store or rotate. allow: agents that may lease it. tenant: a key that a customer brought (IAM-20).

    The name is bound to the ciphertext, so boxes cannot be swapped. An old value stays for `grace` seconds for a rollback,
    and stays on the list of open work until somebody confirms that the provider revoked it.
    """
    if not REF.fullmatch(f"vault://{name}") or not value:
        raise SecretError("名称或值无效")
    if bad := set(meta) - META:
        raise SecretError(f"未知字段：{sorted(bad)}")
    nonce, now, fp = secrets.token_bytes(12), time.time(), fingerprint(value)
    with db(SCHEMA) as c:
        old = c.execute("SELECT * FROM vault WHERE name=?", (name,)).fetchone()
        m = c.execute("SELECT * FROM vault_meta WHERE name=?", (name,)).fetchone()
        if m and m["tenant"] != tenant:
            raise SecretError("不能改变密钥所属的客户")
        if c.execute("SELECT 1 FROM vault_ext WHERE name=?", (name,)).fetchone():
            raise SecretError("这个条目的值在外部 Vault 中，请在那里写入新值")
        if c.execute("SELECT 1 FROM vault_old WHERE name=? AND fp=?", (name, fp)).fetchone() or (old and old["state"] == "disabled" and m and m["fp"] == fp):
            raise SecretError("这个值已经退役或停用，请在提供方生成新的密钥")
        was = json.loads(m["meta"]) if m else {}
        rotated = bool(old and (not m or m["fp"] != fp))
        if rotated:
            _retire(c, old, m["fp"] if m else "", "leaked" if old["state"] == "disabled" else "grace", now + grace, was.get("upstream", ""))
            was.pop("upstream", None)  # the new value has another id at the provider
        box = nonce + _aes(tenant).encrypt(nonce, value.encode(), name.encode())
        c.execute("INSERT OR REPLACE INTO vault VALUES(?,?,?,?,?,'active')",
                  (name, box, json.dumps(allow), now if rotated or not old else old["rotated"], max_age_days))
        c.execute("INSERT OR REPLACE INTO vault_meta VALUES(?,?,?,?,?)",
                  (name, fp, tenant, m["created"] if m else now, json.dumps(was | meta, ensure_ascii=False)))
    emit("secret_rotated" if rotated else "secret_stored", "secrets", name=name, agents=allow, tenant=tenant)


def _retire(c, row, fp: str, state: str, until: float, upstream: str) -> None:
    c.execute("INSERT INTO vault_old VALUES(?,?,?,?,?,?,?,?)",
              (new_id("OLD"), row["name"], row["box"] if state == "grace" else b"", fp, time.time(), until, state, upstream))


def rollback(name: str) -> None:
    """The new value does not work: go back to the last one. A value that leaked never comes back."""
    with db(SCHEMA) as c:
        o = c.execute("SELECT * FROM vault_old WHERE name=? AND state='grace' AND until>? ORDER BY retired DESC LIMIT 1", (name, time.time())).fetchone()
        cur = c.execute("SELECT * FROM vault WHERE name=? AND state='active'", (name,)).fetchone()
        if not o or not cur:
            raise SecretError("没有可以恢复的旧值：已过宽限期、已泄露，或密钥已停用")
        m = c.execute("SELECT * FROM vault_meta WHERE name=?", (name,)).fetchone()
        meta = json.loads(m["meta"])
        _retire(c, cur, m["fp"], "failed", 0, meta.get("upstream", ""))
        c.execute("UPDATE vault SET box=? WHERE name=?", (o["box"], name))
        c.execute("UPDATE vault_meta SET fp=?, meta=? WHERE name=?", (o["fp"], json.dumps(meta | {"upstream": o["upstream"]}, ensure_ascii=False), name))
        c.execute("DELETE FROM vault_old WHERE id=?", (o["id"],))
    emit("secret_rolled_back", "secrets", name=name)


def confirm_revoked(old_id: str) -> None:
    """A person revoked the old value at the provider. Only then is the rotation finished (IAM-10)."""
    with db(SCHEMA) as c:
        r = c.execute("SELECT name FROM vault_old WHERE id=?", (old_id,)).fetchone()
        if not r:
            raise SecretError("没有这个旧版本")
        c.execute("DELETE FROM vault_old WHERE id=?", (old_id,))
    emit("secret_revoked_upstream", "secrets", name=r["name"], old=old_id)


def retired() -> list[dict]:
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT id, name, retired, until, state, upstream FROM vault_old ORDER BY retired"))


def purge_tenant(tenant: str) -> int:
    """The customer left or took the key back."""
    if not tenant:
        raise SecretError("需要客户编号")
    with db(SCHEMA) as c:
        names = [r[0] for r in c.execute("SELECT name FROM vault_meta WHERE tenant=?", (tenant,))]
        for n in names:
            for t in ("vault", "vault_meta", "vault_old", "vault_ext", "leases"):
                c.execute(f"DELETE FROM {t} WHERE name=?", (n,))
    emit("secret_tenant_purged", "secrets", tenant=tenant, names=names)
    return len(names)


def lease(name: str, agent: str, ttl: int = 300, tenant: str = "") -> tuple[str, str]:
    """Return (lease id, value). For the broker and the gateway, never for a model. `tenant` comes from the login, not from the request."""
    lid, value = grant(name, agent, ttl, tenant)
    return lid, value if isinstance(value, str) else value()


def grant(name: str, agent: str, ttl: int = 300, tenant: str = "") -> tuple[str, str | Callable[[], str]]:
    """The decision and the record of a lease. The value of an external entry comes as a function, because the call to Vault can take seconds."""
    with db(SCHEMA) as c:
        r = c.execute("SELECT * FROM vault WHERE name=? AND state='active'", (name,)).fetchone()
        m = c.execute("SELECT tenant FROM vault_meta WHERE name=?", (name,)).fetchone()
        x = c.execute("SELECT * FROM vault_ext WHERE name=?", (name,)).fetchone()
        own = m["tenant"] if m else ""
        ok = r and agent in json.loads(r["allow"]) and own == tenant
        lid = new_id("LS")
        if ok:
            c.execute("INSERT INTO leases VALUES(?,?,?,?,'active')", (lid, name, agent, time.time() + min(ttl, 3600)))
    emit("secret_lease", "secrets", name=name, agent=agent, ok=bool(ok), lease=lid if ok else "", tenant=tenant)
    if not ok:
        raise SecretError(f"{agent} 无权使用 {name}，或密钥已停用")
    if x:
        return lid, lambda: _external(dict(x), lid)
    try:
        return lid, _aes(own).decrypt(r["box"][:12], r["box"][12:], name.encode()).decode()
    except InvalidTag as e:
        raise SecretError("密钥库损坏，或主密钥不匹配") from e


def _external(x: dict, lid: str) -> str:
    from . import vaultbackend
    if in_transaction():  # it would keep the shared state locked while it waits for Vault
        raise SecretError("不能在未提交的事务中读取外部密钥库")
    name = x["name"]
    try:
        value, version, made = vaultbackend.client().read(x["mount"], x["path"], x["field"])
    except SecretError as e:
        with db(SCHEMA) as c:
            c.execute("UPDATE leases SET state='failed' WHERE id=?", (lid,))
        emit("secret_backend_failed", "secrets", name=name, lease=lid, reason=printable(str(e), 200))
        raise
    with db(write=False) as c:  # somebody may have disabled the entry in the meantime
        if not c.execute("SELECT 1 FROM leases JOIN vault USING(name) WHERE leases.id=? AND leases.state='active' AND vault.state='active'", (lid,)).fetchone():
            raise SecretError(f"{name} 已停用")
    if version != x["version"]:
        with db(SCHEMA) as c:
            new = c.execute("UPDATE vault_ext SET version=? WHERE name=? AND version=?", (version, name, x["version"])).rowcount
            c.execute("UPDATE vault SET rotated=? WHERE name=? AND ?", (made, name, new))
        if new:
            emit("secret_rotated", "secrets", name=name, version=version, external=True)
    return value


def resolve(value, agent: str, tenant: str = ""):
    """Replace vault:// references in a configuration at the moment of use (IAM-09)."""
    if isinstance(value, str):
        return REF.sub(lambda m: lease(m[1], agent, tenant=tenant)[1], value)
    if isinstance(value, dict):
        return {k: resolve(v, agent, tenant) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve(v, agent, tenant) for v in value]
    return value


def disable(name: str, reason: str) -> list[str]:
    """Revoke first, investigate later (IAM-15). Returns the agents that held a lease in the last 24 hours."""
    with db(SCHEMA) as c:
        if not c.execute("UPDATE vault SET state='disabled' WHERE name=?", (name,)).rowcount:
            raise SecretError("密钥不存在")
        c.execute("UPDATE leases SET state='revoked' WHERE name=?", (name,))
        c.execute("UPDATE vault_ext SET stopped=? WHERE name=?", (time.time(), name))
        users = [r[0] for r in c.execute("SELECT DISTINCT agent FROM leases WHERE name=? AND until>?", (name, time.time() - 86400))]
    emit("secret_disabled", "secrets", name=name, reason=reason, agents=users)
    return users


def enable(name: str) -> None:
    """Only after a false alarm. A value that did leak must be replaced with put()."""
    with db(SCHEMA) as c:
        if not c.execute("UPDATE vault SET state='active' WHERE name=?", (name,)).rowcount:
            raise SecretError("密钥不存在")
    emit("secret_enabled", "secrets", name=name)


def listing() -> list[dict]:
    """Names and rules, never values."""
    with db(SCHEMA) as c:
        return [{**r, "allow": json.loads(r["allow"]), **json.loads(r.pop("meta") or "{}")} for r in rows(c.execute(
            "SELECT v.name, allow, rotated, max_age_days, state, fp, tenant, created, meta, coalesce(x.mount || '/' || x.path || '#' || x.field, '') AS external, "
            "(SELECT max(until) FROM leases l WHERE l.name=v.name) AS last_used "
            "FROM vault v LEFT JOIN vault_meta m ON m.name=v.name LEFT JOIN vault_ext x ON x.name=v.name ORDER BY v.name"))]


def overdue() -> list[dict]:
    with db(SCHEMA) as c:
        return [r for r in rows(c.execute("SELECT name, rotated, max_age_days FROM vault WHERE state='active'"))
                if r["rotated"] < time.time() - r["max_age_days"] * 86400]


# ---------- scanner ----------

_ASSIGN = re.compile(r"(?i)(?:secret|token|key|passw(?:or)?d|credential|auth)[\w.-]{0,20}[\"']?\s*[:=]\s*[\"']([A-Za-z0-9+/_=.-]{20,120})[\"']")
_SKIP = SKIP_DIRS | {"dist", "build"}
_PLACEHOLDER = re.compile(r"(?i)example|placeholder|dummy|changeme|your[_-]|xxxx|\.\.\.|<|\$\{|vault://|0000000")
IGNORE = re.compile(r"adss:allow-secret")
_CODE = re.compile(r"(?:import\.meta|self|this|config|settings|cfg|req|request)\.\w|[A-Za-z_][\w.]*\(|[A-Za-z_]\w*[)\]}]+$")  # an expression, not a value


def entropy(s: str) -> float:
    return -sum(n / len(s) * math.log2(n / len(s)) for n in Counter(s).values()) if s else 0.0


def scan_lines(text: str, file: str) -> list[tuple[Finding, str]]:
    """Findings with a fingerprint. Evidence never holds the secret."""
    out, seen = [], set()
    starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def add(rule: str, value: str, pos: int, sev: Severity) -> None:
        import bisect
        n = bisect.bisect_right(starts, pos)
        line = text[starts[n - 1]:text.find("\n", pos) if text.find("\n", pos) >= 0 else None]
        if (value, n) in seen or IGNORE.search(line) or _PLACEHOLDER.search(value) or (rule == "assigned_secret" and _CODE.match(value)):
            return
        seen.add((value, n))
        out.append((Finding(f"SEC-{rule}", sev, "疑似密钥", file, n, f"{value[:4]}…（{len(value)} 个字符）", "IAM-11"), sha(f"{rule}:{value}")[:20]))

    for name, pattern in SECRETS:
        for m in pattern.finditer(text):
            add(name, m.groupdict().get("v") or m.group(0), m.start(), Severity.MEDIUM if name == "assigned_secret" else Severity.HIGH)
    for m in _ASSIGN.finditer(text):
        if entropy(m[1]) >= 4.0 and re.search(r"\d", m[1]):
            add("high_entropy", m[1], m.start(1), Severity.MEDIUM)
    return out


def scan_tree(root: Path, skipped: list[str] | None = None) -> list[tuple[Finding, str]]:
    """Names of files that were not read go to `skipped`, so that no result looks like a complete scan when it is not."""
    out, skipped = [], [] if skipped is None else skipped
    files = [root] if root.is_file() else []
    if not files:
        for cur, dirs, names in os.walk(root):
            dirs[:] = [d for d in dirs if d not in _SKIP]
            files += [Path(cur) / n for n in names]
    for p in files:
        try:
            if p.is_symlink():
                continue
            data = p.read_bytes() if p.stat().st_size <= 2_000_000 else None
        except OSError:
            data = None
        if data is None or b"\0" in data[:4096]:
            skipped.append(str(p))
        else:
            out += scan_lines(data.decode("utf-8", "replace"), str(p.relative_to(root)) if p != root else p.name)
    return out


def scan_history(repo: Path, limit: int = 2000) -> list[tuple[Finding, str]]:
    """Added lines in every commit: a secret removed from the tree is still in the history."""
    log = subprocess.run(["git", "-C", str(repo), "log", "--all", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", f"-n{limit}", "--format=%x00%h"],
                         capture_output=True, timeout=300)
    if log.returncode:
        raise SecretError("不是 Git 仓库，或无法读取历史")
    out, known = [], set()
    for commit in log.stdout.decode("utf-8", "replace").split("\0")[1:]:
        ref, _, body = commit.partition("\n")
        file, added = "", {}
        for line in body.splitlines():
            if line.startswith("+++ "):
                file = line[6:]
            elif line.startswith("+"):
                added.setdefault(file, []).append(line[1:])
        for name, lines in added.items():
            for f, fp in scan_lines("\n".join(lines), f"{ref}:{name}"):
                if (fp, name) not in known:
                    known.add((fp, name))
                    out.append((f, fp))
    return out


def register(sub) -> None:
    from . import appsecrets, vaultbackend
    p = sub.add_parser("secrets", help="K11 密钥库、轮换、清单审计、用量对账和密钥扫描")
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
    x = s.add_parser("disable")
    x.add_argument("name")
    x.add_argument("--reason", required=True)
    s.add_parser("rollback", help="新值不可用时恢复旧值").add_argument("name")
    s.add_parser("retired", help="等待在提供方吊销的旧值")
    s.add_parser("revoked", help="确认旧值已在提供方吊销").add_argument("id")
    s.add_parser("purge-tenant", help="删除一个客户的全部密钥").add_argument("tenant")
    s.add_parser("overdue")
    x = s.add_parser("scan")
    x.add_argument("path", type=Path)
    x.add_argument("--history", action="store_true", help="同时扫描 Git 历史")
    x.add_argument("--baseline", type=Path, help="已处理发现的指纹文件")
    x.add_argument("--write-baseline", action="store_true")
    appsecrets.add_actions(s)
    vaultbackend.add_actions(s)

    def run(a) -> int:
        if act := (appsecrets.ACTIONS | vaultbackend.ACTIONS).get(a.action):
            return act(a)
        if a.action == "put":
            put(a.name, getpass.getpass("密钥的值：") if sys.stdin.isatty() else sys.stdin.read().strip(), a.agent, a.max_age, a.tenant, a.grace * 3600,
                **{k: getattr(a, k) for k in META if getattr(a, k)})
        elif a.action == "disable":
            print("已停用。24 小时内使用过它的 Agent：", "、".join(disable(a.name, a.reason)) or "无")
            print("还要在提供方吊销。停用保险库中的条目不会让已泄露的值失效")
        elif a.action == "rollback":
            rollback(a.name)
            print("已恢复旧值。失败的新值仍要在提供方吊销")
        elif a.action == "retired":
            for r in retired():
                print(f"{r['id']}  {r['name']}  {({'grace': '已轮换', 'leaked': '已泄露', 'moved': '已改用外部 Vault', 'failed': '不可用'})[r['state']]}  提供方编号 {r['upstream'] or '未登记'}")
        elif a.action == "revoked":
            confirm_revoked(a.id)
        elif a.action == "purge-tenant":
            print(f"已删除 {purge_tenant(a.tenant)} 个密钥。提醒客户在提供方吊销")
        elif a.action == "overdue":
            for r in overdue():
                print(f"{r['name']}  {(time.time() - r['rotated']) / 86400:.0f} 天未轮换")
        else:
            skipped = []
            found = scan_tree(a.path, skipped) + (scan_history(a.path) if a.history else [])
            known = set(json.loads(a.baseline.read_text())) if a.baseline and a.baseline.exists() else set()
            if a.write_baseline and a.baseline:
                a.baseline.write_text(json.dumps(sorted(known | {fp for _, fp in found}), indent=1))
                print(f"基线已写入 {len(found)} 条")
                return 0
            new = [(f, fp) for f, fp in found if fp not in known]
            for f, fp in new:
                print(f"[{f.severity.name}] {f.rule}  {f.file}:{f.line}  {f.evidence}  指纹 {fp}")
            print(f"发现 {len(new)} 处" + (f"，基线忽略 {len(found) - len(new)} 处" if known else ""))
            if skipped:
                print(f"没有扫描 {len(skipped)} 个文件（大于 2 MB、二进制或无法读取），例如 {'、'.join(map(printable, skipped[:3]))}")
            emit("secret_scan", "secrets", found=len(new), skipped=len(skipped), history=a.history)
            return 2 if new else 0
        return 0
    p.set_defaults(fn=run)

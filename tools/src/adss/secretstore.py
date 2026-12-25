"""K11 secrets: an encrypted vault with leases, a broker that injects at call time, and a scanner for every AI carrier."""
from __future__ import annotations

import hmac
import json
import math
import os
import re
import secrets
import subprocess
import time
from collections import Counter
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import holds
from .keys import derive
from .models import SKIP_DIRS, Finding, Severity
from .redaction import SECRETS
from .store import db, emit, new_id, rows, sha

SCHEMA = """CREATE TABLE IF NOT EXISTS vault(name TEXT PRIMARY KEY, box BLOB, allow TEXT, rotated REAL, max_age_days INTEGER, state TEXT);
CREATE TABLE IF NOT EXISTS leases(id TEXT PRIMARY KEY, name TEXT, agent TEXT, until REAL, state TEXT);
CREATE TABLE IF NOT EXISTS vault_meta(name TEXT PRIMARY KEY, fp TEXT, tenant TEXT, created REAL, meta TEXT);
CREATE TABLE IF NOT EXISTS vault_old(id TEXT PRIMARY KEY, name TEXT, box BLOB, fp TEXT, retired REAL, until REAL, state TEXT, upstream TEXT);"""
# asset: the AI application. upstream: key id at the provider (not the value). revoke: where to revoke it. cap: monthly limit set at the provider.
META = {"asset", "env", "owner", "provider", "upstream", "revoke", "cap"}
REF = re.compile(r"vault://([A-Za-z0-9_./-]+)")


class SecretError(ValueError):
    pass


# ---------- vault ----------

def _aes(tenant: str) -> AESGCM:
    return AESGCM(derive(f"vault:{tenant}" if tenant else "vault"))


def put(name: str, value: str, allow: list[str], max_age_days: int = 90, tenant: str = "", grace: int = 86400, **meta) -> None:
    """Store or rotate. allow: agents that may lease it. tenant: a key that a customer brought (IAM-20).

    The name is bound to the ciphertext, so boxes cannot be swapped. An old value stays for `grace` seconds for a rollback,
    and stays on the list of open work until somebody confirms that the provider revoked it.
    """
    if not REF.fullmatch(f"vault://{name}") or not value:
        raise SecretError("名称或值无效")
    if bad := set(meta) - META:
        raise SecretError(f"未知字段：{sorted(bad)}")
    nonce, now, fp = secrets.token_bytes(12), time.time(), hmac.new(derive("vault-fp"), value.encode(), "sha256").hexdigest()
    with db(SCHEMA) as c:
        old = c.execute("SELECT * FROM vault WHERE name=?", (name,)).fetchone()
        m = c.execute("SELECT * FROM vault_meta WHERE name=?", (name,)).fetchone()
        if m and m["tenant"] != tenant:
            raise SecretError("不能改变密钥所属的客户")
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
        if old and old["state"] == "disabled":
            holds.clear("secret", name)  # this is another value; the reasons were about the old one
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
            for t in ("vault", "vault_meta", "vault_old", "leases"):
                c.execute(f"DELETE FROM {t} WHERE name=?", (n,))
            holds.clear("secret", n)
    emit("secret_tenant_purged", "secrets", tenant=tenant, names=names)
    return len(names)


def lease(name: str, agent: str, ttl: int = 300, tenant: str = "") -> tuple[str, str]:
    """Return (lease id, value). For the broker and the gateway, never for a model. `tenant` comes from the login, not from the request."""
    with db(SCHEMA) as c:
        r = c.execute("SELECT * FROM vault WHERE name=? AND state='active'", (name,)).fetchone()
        m = c.execute("SELECT tenant FROM vault_meta WHERE name=?", (name,)).fetchone()
        own = m["tenant"] if m else ""
        ok = r and agent in json.loads(r["allow"]) and own == tenant
        lid = new_id("LS")
        if ok:
            c.execute("INSERT INTO leases VALUES(?,?,?,?,'active')", (lid, name, agent, time.time() + min(ttl, 3600)))
    emit("secret_lease", "secrets", name=name, agent=agent, ok=bool(ok), lease=lid if ok else "", tenant=tenant)
    if not ok:
        raise SecretError(f"{agent} 无权使用 {name}，或密钥已停用")
    try:
        return lid, _aes(own).decrypt(r["box"][:12], r["box"][12:], name.encode()).decode()
    except InvalidTag as e:
        raise SecretError("密钥库损坏，或主密钥不匹配") from e


def resolve(value, agent: str, tenant: str = ""):
    """Replace vault:// references in a configuration at the moment of use (IAM-09)."""
    if isinstance(value, str):
        return REF.sub(lambda m: lease(m[1], agent, tenant=tenant)[1], value)
    if isinstance(value, dict):
        return {k: resolve(v, agent, tenant) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve(v, agent, tenant) for v in value]
    return value


def disable(name: str, reason: str, case: str = "") -> list[str]:
    """Revoke first, investigate later (IAM-15). Returns the agents that held a lease in the last 24 hours. `case`: the containment case that orders it."""
    with db(SCHEMA) as c:
        old = c.execute("SELECT state FROM vault WHERE name=?", (name,)).fetchone()
        if not old:
            raise SecretError("密钥不存在")
        holds.add("secret", name, reason, case, before="早先停用，没有记录原因" if old["state"] == "disabled" else None)
        c.execute("UPDATE vault SET state='disabled' WHERE name=?", (name,))
        c.execute("UPDATE leases SET state='revoked' WHERE name=?", (name,))
        users = [r[0] for r in c.execute("SELECT DISTINCT agent FROM leases WHERE name=? AND until>?", (name, time.time() - 86400))]
    emit("secret_disabled", "secrets", name=name, reason=reason, agents=users)
    return users


def delivered(agent: str) -> list[str]:
    """Secrets whose value this agent received in the last 24 hours. Disabling the entry does not end a value that was already handed out."""
    with db(SCHEMA) as c:
        return [r[0] for r in c.execute("SELECT DISTINCT name FROM leases WHERE agent=? AND until>? ORDER BY name", (agent, time.time() - 86400))]


def enable(name: str, case: str = "") -> list[str]:
    """Only after a false alarm. A value that did leak must be replaced with put(). Lifts the reasons of this case, or the ones that people gave
    by hand; the secret is usable again only when none is left. Returns the ones that are left."""
    with db(SCHEMA) as c:
        if not c.execute("SELECT 1 FROM vault WHERE name=?", (name,)).fetchone():
            raise SecretError("密钥不存在")
        if not (left := holds.lift("secret", name, case)):
            c.execute("UPDATE vault SET state='active' WHERE name=?", (name,))
    emit("secret_still_disabled" if left else "secret_enabled", "secrets", name=name, left=left)
    return left


def change_owner(name: str, owner: str) -> None:
    """Use offboarding.transfer, which checks who may do this. The value stays: replace it with put()."""
    with db(SCHEMA) as c:
        c.execute("UPDATE vault_meta SET meta=json_set(meta, '$.owner', ?) WHERE name=?", (owner, name))
    emit("secret_owner_changed", "secrets", name=name, owner=owner)


def listing() -> list[dict]:
    """Names and rules, never values."""
    with db(SCHEMA) as c:
        return [{**r, "allow": json.loads(r["allow"]), **json.loads(r.pop("meta") or "{}")} for r in rows(c.execute(
            "SELECT v.name, allow, rotated, max_age_days, state, fp, tenant, created, meta, (SELECT max(until) FROM leases l WHERE l.name=v.name) AS last_used "
            "FROM vault v LEFT JOIN vault_meta m ON m.name=v.name ORDER BY v.name"))]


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

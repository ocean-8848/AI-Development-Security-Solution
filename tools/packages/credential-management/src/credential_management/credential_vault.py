"""K11 secrets: an encrypted vault with leases, a broker that injects at call time, and a scanner for every AI carrier."""
from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from execution_control import stop_reasons
from human_approval import reviewers
from inspection_runtime.data_types import SKIP_DIRS, Finding, printable
from inspection_runtime.local_keys import derive
from inspection_runtime.state_store import db, emit, in_transaction, new_id, rows
from security_policies.secret_detection import scan_lines
from . import external_vault, key_matching
from .secret_errors import SecretError

SCHEMA = """CREATE TABLE IF NOT EXISTS vault(name TEXT PRIMARY KEY, box BLOB, allow TEXT, rotated REAL, max_age_days INTEGER, state TEXT);
CREATE TABLE IF NOT EXISTS leases(id TEXT PRIMARY KEY, name TEXT, agent TEXT, until REAL, state TEXT);
CREATE TABLE IF NOT EXISTS vault_meta(name TEXT PRIMARY KEY, fp TEXT, tenant TEXT, created REAL, meta TEXT);
CREATE TABLE IF NOT EXISTS vault_old(id TEXT PRIMARY KEY, name TEXT, box BLOB, fp TEXT, retired REAL, until REAL, state TEXT, upstream TEXT);
CREATE TABLE IF NOT EXISTS vault_external(name TEXT PRIMARY KEY, mount TEXT, path TEXT, field TEXT, version INTEGER, stopped REAL);
CREATE TABLE IF NOT EXISTS key_places(id TEXT PRIMARY KEY, name TEXT, platform TEXT, purpose TEXT, owner TEXT, added REAL);
CREATE TABLE IF NOT EXISTS key_place_work(old TEXT, place TEXT, name TEXT, opened REAL, changed REAL, PRIMARY KEY(old, place));
CREATE TABLE IF NOT EXISTS ended_keys(old TEXT PRIMARY KEY, name TEXT, upstream TEXT, fp TEXT);"""
# asset: the AI application. upstream: key id at the provider (not the value). revoke: where to revoke it. cap: monthly limit set at the provider.
META = {"asset", "env", "owner", "provider", "upstream", "revoke", "cap"}
REVOKERS = ("security", "admin")  # who may end a key at the provider: whatever uses it stops
REF = re.compile(r"vault://([A-Za-z0-9_./-]+)")


# ---------- vault ----------

def _aes(tenant: str) -> AESGCM:
    return AESGCM(derive(f"vault:{tenant}" if tenant else "vault"))


def _fingerprint(value: str) -> str:
    return hmac.new(derive("vault-fp"), value.encode(), "sha256").hexdigest()


def put(name: str, value: str, allow: list[str], max_age_days: int = 90, tenant: str = "", grace: int = 86400, **meta) -> None:
    """Store or rotate. allow: agents that may lease it. tenant: a key that a customer brought (IAM-20).

    The name is bound to the ciphertext, so boxes cannot be swapped. An old value stays for `grace` seconds for a rollback,
    and stays on the list of open work until somebody confirms that the provider revoked it.
    """
    if not REF.fullmatch(f"vault://{name}") or not value:
        raise SecretError("名称或值无效")
    who = reviewers.here("保存密钥")
    if bad := set(meta) - META:
        raise SecretError(f"未知字段：{sorted(bad)}")
    nonce, now, fp = secrets.token_bytes(12), time.time(), _fingerprint(value)
    with db(SCHEMA) as c:
        old = c.execute("SELECT * FROM vault WHERE name=?", (name,)).fetchone()
        m = c.execute("SELECT * FROM vault_meta WHERE name=?", (name,)).fetchone()
        if m and m["tenant"] != tenant:
            raise SecretError("不能改变密钥所属的客户")
        if c.execute("SELECT 1 FROM vault_external WHERE name=?", (name,)).fetchone():
            raise SecretError("这个条目的值在外部 Vault 中，请在那里写入新值")
        if c.execute("SELECT 1 FROM vault_old WHERE name=? AND fp=?", (name, fp)).fetchone() or (old and old["state"] == "disabled" and m and m["fp"] == fp):
            raise SecretError("这个值已经退役或停用，请在提供方生成新的密钥")
        _refuse_ended(c, meta.get("upstream", ""), fp)
        was = json.loads(m["meta"]) if m else {}
        rotated = bool(old and (not m or m["fp"] != fp))
        begun = was.pop("retired", "")
        if rotated:
            if not begun:  # else begin_revocation() did it
                back = old["state"] != "disabled" and "ended" not in was  # a key that ended under another name must not come back with rollback()
                _retire(c, old, m["fp"] if m else "", "grace" if back else "leaked", now + grace if back else 0, was.get("upstream", ""))
            for k in ("upstream", "ended"):  # the new value has another id at the provider
                was.pop(k, None)
        box = nonce + _aes(tenant).encrypt(nonce, value.encode(), name.encode())
        c.execute("INSERT OR REPLACE INTO vault VALUES(?,?,?,?,?,'active')",
                  (name, box, json.dumps(allow), now if rotated or not old else old["rotated"], max_age_days))
        if old and old["state"] == "disabled":
            stop_reasons.clear("secret", name)  # this is another value; the reasons were about the old one
        c.execute("INSERT OR REPLACE INTO vault_meta VALUES(?,?,?,?,?)",
                  (name, fp, tenant, m["created"] if m else now, json.dumps(was | meta, ensure_ascii=False)))
    emit("secret_rotated" if rotated else "secret_stored", "secrets", name=name, agents=allow, tenant=tenant, user=who)


def _refuse_ended(c, upstream: str, fp: str) -> None:
    """A key whose revocation began, under whatever name, is not stored again. The row in vault_old goes with the confirmation; ended_keys stays."""
    if any(key_matching.same_key((upstream, fp), (x["upstream"], x["fp"])) for x in c.execute("SELECT upstream, fp FROM ended_keys")):
        raise SecretError("这个值或提供方编号属于已经吊销或开始吊销的密钥。请在提供方生成新的密钥，并核对编号")


def _retire(c, row, fp: str, state: str, until: float, upstream: str) -> None:
    c.execute("INSERT INTO vault_old VALUES(?,?,?,?,?,?,?,?)",
              (new_id("OLD"), row["name"], row["box"] if state == "grace" else b"", fp, time.time(), until, state, upstream))


def rollback(name: str) -> None:
    """The new value does not work: go back to the last one. A value that leaked never comes back."""
    who = reviewers.here("恢复旧值")
    with db(SCHEMA) as c:
        o = c.execute("SELECT * FROM vault_old WHERE name=? AND state='grace' AND until>? ORDER BY retired DESC LIMIT 1", (name, time.time())).fetchone()
        cur = c.execute("SELECT * FROM vault WHERE name=? AND state='active'", (name,)).fetchone()
        if not o or not cur:
            raise SecretError("没有可以恢复的旧值：已过宽限期、已泄露，或密钥已停用")
        m = c.execute("SELECT * FROM vault_meta WHERE name=?", (name,)).fetchone()
        meta = json.loads(m["meta"])
        meta.pop("ended", None)
        _retire(c, cur, m["fp"], "failed", 0, meta.get("upstream", ""))
        c.execute("UPDATE vault SET box=? WHERE name=?", (o["box"], name))
        c.execute("UPDATE vault_meta SET fp=?, meta=? WHERE name=?", (o["fp"], json.dumps(meta | {"upstream": o["upstream"]}, ensure_ascii=False), name))
        c.execute("DELETE FROM vault_old WHERE id=?", (o["id"],))
    emit("secret_rolled_back", "secrets", name=name, user=who)


def confirm_revoked(old_id: str, by: str = "person") -> None:
    """The old value ended at the provider. Only then is the rotation finished (IAM-10). `by`: a person looked there, or "provider": provider_revocation.py read the state."""
    who = reviewers.here("确认旧值已吊销")
    with db(SCHEMA) as c:
        r = c.execute("SELECT name FROM vault_old WHERE id=?", (old_id,)).fetchone()
        if not r:
            raise SecretError("没有这个旧版本")
        _open_places(c, old_id)
        c.execute("DELETE FROM vault_old WHERE id=?", (old_id,))
    emit("secret_revoked_upstream", "secrets", name=r["name"], old=old_id, user=who, confirmed_by=by)


def retired() -> list[dict]:
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT id, name, retired, until, state, upstream FROM vault_old ORDER BY retired"))


def unrevoked() -> list[dict]:
    """Disabled entries whose value may still work at the provider, and that are not among retired() yet because nobody replaced them or began to revoke them."""
    return [s for s in listing() if s["state"] == "disabled" and not s.get("retired")]


def ended_in_use() -> list[dict]:
    """Entries that still hand out a key whose revocation began under another name."""
    return [s for s in listing() if s["state"] == "active" and s.get("ended")]


def shown_number(upstream: str) -> str:
    """The number at the provider, for a list. Somebody may have entered the value there."""
    with db(SCHEMA) as c:
        return "未登记" if not upstream else "不显示：内容像是密钥的值" if _holds_a_value(c, upstream) else upstream


def _holds_a_value(c, *texts: str) -> bool:
    stored, key = {r[0] for r in c.execute("SELECT fp FROM vault_meta UNION SELECT fp FROM vault_old")}, derive("vault-fp")
    return any(key_matching.holds_a_value(x, key, stored) for x in texts)


def _same_key(c, name: str, upstream: str, fp: str) -> list[str]:
    """This entry and every other one that has or had the same key: in use, disabled or replaced."""
    known = c.execute("SELECT name, json_extract(meta, '$.upstream') AS upstream, fp FROM vault_meta UNION ALL SELECT name, upstream, fp FROM vault_old").fetchall()
    return sorted({name} | {x["name"] for x in known if key_matching.same_key((upstream, fp), (x["upstream"], x["fp"]))})


def _revocation(c, item: str) -> dict:
    if not (r := c.execute("SELECT id, name, upstream, fp FROM vault_old WHERE id=?", (item,)).fetchone()):
        v = c.execute("SELECT state, meta, fp FROM vault LEFT JOIN vault_meta USING(name) WHERE name=?", (item,)).fetchone()
        if not v:
            raise SecretError("没有这个旧版本或条目。用 pending-revocations 查看")
        if v["state"] != "disabled":
            raise SecretError(f"{item} 还在使用。先运行 disable，或写明旧版本的编号")
        meta = json.loads(v["meta"] or "{}")
        if begun := meta.get("retired"):
            raise SecretError(f"{item} 已经开始吊销，编号 {begun}。用 pending-revocations 查看它是否还没有确认")
        r = {"id": "", "name": item, "upstream": meta.get("upstream", ""), "fp": v["fp"]}
    return dict(r)


def revocation(item: str) -> dict:
    """What a person sees before the key ends at the provider. `item`: a number from retired(), or the name of a disabled entry."""
    with db(SCHEMA) as c:
        r = _revocation(c, item)
        same = _same_key(c, r["name"], r["upstream"], r["fp"])
    mine = (r["upstream"], r.pop("fp"))
    r["used_by"] = [s["name"] for s in listing() if s["state"] == "active" and key_matching.same_key(mine, (s.get("upstream", ""), s["fp"]))]
    r["places"] = [p for p in places() if p["name"] in same]
    return r


def begin_revocation(item: str, upstream: str = "") -> str:
    """From here on the value may be dead at the provider: it never comes back here, it is on the list of open work, and so are its places. Returns the number.
    `upstream`: what the person saw; another number in the meantime stops this."""
    who = reviewers.here("在提供方吊销密钥", *REVOKERS)
    with db(SCHEMA) as c:
        r = _revocation(c, item)
        if r["upstream"] != upstream:
            raise SecretError("登记的提供方编号刚刚改变，请重新运行")
        if r["id"]:
            c.execute("UPDATE vault_old SET box=x'', until=0 WHERE id=?", (r["id"],))
        else:
            m = c.execute("SELECT fp, meta FROM vault_meta WHERE name=?", (item,)).fetchone()
            r["id"] = new_id("OLD")
            c.execute("INSERT INTO vault_old VALUES(?,?,x'',?,?,0,'leaked',?)", (r["id"], item, m["fp"], time.time(), upstream))
            meta = {k: v for k, v in json.loads(m["meta"]).items() if k != "upstream"} | {"retired": r["id"]}
            c.execute("UPDATE vault_meta SET meta=? WHERE name=?", (json.dumps(meta, ensure_ascii=False), item))
        _open_places(c, r["id"])
    emit("provider_revocation_started", "secrets", name=r["name"], old=r["id"], user=who)
    return r["id"]


# ---------- where a key is used ----------

def add_place(name: str, platform: str, purpose: str, owner: str) -> str:
    """A platform where somebody entered this key. Never the value: a text that looks like a secret, or holds a value of this vault, is refused."""
    who, texts = reviewers.here("登记密钥的使用位置"), (platform, purpose, owner)
    if any(not x.strip() or len(x) > 200 or not x.isprintable() for x in texts):
        raise SecretError("平台、用途和负责人都要写，每项一行，最多 200 个字符")
    with db(SCHEMA) as c:
        if not c.execute("SELECT 1 FROM vault WHERE name=?", (name,)).fetchone():
            raise SecretError("密钥库中没有这个名称")
        if _holds_a_value(c, *texts):
            raise SecretError("内容像是密钥的值。这里只写平台、用途和负责人")
        pid = new_id("PL")
        c.execute("INSERT INTO key_places VALUES(?,?,?,?,?,?)", (pid, name, platform, purpose, owner, time.time()))
    emit("key_place_added", "secrets", name=name, place=pid, platform=platform, owner=owner, user=who)
    return pid


def places(waiting: bool = False) -> list[dict]:
    """`open`: how many revocations this place has not followed yet. `waiting`: only those places."""
    with db(SCHEMA) as c:
        return [r for r in rows(c.execute("SELECT id, name, platform, purpose, owner, (SELECT count(*) FROM key_place_work w WHERE w.place=p.id AND changed=0) AS open FROM key_places p ORDER BY name, added"))
                if r["open"] or not waiting]


def _open_places(c, old: str) -> None:
    """The key of this old version ends, under whatever name it was stored: every place may still have it, it does not come back with rollback(), and an entry in use
    needs a new value. IGNORE: a place that somebody confirmed after the revocation began stays confirmed."""
    r = c.execute("SELECT name, upstream, fp FROM vault_old WHERE id=?", (old,)).fetchone()
    c.execute("INSERT OR IGNORE INTO ended_keys VALUES(?,?,?,?)", (old, r["name"], r["upstream"], r["fp"]))
    for name in _same_key(c, r["name"], r["upstream"], r["fp"]):
        c.execute("INSERT OR IGNORE INTO key_place_work SELECT ?, id, name, ?, 0 FROM key_places WHERE name=?", (old, time.time(), name))
    same = lambda x, upstream: key_matching.same_key((r["upstream"], r["fp"]), (upstream, x["fp"]))
    for x in c.execute("SELECT id, upstream, fp FROM vault_old WHERE state='grace'").fetchall():
        if same(x, x["upstream"]):
            c.execute("UPDATE vault_old SET until=0 WHERE id=?", (x["id"],))
    for x in c.execute("SELECT name, fp, meta FROM vault_meta").fetchall():
        meta = json.loads(x["meta"])
        if same(x, meta.get("upstream", "")) and not meta.keys() & {"retired", "ended"}:
            c.execute("UPDATE vault_meta SET meta=? WHERE name=?", (json.dumps(meta | {"ended": time.time()}, ensure_ascii=False), x["name"]))


def confirm_place(place: str) -> None:
    """A person changed the key at this place, or saw that it was changed. Nothing here can look into the platform."""
    who = reviewers.here("确认使用位置已更换密钥")
    with db(SCHEMA) as c:
        if not c.execute("UPDATE key_place_work SET changed=? WHERE place=? AND changed=0", (time.time(), place)).rowcount:
            raise SecretError("没有这个位置，或它没有等待更换")
    emit("key_place_changed", "secrets", place=place, user=who)


def remove_place(place: str) -> None:
    who = reviewers.here("删除密钥的使用位置")
    with db(SCHEMA) as c:
        if c.execute("SELECT 1 FROM key_place_work WHERE place=? AND changed=0", (place,)).fetchone():
            raise SecretError("这个位置还在等待更换。先处理，再用 confirm-place 确认")
        if not c.execute("DELETE FROM key_places WHERE id=?", (place,)).rowcount:
            raise SecretError("没有这个位置")
    emit("key_place_removed", "secrets", place=place, user=who)


def purge_tenant(tenant: str) -> int:
    """The customer left or took the key back."""
    if not tenant:
        raise SecretError("需要客户编号")
    who = reviewers.here("删除客户的密钥", "security", "admin")
    with db(SCHEMA) as c:
        names = [r[0] for r in c.execute("SELECT name FROM vault_meta WHERE tenant=?", (tenant,))]
        for n in names:
            for t in ("vault", "vault_meta", "vault_old", "vault_external", "leases", "key_places", "key_place_work", "ended_keys"):
                c.execute(f"DELETE FROM {t} WHERE name=?", (n,))
            stop_reasons.clear("secret", n)
    emit("secret_tenant_purged", "secrets", tenant=tenant, names=names, user=who)
    return len(names)


def lease(name: str, agent: str, ttl: int = 300, tenant: str = "") -> tuple[str, str]:
    """Return (lease id, value). For the broker and the gateway, never for a model. `tenant` comes from the login, not from the request."""
    lid, value = grant(name, agent, ttl, tenant)
    return lid, value if isinstance(value, str) else value()


def grant(name: str, agent: str, ttl: int = 300, tenant: str = "") -> tuple[str, str | Callable[[], str]]:
    """The decision and the record of a lease. The value of an external entry comes as a function, because the call to that vault can take seconds."""
    with db(SCHEMA) as c:
        x = c.execute("SELECT * FROM vault_external WHERE name=?", (name,)).fetchone()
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
    if x:
        return lid, lambda: _external(dict(x), lid)
    try:
        return lid, _aes(own).decrypt(r["box"][:12], r["box"][12:], name.encode()).decode()
    except InvalidTag as e:
        raise SecretError("密钥库损坏，或主密钥不匹配") from e


def _external(x: dict, lid: str) -> str:
    if in_transaction():  # it would keep the shared state locked while it waits for the other vault
        raise SecretError("不能在未提交的事务中读取外部密钥库")
    name = x["name"]
    try:
        value, version, made = external_vault.client().read(x["mount"], x["path"], x["field"])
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
            new = c.execute("UPDATE vault_external SET version=? WHERE name=? AND version=?", (version, name, x["version"])).rowcount
            if new:
                c.execute("UPDATE vault SET rotated=? WHERE name=?", (made, name))
        if new:
            emit("secret_rotated", "secrets", name=name, version=version, external=True)
    return value


def link_external(name: str, path: str, field: str, allow: list[str], mount: str = "secret", max_age_days: int = 90, tenant: str = "", **meta) -> int:
    """Register a reference, after one successful read. A local entry of this name moves: its encrypted values are erased here.
    Returns the version. An entry that was disabled comes back only with a value that was written to Vault afterwards."""
    if not REF.fullmatch(f"vault://{name}") or not external_vault.PATH.fullmatch(path) or not external_vault.PATH.fullmatch(mount) or not field or not allow:
        raise SecretError("名称、路径、字段或授权无效")
    if bad := set(meta) - META:
        raise SecretError(f"未知字段：{sorted(bad)}")
    who = reviewers.here("登记外部密钥库中的条目")
    value, version, made = external_vault.client().read(mount, path, field)
    now, fp = time.time(), _fingerprint(value)
    del value
    with db(SCHEMA) as c:
        old = c.execute("SELECT * FROM vault WHERE name=?", (name,)).fetchone()
        m = c.execute("SELECT * FROM vault_meta WHERE name=?", (name,)).fetchone()
        was = c.execute("SELECT * FROM vault_external WHERE name=?", (name,)).fetchone()
        if m and m["tenant"] != tenant:
            raise SecretError("不能改变密钥所属的客户")
        if c.execute("SELECT 1 FROM vault_old WHERE name=? AND fp=? AND fp<>''", (name, fp)).fetchone():
            raise SecretError("这个值已经退役，请在提供方生成新的密钥")
        _refuse_ended(c, meta.get("upstream", ""), fp)
        if old and old["state"] == "disabled" and (made <= was["stopped"] if was else m and m["fp"] == fp):
            raise SecretError("条目已停用。先在提供方吊销，把新值写入 Vault，再登记")
        info = json.loads(m["meta"]) if m else {}
        begun = info.pop("retired", "")
        if old and not was:
            c.execute("UPDATE vault_old SET box=x'', state=CASE state WHEN 'grace' THEN 'moved' ELSE state END WHERE name=?", (name,))
            if m and m["fp"] != fp:
                if not begun:
                    _retire(c, old, m["fp"], "leaked" if old["state"] == "disabled" else "moved", 0, info.pop("upstream", ""))
                info.pop("ended", None)
        elif old and old["state"] == "disabled":  # Vault has a new value; the one that leaked may still work at the provider
            if not begun:
                _retire(c, old, "", "leaked", 0, info.pop("upstream", ""))
            info.pop("ended", None)
        elif was and made > info.get("ended", made):  # written after that key ended, so it is another one
            info.pop("ended"), info.pop("upstream", None)
        if old and old["state"] == "disabled":
            stop_reasons.clear("secret", name)  # this is another value; the reasons were about the old one
        c.execute("INSERT OR REPLACE INTO vault VALUES(?,x'',?,?,?,'active')", (name, json.dumps(allow), made, max_age_days))
        c.execute("INSERT OR REPLACE INTO vault_meta VALUES(?,'',?,?,?)", (name, tenant, m["created"] if m else now, json.dumps(info | meta, ensure_ascii=False)))
        c.execute("INSERT OR REPLACE INTO vault_external VALUES(?,?,?,?,?,0)", (name, mount, path, field, version))
    emit("secret_linked", "secrets", name=name, agents=allow, tenant=tenant, path=f"{mount}/{path}#{field}", version=version, user=who)
    return version


def externals() -> list[dict]:
    """The references into the external vault, never values."""
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT name, mount, path, field, version FROM vault_external ORDER BY name"))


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
        stop_reasons.add("secret", name, reason, case, before="早先停用，没有记录原因" if old["state"] == "disabled" else None)
        c.execute("UPDATE vault SET state='disabled' WHERE name=?", (name,))
        c.execute("UPDATE leases SET state='revoked' WHERE name=?", (name,))
        c.execute("UPDATE vault_external SET stopped=? WHERE name=?", (time.time(), name))
        users = [r[0] for r in c.execute("SELECT DISTINCT agent FROM leases WHERE name=? AND until>?", (name, time.time() - 86400))]
    emit("secret_disabled", "secrets", name=name, reason=reason, agents=users, case=case, account=reviewers.account())
    return users


def delivered(agent: str) -> list[str]:
    """Secrets whose value this agent received in the last 24 hours. Disabling the entry does not end a value that was already handed out."""
    with db(SCHEMA) as c:
        return [r[0] for r in c.execute("SELECT DISTINCT name FROM leases WHERE agent=? AND until>? ORDER BY name", (agent, time.time() - 86400))]


def enable(name: str, by: str, case: str = "") -> list[str]:
    """Only after a false alarm. A value that did leak must be replaced with put(). Lifts the reasons of this case, or the ones that people gave
    by hand; the secret is usable again only when none is left. Returns the ones that are left."""
    reviewers.require(by, "恢复密钥", "security", "admin")
    with db(SCHEMA) as c:
        if not (r := c.execute("SELECT meta FROM vault LEFT JOIN vault_meta USING(name) WHERE vault.name=?", (name,)).fetchone()):
            raise SecretError("密钥不存在")
        left = stop_reasons.lift("secret", name, case)
        if json.loads(r["meta"] or "{}").keys() & {"retired", "ended"}:  # the value may be dead at the provider, whatever the reason was
            left = [*left, "已经开始在提供方吊销，只能写入新值"]
        if not left:
            c.execute("UPDATE vault SET state='active' WHERE name=?", (name,))
    emit("secret_still_disabled" if left else "secret_enabled", "secrets", name=name, left=left, user=by)
    return left


def change_owner(name: str, owner: str) -> None:
    """Use offboarding.transfer, which checks who may do this. The value stays: replace it with put()."""
    who = reviewers.here("移交密钥")
    with db(SCHEMA) as c:
        c.execute("UPDATE vault_meta SET meta=json_set(meta, '$.owner', ?) WHERE name=?", (owner, name))
    emit("secret_owner_changed", "secrets", name=name, owner=owner, user=who)


def listing() -> list[dict]:
    """Names and rules, never values."""
    with db(SCHEMA) as c:
        return [{**r, "allow": json.loads(r["allow"]), **json.loads(r.pop("meta") or "{}")} for r in rows(c.execute(
            "SELECT v.name, allow, rotated, max_age_days, state, fp, tenant, created, meta, coalesce(x.mount || '/' || x.path || '#' || x.field, '') AS external, (SELECT max(until) FROM leases l WHERE l.name=v.name) AS last_used "
            "FROM vault v LEFT JOIN vault_meta m ON m.name=v.name LEFT JOIN vault_external x ON x.name=v.name ORDER BY v.name"))]


def overdue() -> list[dict]:
    with db(SCHEMA) as c:
        return [r for r in rows(c.execute("SELECT name, rotated, max_age_days FROM vault WHERE state='active'"))
                if r["rotated"] < time.time() - r["max_age_days"] * 86400]


# ---------- scanner ----------

_SKIP = SKIP_DIRS | {"dist", "build"}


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


def anything_in(root: Path) -> bool:
    """A file with content that scan_tree looks at, or a file that it could not read and named."""
    for cur, dirs, names in os.walk(root) if root.is_dir() else [(root.parent, [], [root.name])]:
        dirs[:] = [d for d in dirs if d not in _SKIP]
        if any((p := Path(cur) / n).is_file() and not p.is_symlink() and p.stat().st_size for n in names):
            return True
    return False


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

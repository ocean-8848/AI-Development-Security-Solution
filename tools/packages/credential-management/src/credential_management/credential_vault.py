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
from .secret_errors import BackendError, SecretError

SCHEMA = """CREATE TABLE IF NOT EXISTS vault(name TEXT PRIMARY KEY, box BLOB, allow TEXT, rotated REAL, max_age_days INTEGER, state TEXT);
CREATE TABLE IF NOT EXISTS leases(id TEXT PRIMARY KEY, name TEXT, agent TEXT, until REAL, state TEXT);
CREATE TABLE IF NOT EXISTS vault_meta(name TEXT PRIMARY KEY, fp TEXT, tenant TEXT, created REAL, meta TEXT);
CREATE TABLE IF NOT EXISTS vault_old(id TEXT PRIMARY KEY, name TEXT, box BLOB, fp TEXT, retired REAL, until REAL, state TEXT, upstream TEXT);
CREATE TABLE IF NOT EXISTS vault_external(name TEXT PRIMARY KEY, mount TEXT, path TEXT, field TEXT, version INTEGER, stopped REAL);
CREATE TABLE IF NOT EXISTS key_places(id TEXT PRIMARY KEY, name TEXT, platform TEXT, purpose TEXT, owner TEXT, added REAL);
CREATE TABLE IF NOT EXISTS key_place_work(old TEXT, place TEXT, name TEXT, opened REAL, changed REAL, fp TEXT, PRIMARY KEY(old, place));
CREATE TABLE IF NOT EXISTS ended_keys(name TEXT, upstream TEXT, fp TEXT, PRIMARY KEY(name, upstream, fp));"""
# asset: the AI application. upstream: key id at the provider (not the value). revoke: where to revoke it. cap: monthly limit set at the provider.
META = {"asset", "env", "owner", "provider", "upstream", "revoke", "cap"}
REVOKERS = ("security", "admin")  # who may end a key at the provider: whatever uses it stops
REF = re.compile(r"vault://([A-Za-z0-9_./-]+)")


# ---------- vault ----------

def _aes(tenant: str) -> AESGCM:
    return AESGCM(derive(f"vault:{tenant}" if tenant else "vault"))


def _fingerprint(value: str) -> str:
    """Without white space around it: a line break at the end, as from a file, does not make another key."""
    return hmac.new(derive("vault-fp"), value.strip().encode(), "sha256").hexdigest()


# ---------- a key that ended or leaked does not come back ----------
# One rule for every way into use. A key is known by the fingerprint of its value and by its number at the provider, not by the name of an entry, a version
# in Vault or a time. put(), link_external() and a lease that finds another value in Vault ask _refuse(); rollback() and enable() ask _dead().

def _known(c) -> list[tuple[str, str, str]]:
    """(entry, number at the provider, fingerprint) of every key that is or was here."""
    return [tuple(r) for r in c.execute("SELECT name, coalesce(json_extract(meta, '$.upstream'), ''), fp FROM vault_meta UNION SELECT name, coalesce(upstream, ''), fp FROM vault_old "
                                        "UNION SELECT name, upstream, fp FROM ended_keys")]


def _dead(c, disabled: Callable[[str], bool] = lambda name: True) -> set[str]:
    """The marks of all keys that leaked, whose revocation began, or whose entry is disabled. `disabled`: which of the disabled entries count."""
    start = [tuple(r) for r in c.execute("SELECT upstream, fp FROM ended_keys UNION SELECT upstream, fp FROM vault_old WHERE state='leaked'")]
    start += [(r["up"], r["fp"]) for r in c.execute("SELECT name, json_extract(meta, '$.upstream') AS up, fp FROM vault_meta JOIN vault USING(name) WHERE state='disabled'").fetchall() if disabled(r["name"])]
    return key_matching.connected(set().union(*(key_matching.marks(*x) for x in start)), [x[1:] for x in _known(c)])


def _refusal(c, fp: str) -> str:
    """Why this value may not come into use, or ""."""
    return ENDED if fp in _dead(c) or c.execute("SELECT 1 FROM vault_old WHERE fp=? AND fp<>''", (fp,)).fetchone() else ""


ENDED = "这个值或提供方编号属于已退役、停用、泄露或吊销的密钥。请在提供方生成新的密钥，并核对编号"


def _refuse(c, fp: str, meta: dict, now: tuple[str, str] | None = None) -> None:
    """`now`: number and fingerprint of the entry when it keeps its value, for example to change the list of agents. It stays on the list of open work, so its
    number stays too. An empty fingerprint: nobody knows whether the value is the same."""
    if not (now and now[1] == fp) and (why := _refusal(c, fp)):
        raise SecretError(why)
    dead, given, kept = _dead(c), meta.get("upstream", now[0] if now else ""), key_matching.marks(*now) if now else set()
    number = key_matching.number(given)
    if ({number} - kept) & dead:
        raise SecretError(ENDED)
    if number and number not in kept and (other := next((x[0] for x in _known(c) if key_matching.number(x[1]) == number and x[2] not in ("", fp)), None)):
        # Else revoke-at-provider would end one key and report the other one as revoked. The usual reason: the last command again, with the old --upstream.
        raise SecretError(f"这个提供方编号已属于条目 {other} 的另一个值。每个密钥有自己的编号：核对 --upstream，还不知道时不要写")
    # When only the number is dead, and it stands at another value too, the number was wrong and may be corrected. A label would only hide the entry.
    wrong = now and now[1] and now[1] not in dead and number and number not in dead
    if now and given != now[0] and kept & dead and not wrong:
        raise SecretError("这个条目的密钥已停用、泄露或吊销，不能只改编号。写入新值")


def put(name: str, value: str, allow: list[str], max_age_days: int = 90, tenant: str = "", grace: int = 86400, **meta) -> None:
    """Store or rotate. allow: agents that may lease it. tenant: a key that a customer brought (IAM-20).

    The name is bound to the ciphertext, so boxes cannot be swapped. An old value stays for `grace` seconds for a rollback,
    and stays on the list of open work until somebody confirms that the provider revoked it.
    """
    if not REF.fullmatch(f"vault://{name}") or not value.strip() or not external_vault.is_text(value):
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
        was = json.loads(m["meta"]) if m else {}
        rotated = bool(old and (not m or m["fp"] != fp))
        _refuse(c, fp, meta, (was.get("upstream", ""), fp) if old and old["state"] == "active" and not rotated else None)
        begun = was.pop("retired", "")
        if rotated:
            if not begun:  # else begin_revocation() did it
                _retire(c, name, m["fp"] if m else "", "leaked" if old["state"] == "disabled" else "grace", was.get("upstream", ""), old["box"], now + grace)
            was.pop("upstream", None)  # the new value has another id at the provider
        box = nonce + _aes(tenant).encrypt(nonce, value.encode(), name.encode())
        c.execute("INSERT OR REPLACE INTO vault VALUES(?,?,?,?,?,'active')",
                  (name, box, json.dumps(allow), now if rotated or not old else old["rotated"], max_age_days))
        if old and old["state"] == "disabled":
            stop_reasons.clear("secret", name)  # this is another value; the reasons were about the old one
        c.execute("INSERT OR REPLACE INTO vault_meta VALUES(?,?,?,?,?)",
                  (name, fp, tenant, m["created"] if m else now, json.dumps(was | meta, ensure_ascii=False)))
    emit("secret_rotated" if rotated else "secret_stored", "secrets", name=name, agents=allow, tenant=tenant, user=who,
         number_corrected=bool(not rotated and was.get("upstream") and meta.get("upstream", was["upstream"]) != was["upstream"]))


def _retire(c, name: str, fp: str, state: str, upstream: str, box: bytes = b"", until: float = 0) -> None:
    """The entry gets another value: the old one is open work until it ended at the provider. Call this before the entry changes. Only a good value keeps a way back."""
    if key_matching.marks(upstream, fp) & _dead(c):
        state = "leaked"
    back = state == "grace"
    c.execute("INSERT INTO vault_old VALUES(?,?,?,?,?,?,?,?)", (new_id("OLD"), name, box if back else b"", fp, time.time(), until if back else 0, state, upstream))


def rollback(name: str) -> None:
    """The new value does not work: go back to the last one. A value that leaked or ended, under whatever name, never comes back."""
    who = reviewers.here("恢复旧值")
    with db(SCHEMA) as c:
        dead = _dead(c)
        o = next((x for x in c.execute("SELECT * FROM vault_old WHERE name=? AND state='grace' AND until>? AND length(box)>0 ORDER BY retired DESC", (name, time.time())).fetchall()
                  if not key_matching.marks(x["upstream"], x["fp"]) & dead), None)
        cur = c.execute("SELECT * FROM vault WHERE name=? AND state='active'", (name,)).fetchone()
        if not o or not cur:
            raise SecretError("没有可以恢复的旧值：已过宽限期、已泄露或吊销，或密钥已停用")
        m = c.execute("SELECT * FROM vault_meta WHERE name=?", (name,)).fetchone()
        meta = json.loads(m["meta"])
        _retire(c, name, m["fp"], "failed", meta.get("upstream", ""))
        c.execute("UPDATE vault SET box=? WHERE name=?", (o["box"], name))
        c.execute("UPDATE vault_meta SET fp=?, meta=? WHERE name=?", (o["fp"], json.dumps(meta | {"upstream": o["upstream"]}, ensure_ascii=False), name))
        c.execute("DELETE FROM vault_old WHERE id=?", (o["id"],))
    emit("secret_rolled_back", "secrets", name=name, user=who)


def _doubt(c, upstream: str, fp: str) -> str:
    """Why nobody can say that this number belongs to this value, or "". Then the state at the provider confirms nothing about the value."""
    if others := sorted({x[0] for x in key_matching.contradictions(upstream, fp, _known(c)) if x[2] and fp}):
        return f"登记的提供方编号有矛盾：同一个编号有不同的值，或同一个值有不同的编号（条目 {'、'.join(others)}）"
    if key_matching.number(upstream) and (not fp or upstream.endswith(key_matching.UNSURE) or key_matching.contradictions(upstream, fp, _known(c))):
        return "登记这个提供方编号时没有保存值的指纹，不能确定它属于这个值"
    return ""


def confirm_revoked(old_id: str, by: str = "person") -> None:
    """The old value ended at the provider. Only then is the rotation finished (IAM-10). `by`: a person looked there, or "provider": provider_revocation.py read the state.
    `old_id`: a number from retired(), or the name of a disabled entry that has no new value."""
    who = reviewers.here("确认旧值已吊销")
    with db(SCHEMA) as c:
        r = _revocation(c, old_id)
        if by == "provider" and (why := _doubt(c, r["upstream"], r["fp"])):  # here, so that no caller can forget it
            raise SecretError(why)
    old_id = r["id"] or begin_revocation(old_id, r["upstream"])
    with db(SCHEMA) as c:
        if not c.execute("SELECT 1 FROM vault_old WHERE id=?", (old_id,)).fetchone():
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
    """Entries that still hand out a key that leaked, ended or was disabled under another name. Computed each time: no mark that a change of the entry could lose."""
    with db(SCHEMA) as c:
        dead = _dead(c)
        return [s for s in listing() if s["state"] == "active" and key_matching.marks(s.get("upstream", ""), s["fp"]) & dead]


def shown_number(upstream: str) -> str:
    """The number at the provider, for a list. Somebody may have entered the value there."""
    with db(SCHEMA) as c:
        return "未登记" if not upstream else "不显示：内容像是密钥的值" if _holds_a_value(c, upstream) else upstream


def _holds_a_value(c, *texts: str) -> bool:
    stored, key = {r[0] for r in c.execute("SELECT fp FROM vault_meta UNION SELECT fp FROM vault_old UNION SELECT fp FROM ended_keys")}, derive("vault-fp")
    return any(key_matching.holds_a_value(x, key, stored) for x in texts)


def _same_key(c, upstream: str, fp: str) -> list[tuple[str, str, str]]:
    """Every entry that has or had this key, in use, disabled or replaced, with the number and the fingerprint that it has there."""
    known = _known(c)
    mine = key_matching.connected(key_matching.marks(upstream, fp), [x[1:] for x in known])
    return [x for x in known if (x[2] or key_matching.number(x[1])) in mine]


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
        r["doubt"] = _doubt(c, r["upstream"], r["fp"])
        same = _same_key(c, r["upstream"], r.pop("fp"))
    r["used_by"] = [s["name"] for s in listing() if s["state"] == "active" and (s["name"], s.get("upstream", ""), s["fp"]) in same]
    r["places"] = [p for p in places() if p["name"] in {r["name"], *(x[0] for x in same)}]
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
        # The revocation of its key began or ended before somebody remembered this place: it is open like the places that were known then.
        m = c.execute("SELECT fp, meta FROM vault_meta WHERE name=?", (name,)).fetchone()
        info = json.loads(m["meta"]) if m else {}
        ended = set().union(*(key_matching.marks(*r) for r in c.execute("SELECT upstream, fp FROM ended_keys").fetchall()))
        if m and ("retired" in info or key_matching.marks(info.get("upstream"), m["fp"]) & ended):
            c.execute("INSERT INTO key_place_work VALUES(?,?,?,?,0,?)", (info.get("retired", ""), pid, name, time.time(), m["fp"]))
    emit("key_place_added", "secrets", name=name, place=pid, platform=platform, owner=owner, user=who)
    return pid


def had_another_key(name: str) -> bool:
    """A key of this entry ended or leaked. A place that somebody adds now may still have that one, and nothing here can see it."""
    with db(SCHEMA) as c:
        return bool(c.execute("SELECT 1 FROM ended_keys WHERE name=? UNION SELECT 1 FROM vault_old WHERE name=?", (name, name)).fetchone())


def places(waiting: bool = False) -> list[dict]:
    """`open`: how many revocations this place has not followed yet. `waiting`: only those places."""
    with db(SCHEMA) as c:
        return [r for r in rows(c.execute("SELECT id, name, platform, purpose, owner, (SELECT count(*) FROM key_place_work w WHERE w.place=p.id AND changed=0) AS open FROM key_places p ORDER BY name, added"))
                if r["open"] or not waiting]


def _remember(c, keys: list[tuple[str, str, str]]) -> None:
    for name, upstream, fp in keys:
        number = key_matching.number(upstream)
        number = "" if number and _holds_a_value(c, upstream) else number  # somebody may have entered the value there
        c.execute("INSERT OR IGNORE INTO ended_keys VALUES(?,?,?)", (name, number, fp))


def _open_places(c, old: str) -> None:
    """The key of this old version ends, under whatever name it was stored. From here on ended_keys remembers it: the number and the fingerprint, never the value.
    Every place may still have it. IGNORE and the fingerprint: a place that somebody confirmed for this value stays confirmed."""
    r = c.execute("SELECT name, upstream, fp FROM vault_old WHERE id=?", (old,)).fetchone()
    same = _same_key(c, r["upstream"], r["fp"])
    _remember(c, same)
    for name in {r["name"], *(x[0] for x in same)}:
        c.execute("INSERT OR IGNORE INTO key_place_work SELECT ?, id, name, ?, 0, ? FROM key_places p WHERE name=? "
                  "AND NOT EXISTS (SELECT 1 FROM key_place_work w WHERE w.place=p.id AND w.changed>0 AND w.fp<>'' AND w.fp=?)", (old, time.time(), r["fp"], name, r["fp"]))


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
        dead, known = _dead(c), _known(c)
        for name, upstream, fp in known:
            if name not in names:
                continue
            gone = key_matching.marks(upstream, fp) & dead
            if gone:  # an entry of somebody else with the same leaked key stays on the list without the one that goes
                _remember(c, [x for x in _same_key(c, upstream, fp) if x[0] not in names])
            for x in key_matching.contradictions(upstream, fp, known):  # what shows that its number may be wrong goes too, so the number itself says it
                if x[0] not in names and key_matching.number(x[1]):
                    doubtful = key_matching.unsure(x[1])
                    c.execute("UPDATE vault_meta SET meta=json_set(meta, '$.upstream', ?) WHERE name=? AND json_extract(meta, '$.upstream')=?", (doubtful, x[0], x[1]))
                    c.execute("UPDATE vault_old SET upstream=? WHERE name=? AND upstream=?", (doubtful, x[0], x[1]))
                    if gone and key_matching.number(x[1]) in dead:
                        _remember(c, [(x[0], x[1], "")])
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
    try:
        for again in (True, False):  # another reader may have seen a newer version while this answer was on its way
            value, version, made = external_vault.client().read(x["mount"], x["path"], x["field"])
            why = _seen(x, lid, _fingerprint(value), version, made)
            if not why:
                return value
        raise BackendError(f"Vault 中的值不能使用：{why}")
    except BackendError as e:
        with db(SCHEMA) as c:
            c.execute("UPDATE leases SET state='failed' WHERE id=?", (lid,))
        emit("secret_backend_failed", "secrets", name=x["name"], lease=lid, reason=printable(str(e), 200))
        raise


def _seen(x: dict, lid: str, fp: str, version: int, made: float) -> str:
    """What Vault holds now. Another value is a rotation: the old one becomes open work. Returns why this value may not be used, or ""."""
    name, new = x["name"], False

    def now(c):  # somebody may have disabled or changed the entry in the meantime
        r = c.execute("SELECT m.fp, m.meta, v.rotated, x.* FROM leases l JOIN vault v ON v.name=l.name JOIN vault_meta m ON m.name=l.name JOIN vault_external x ON x.name=l.name "
                      "WHERE l.id=? AND l.state='active' AND v.state='active'", (lid,)).fetchone()
        if not r or any(r[k] != x[k] for k in ("mount", "path", "field")):
            raise SecretError(f"{name} 已停用，或登记刚刚改变")
        return r
    with db(write=False) as c:
        r = now(c)
        if (r["fp"], r["version"]) == (fp, version):
            return ""
    with db(SCHEMA) as c:
        r = now(c)
        if r["fp"] != fp and (r["fp"] or version != r["version"]):
            if why := "它比已经读到的版本旧" if (made, version) < (r["rotated"], r["version"]) else _refusal(c, fp):
                return why
            new = bool(r["fp"])  # without a fingerprint, from an older version of this tool, nobody knows whether it changed: the number stays
        if new:
            meta = json.loads(r["meta"])
            _retire(c, name, r["fp"], "grace", meta.pop("upstream", ""))
            c.execute("UPDATE vault_meta SET meta=? WHERE name=?", (json.dumps(meta, ensure_ascii=False), name))
            c.execute("UPDATE vault SET rotated=? WHERE name=?", (made, name))  # not for a new version with the same value: that is no rotation
        elif not r["fp"] and key_matching.number((meta := json.loads(r["meta"])).get("upstream")):
            c.execute("UPDATE vault_meta SET meta=? WHERE name=?", (json.dumps(meta | {"upstream": key_matching.unsure(meta["upstream"])}, ensure_ascii=False), name))
        c.execute("UPDATE vault_meta SET fp=? WHERE name=?", (fp, name))
        c.execute("UPDATE vault_external SET version=? WHERE name=?", (version, name))
    if new:
        emit("secret_rotated", "secrets", name=name, version=version, external=True)
    return ""


def link_external(name: str, path: str, field: str, allow: list[str], mount: str = "secret", max_age_days: int = 90, tenant: str = "", **meta) -> int:
    """Register a reference, after one successful read. A local entry of this name moves: its encrypted values are erased here. Of the value in Vault only the
    fingerprint is kept: a new version may hold the same key. Returns the version. An entry that was disabled comes back only with another value that was written afterwards."""
    if not REF.fullmatch(f"vault://{name}") or not external_vault.PATH.fullmatch(path) or not external_vault.PATH.fullmatch(mount) or not field or not allow:
        raise SecretError("名称、路径、字段或授权无效")
    if bad := set(meta) - META:
        raise SecretError(f"未知字段：{sorted(bad)}")
    who = reviewers.here("登记外部密钥库中的条目")
    value, version, made = external_vault.client().read(mount, path, field)
    now, fp, place = time.time(), _fingerprint(value), (mount, path, field)
    del value
    with db(SCHEMA) as c:
        old = c.execute("SELECT * FROM vault WHERE name=?", (name,)).fetchone()
        m = c.execute("SELECT * FROM vault_meta WHERE name=?", (name,)).fetchone()
        was = c.execute("SELECT * FROM vault_external WHERE name=?", (name,)).fetchone()
        if m and m["tenant"] != tenant:
            raise SecretError("不能改变密钥所属的客户")
        info, before, off = json.loads(m["meta"]) if m else {}, m["fp"] if m else "", bool(old and old["state"] == "disabled")
        begun, number = info.pop("retired", ""), info.get("upstream", "")
        if was and not before and (was["mount"], was["path"], was["field"], was["version"], old["rotated"]) == (*place, version, made):
            before = fp  # an entry from before fingerprints were kept, and the version that it was registered with
        if off and (before == fp or was and made <= was["stopped"]):
            raise SecretError("条目已停用。先在提供方吊销，把新值写入 Vault，再登记")
        same = bool(old and before == fp)
        if was and not before:  # nobody knows whether the value changed. Two different numbers at the provider show it, a new version does not
            if begun:
                number = c.execute("SELECT max(upstream) FROM (SELECT upstream FROM vault_old WHERE id=? UNION SELECT upstream FROM ended_keys WHERE name=?)", (begun, name)).fetchone()[0] or ""
            a, b = key_matching.number(number), key_matching.number(meta.get("upstream", ""))
            same = not (a and b and a != b)
            if off and same:
                raise SecretError("条目已停用，登记时没有保存值的指纹，无法确认 Vault 中是另一个值。用 --upstream 写新密钥的提供方编号；原来没有登记编号时，换一个路径和条目名称")
        if c.execute("SELECT 1 FROM vault_external x JOIN vault v USING(name) JOIN vault_meta m USING(name) WHERE v.state='disabled' AND m.fp='' AND x.name<>? AND (x.mount, x.path, x.field)=(?,?,?)",
                     (name, *place)).fetchone():
            raise SecretError("这个位置属于另一个已停用的条目，无法确认其中是另一个值。换一个路径，写入新的密钥")
        _refuse(c, fp, meta, (number, before) if same else None)
        known_number = key_matching.number(number)
        if same and known_number and (not m["fp"] or number.endswith(key_matching.UNSURE)) and key_matching.number(meta.get("upstream", number)) == known_number:
            meta["upstream"] = key_matching.unsure(number)  # the same command again does not tell whether the number is the one of this value
        if old and not was:
            c.execute("UPDATE vault_old SET box=x'', state=CASE state WHEN 'grace' THEN 'moved' ELSE state END WHERE name=?", (name,))
        if old and not same:
            if not begun:
                _retire(c, name, before, "leaked" if off else "grace" if was else "moved", number)
            info.pop("upstream", None)
        if off:
            stop_reasons.clear("secret", name)  # this is another value; the reasons were about the old one
        c.execute("INSERT OR REPLACE INTO vault VALUES(?,x'',?,?,?,'active')", (name, json.dumps(allow), min(old["rotated"], made) if same else made, max_age_days))
        c.execute("INSERT OR REPLACE INTO vault_meta VALUES(?,?,?,?,?)", (name, fp, tenant, m["created"] if m else now, json.dumps(info | meta, ensure_ascii=False)))
        c.execute("INSERT OR REPLACE INTO vault_external VALUES(?,?,?,?,?,0)", (name, mount, path, field, version))
    emit("secret_linked", "secrets", name=name, agents=allow, tenant=tenant, path=f"{mount}/{path}#{field}", version=version, user=who)
    return version


def look_external(entry: dict) -> tuple[int, str]:
    """For check-external: the version in Vault and what is wrong with the value, or "". Changes nothing."""
    value, version, _ = external_vault.client().read(entry["mount"], entry["path"], entry["field"])
    fp = _fingerprint(value)
    with db(SCHEMA) as c:
        m = c.execute("SELECT fp, meta FROM vault_meta WHERE name=?", (entry["name"],)).fetchone()
        if m["fp"] != fp:
            return version, _refusal(c, fp)
        return version, ENDED if key_matching.marks(json.loads(m["meta"]).get("upstream", ""), fp) & _dead(c) else ""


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
        if not (r := c.execute("SELECT meta, fp FROM vault LEFT JOIN vault_meta USING(name) WHERE vault.name=?", (name,)).fetchone()):
            raise SecretError("密钥不存在")
        left = stop_reasons.lift("secret", name, case)
        # Another entry with the same key holds this one back while it has a reason of its own; a reason of the same case is lifted in the same step.
        # Without a reason it does not count: else two entries after one false alarm would wait for each other.
        others = lambda n: n != name and any(x != case for x in stop_reasons.reasons("secret", n))
        mine = key_matching.marks(json.loads(r["meta"] or "{}").get("upstream", ""), r["fp"])
        if "retired" in json.loads(r["meta"] or "{}") or mine & _dead(c, lambda n: False):
            left = [*left, "这个密钥已泄露，或已经开始在提供方吊销，只能写入新值"]
        elif mine & _dead(c, others):
            left = [*left, "同一个密钥在别的条目中也已停用。先解除那里的停用"]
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

"""K11 secrets: an encrypted vault with leases, a broker that injects at call time, and a scanner for every AI carrier."""
from __future__ import annotations

import getpass
import json
import math
import os
import re
import secrets
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .guard import SECRETS
from .keys import derive
from .models import Finding, Severity
from .store import db, emit, new_id, rows, sha

SCHEMA = """CREATE TABLE IF NOT EXISTS vault(name TEXT PRIMARY KEY, box BLOB, allow TEXT, rotated REAL, max_age_days INTEGER, state TEXT);
CREATE TABLE IF NOT EXISTS leases(id TEXT PRIMARY KEY, name TEXT, agent TEXT, until REAL, state TEXT);"""
REF = re.compile(r"vault://([A-Za-z0-9_./-]+)")


class SecretError(ValueError):
    pass


# ---------- vault ----------

def put(name: str, value: str, allow: list[str], max_age_days: int = 90) -> None:
    """allow: agents that may lease it. The name is bound to the ciphertext, so boxes cannot be swapped."""
    if not REF.fullmatch(f"vault://{name}") or not value:
        raise SecretError("名称或值无效")
    nonce = secrets.token_bytes(12)
    box = nonce + AESGCM(derive("vault")).encrypt(nonce, value.encode(), name.encode())
    with db(SCHEMA) as c:
        c.execute("INSERT OR REPLACE INTO vault VALUES(?,?,?,?,?,'active')", (name, box, json.dumps(allow), time.time(), max_age_days))
    emit("secret_stored", "secrets", name=name, agents=allow)


def lease(name: str, agent: str, ttl: int = 300) -> tuple[str, str]:
    """Return (lease id, value). For the broker and the gateway, never for a model."""
    with db(SCHEMA) as c:
        r = c.execute("SELECT * FROM vault WHERE name=? AND state='active'", (name,)).fetchone()
        ok = r and agent in json.loads(r["allow"])
        lid = new_id("LS")
        if ok:
            c.execute("INSERT INTO leases VALUES(?,?,?,?,'active')", (lid, name, agent, time.time() + min(ttl, 3600)))
    emit("secret_lease", "secrets", name=name, agent=agent, ok=bool(ok), lease=lid if ok else "")
    if not ok:
        raise SecretError(f"{agent} 无权使用 {name}，或密钥已停用")
    try:
        return lid, AESGCM(derive("vault")).decrypt(r["box"][:12], r["box"][12:], name.encode()).decode()
    except InvalidTag as e:
        raise SecretError("密钥库损坏，或主密钥不匹配") from e


def resolve(value, agent: str):
    """Replace vault:// references in a configuration at the moment of use (IAM-09)."""
    if isinstance(value, str):
        return REF.sub(lambda m: lease(m[1], agent)[1], value)
    if isinstance(value, dict):
        return {k: resolve(v, agent) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve(v, agent) for v in value]
    return value


def disable(name: str, reason: str) -> list[str]:
    """Revoke first, investigate later (IAM-15). Returns the agents that held a lease in the last 24 hours."""
    with db(SCHEMA) as c:
        if not c.execute("UPDATE vault SET state='disabled' WHERE name=?", (name,)).rowcount:
            raise SecretError("密钥不存在")
        c.execute("UPDATE leases SET state='revoked' WHERE name=?", (name,))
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
        return [{**r, "allow": json.loads(r["allow"])} for r in rows(c.execute("SELECT name, allow, rotated, max_age_days, state FROM vault ORDER BY name"))]


def overdue() -> list[dict]:
    with db(SCHEMA) as c:
        return [r for r in rows(c.execute("SELECT name, rotated, max_age_days FROM vault WHERE state='active'"))
                if r["rotated"] < time.time() - r["max_age_days"] * 86400]


# ---------- scanner ----------

_ASSIGN = re.compile(r"(?i)(?:secret|token|key|passw(?:or)?d|credential|auth)[\w.-]{0,20}[\"']?\s*[:=]\s*[\"']([A-Za-z0-9+/_=.-]{20,120})[\"']")
_SKIP = {".git", "node_modules", ".venv", "__pycache__", "dist", "build"}
_PLACEHOLDER = re.compile(r"(?i)example|placeholder|dummy|changeme|your[_-]|xxxx|\.\.\.|<|\$\{|vault://|0000000")
IGNORE = re.compile(r"adss:allow-secret")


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
        if (value, n) in seen or IGNORE.search(line) or _PLACEHOLDER.search(value):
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


def scan_tree(root: Path) -> list[tuple[Finding, str]]:
    out = []
    files = [root] if root.is_file() else (Path(d) / f for d, dirs, fs in os.walk(root) if not dirs.__setitem__(slice(None), [x for x in dirs if x not in _SKIP]) for f in fs)
    for p in files:
        try:
            if p.is_symlink() or p.stat().st_size > 2_000_000:
                continue
            data = p.read_bytes()
        except OSError:
            continue
        if b"\0" not in data[:4096]:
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
    p = sub.add_parser("secrets", help="K11 密钥库与密钥扫描")
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("put")
    x.add_argument("name")
    x.add_argument("--agent", action="append", required=True)
    x = s.add_parser("disable")
    x.add_argument("name")
    x.add_argument("--reason", required=True)
    s.add_parser("overdue")
    x = s.add_parser("scan")
    x.add_argument("path", type=Path)
    x.add_argument("--history", action="store_true", help="同时扫描 Git 历史")
    x.add_argument("--baseline", type=Path, help="已处理发现的指纹文件")
    x.add_argument("--write-baseline", action="store_true")

    def run(a) -> int:
        if a.action == "put":
            put(a.name, getpass.getpass("密钥的值：") if sys.stdin.isatty() else sys.stdin.read().strip(), a.agent)
        elif a.action == "disable":
            print("已停用。24 小时内使用过它的 Agent：", "、".join(disable(a.name, a.reason)) or "无")
        elif a.action == "overdue":
            for r in overdue():
                print(f"{r['name']}  {(time.time() - r['rotated']) / 86400:.0f} 天未轮换")
        else:
            found = scan_tree(a.path) + (scan_history(a.path) if a.history else [])
            known = set(json.loads(a.baseline.read_text())) if a.baseline and a.baseline.exists() else set()
            if a.write_baseline and a.baseline:
                a.baseline.write_text(json.dumps(sorted(known | {fp for _, fp in found}), indent=1))
                print(f"基线已写入 {len(found)} 条")
                return 0
            new = [(f, fp) for f, fp in found if fp not in known]
            for f, fp in new:
                print(f"[{f.severity.name}] {f.rule}  {f.file}:{f.line}  {f.evidence}  指纹 {fp}")
            print(f"发现 {len(new)} 处" + (f"，基线忽略 {len(found) - len(new)} 处" if known else ""))
            emit("secret_scan", "secrets", found=len(new), history=a.history)
            return 2 if new else 0
        return 0
    p.set_defaults(fn=run)

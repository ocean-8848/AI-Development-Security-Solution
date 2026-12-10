"""K04 internal registry and Skill market: submit, scan, trial, review, sign, install by hash, revoke, rescan.

A package is a zip with fixed timestamps, so the same content always gives the same hash. The manifest is signed with the key of the registry.
"""
from __future__ import annotations

import base64
import io
import json
import re
import shutil
import tempfile
import time
import zipfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from . import keys, people
from .install import SKILL_DIRS, lock_load, lock_put
from .models import Severity, Verdict, home
from .packages import _safe
from .scan import scan_path, tree_digest
from .store import canonical, db, emit, now_iso, rows, sha
from .textrules import near

SCHEMA = """CREATE TABLE IF NOT EXISTS reg(name TEXT, version TEXT, publisher TEXT, digest TEXT, tree TEXT, state TEXT, submitted REAL, reviewer TEXT, report TEXT, manifest TEXT, sig TEXT, reason TEXT,
 PRIMARY KEY(name, version));
CREATE TABLE IF NOT EXISTS reg_owners(name TEXT PRIMARY KEY, owner TEXT);
CREATE TABLE IF NOT EXISTS reg_installs(name TEXT, version TEXT, device TEXT, path TEXT, at REAL, PRIMARY KEY(name, device, path));"""
MAX_BYTES = 20_000_000
COOLDOWN = {"internal": 0, "external": 7 * 86400}   # external code waits: most malicious releases are found in the first days


class RegistryError(ValueError):
    pass


def pack(src: Path) -> bytes:
    """Deterministic zip. Symbolic links are refused, not followed."""
    buf, total = io.BytesIO(), 0
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(src.rglob("*")):
            if p.is_symlink():
                raise RegistryError(f"不允许符号链接：{p.relative_to(src)}")
            if p.is_dir() or ".git" in p.relative_to(src).parts:
                continue
            total += p.stat().st_size
            if total > MAX_BYTES:
                raise RegistryError("组件超过 20 MB")
            i = zipfile.ZipInfo(p.relative_to(src).as_posix(), (2020, 1, 1, 0, 0, 0))
            i.external_attr = (0o755 if p.stat().st_mode & 0o100 else 0o644) << 16
            z.writestr(i, p.read_bytes(), zipfile.ZIP_DEFLATED)
    return buf.getvalue()


def unpack(data: bytes, dest: Path) -> None:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        if sum(i.file_size for i in z.infolist()) > MAX_BYTES or not all(_safe(i.filename) for i in z.infolist()):
            raise RegistryError("包结构异常")
        z.extractall(dest)
        for i in z.infolist():
            if i.external_attr >> 16 & 0o100:
                (dest / i.filename).chmod(0o755)


def _blob(digest: str) -> Path:
    p = home() / "registry"
    p.mkdir(exist_ok=True, mode=0o700)
    return p / f"{digest}.zip"


def _files(data: bytes) -> dict[str, str]:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        return {i.filename: sha(z.read(i)) for i in z.infolist()}


def changes(c, name: str, data: bytes, head: dict, tools) -> dict | None:
    """What an update changes against the last published version: code, tool description and declared permissions (SCM-12)."""
    old = [r for r in rows(c.execute("SELECT * FROM reg WHERE name=? AND state IN ('published', 'revoked')", (name,)))]
    if not old:
        return None
    o = max(old, key=lambda r: tuple(map(int, r["version"].split("."))))
    blob = _blob(o["digest"]).read_bytes()
    a, b = _files(blob), _files(data)
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        oh = front_matter(z.read("SKILL.md").decode("utf-8", "replace")) if "SKILL.md" in a else {}
    ot = json.loads(o["report"]).get("allowed_tools", "")
    split = lambda t: {x.strip() for x in (t if isinstance(t, list) else str(t).split(",")) if x.strip()}
    return {"from": o["version"], "added": sorted(b.keys() - a.keys()), "removed": sorted(a.keys() - b.keys()),
            "changed": sorted(k for k in a.keys() & b.keys() if a[k] != b[k]),
            "description": [oh.get("description"), head.get("description")] if oh.get("description") != head.get("description") else None,
            "new_tools": sorted(split(tools) - split(ot))}


def front_matter(text: str) -> dict:
    import yaml
    m = re.match(r"\A---\n([\s\S]*?)\n---", text)
    d = yaml.safe_load(m[1]) if m else None
    return d if isinstance(d, dict) else {}


def submit(src: Path, version: str, publisher: str, origin: str = "internal", llm: str = "on", dynamic: bool = True) -> dict:
    """Scan and keep the exact bytes that were scanned. REJECT ends here; everything else waits for a person."""
    people.get(publisher)
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise RegistryError("版本号使用 x.y.z")
    if origin not in COOLDOWN:
        raise RegistryError("origin 是 internal 或 external")
    head = front_matter((src / "SKILL.md").read_text("utf-8", "replace")) if (src / "SKILL.md").is_file() else {}
    name = str(head.get("name", ""))
    if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name) or len(name) > 64 or not head.get("description"):
        raise RegistryError("SKILL.md 需要有效的 name（小写字母、数字和连字符）和 description")
    data = pack(src)
    digest = sha(data)
    with tempfile.TemporaryDirectory() as d:
        unpack(data, Path(d))
        report = scan_path(Path(d), "skill", llm)
        ran = 0
        if dynamic:
            from . import sandbox
            try:
                found, ran = sandbox.probe(Path(d))
                report.findings += found
            except sandbox.SandboxError as e:
                report.gaps.append(f"没有做动态测试：{e}")
        tree = tree_digest(Path(d))
    state = "rejected" if report.verdict == Verdict.REJECT else "review"
    tools = head.get("allowed-tools") or head.get("allowed_tools") or ""
    info = {"verdict": report.verdict.name, "findings": [f.to_dict() for f in report.findings], "gaps": report.gaps, "llm": report.llm,
            "scripts_run": ran, "allowed_tools": tools, "origin": origin}
    with db(SCHEMA) as c:
        if diff := changes(c, name, data, head, tools):
            info["diff"] = diff
            if diff["new_tools"]:
                info["gaps"].append(f"权限声明比 {diff['from']} 多了：{'、'.join(diff['new_tools'])}，评审时逐项确认")
            if diff["description"]:
                info["gaps"].append(f"描述与 {diff['from']} 不同，评审时检查是否含指令")
        owner = c.execute("SELECT owner FROM reg_owners WHERE name=?", (name,)).fetchone()
        if owner and owner[0] != publisher:
            raise RegistryError(f"名称 {name} 属于 {owner[0]}")
        old = [r[0] for r in c.execute("SELECT name FROM reg_owners WHERE name<>?", (name,))]
        if similar := [o for o in old if near(o, name)]:
            raise RegistryError(f"名称与已有组件过于相似：{similar[0]}")
        if c.execute("SELECT 1 FROM reg WHERE name=? AND version=? AND state<>'rejected'", (name, version)).fetchone():
            raise RegistryError("这个版本已经存在。版本不能覆盖，请提高版本号")
        c.execute("INSERT OR IGNORE INTO reg_owners VALUES(?,?)", (name, publisher))
        c.execute("INSERT OR REPLACE INTO reg VALUES(?,?,?,?,?,?,?,NULL,?,NULL,NULL,NULL)",
                  (name, version, publisher, digest, tree, state, time.time(), json.dumps(info, ensure_ascii=False)))
    _blob(digest).write_bytes(data)
    emit("registry_submit", "registry", name=name, version=version, user=publisher, digest=digest, verdict=info["verdict"], state=state)
    return {"name": name, "version": version, "digest": digest, "state": state, **info}


def _get(c, name: str, version: str | None = None) -> dict:
    q = "SELECT * FROM reg WHERE name=?" + (" AND version=?" if version else " AND state='published'")
    rs = rows(c.execute(q, (name, version) if version else (name,)))
    if not rs:
        raise RegistryError(f"没有这个组件或版本：{name} {version or ''}")
    return max(rs, key=lambda r: tuple(map(int, r["version"].split("."))))


def publish(name: str, version: str, reviewer: str) -> dict:
    """Review by a second person, then sign. The caller has authenticated the reviewer."""
    who = people.get(reviewer)
    with db(SCHEMA) as c:
        r = _get(c, name, version)
        if r["state"] != "review":
            raise RegistryError(f"状态是 {r['state']}，不能发布")
        if who["role"] not in ("security", "reviewer", "admin"):
            raise RegistryError("只有安全或评审人员可以发布")
        if reviewer == r["publisher"]:
            raise RegistryError("发布者不能评审自己的组件（SCM-03）")
        info = json.loads(r["report"])
        wait = r["submitted"] + COOLDOWN[info["origin"]] - time.time()
        if wait > 0:
            raise RegistryError(f"外部组件还在冷静期，剩余 {wait / 86400:.1f} 天")
        if sha(_blob(r["digest"]).read_bytes()) != r["digest"]:
            raise RegistryError("存储的内容与登记的哈希不同")
        m = canonical({"name": name, "version": version, "sha256": r["digest"], "tree": r["tree"], "publisher": r["publisher"], "reviewer": reviewer,
                       "at": now_iso(), "allowed_tools": info["allowed_tools"]})
        sig = base64.b64encode(keys.signing_key().sign(m.encode())).decode()
        c.execute("UPDATE reg SET state='published', reviewer=?, manifest=?, sig=? WHERE name=? AND version=?", (reviewer, m, sig, name, version))
    people.record_approval("component", f"{name}@{version}", reviewer, "registry", name=name, digest=r["digest"], diff=info.get("diff"))
    return json.loads(m)


def verify(manifest: str, sig: str, data: bytes) -> dict:
    """What a client does before it unpacks anything."""
    try:
        keys.public_key().verify(base64.b64decode(sig), manifest.encode())
    except (InvalidSignature, ValueError) as e:
        raise RegistryError("签名无效") from e
    m = json.loads(manifest)
    if sha(data) != m["sha256"]:
        raise RegistryError("内容与签名的哈希不同")
    return m


def install(name: str, version: str | None, client: str, base: Path, device: str = "local") -> Path:
    with db(SCHEMA) as c:
        r = _get(c, name, version)
    if r["state"] != "published":
        raise RegistryError(f"状态是 {r['state']}，不能安装")
    data = _blob(r["digest"]).read_bytes()
    m = verify(r["manifest"], r["sig"], data)
    dest = base / SKILL_DIRS[client] / name
    if dest.exists() and f"skill:{dest}" not in lock_load():
        raise RegistryError(f"目标已存在且不是由 adss 安装：{dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(dir=dest.parent, prefix=f".{name}-"))
    unpack(data, tmp)
    if tree_digest(tmp) != m["tree"]:
        shutil.rmtree(tmp)
        raise RegistryError("解包后的内容与登记不同")
    if dest.exists():
        shutil.rmtree(dest)
    tmp.replace(dest)
    dest.chmod(0o755)
    lock_put(f"skill:{dest}", {"digest": m["tree"], "source": f"registry:{name}@{r['version']}", "commit": r["digest"], "by": "registry", "verdict": "PASS",
                               "files": {str(p.relative_to(dest)): sha(p.read_bytes()) for p in sorted(dest.rglob("*")) if p.is_file()}})
    with db(SCHEMA) as c:
        c.execute("INSERT OR REPLACE INTO reg_installs VALUES(?,?,?,?,?)", (name, r["version"], device, str(dest), time.time()))
    emit("registry_install", "registry", name=name, version=r["version"], device=device)
    return dest


def revoke(name: str, version: str | None, reason: str) -> list[dict]:
    """Returns the installs to remove. `sync` on each device does the removal."""
    with db(SCHEMA) as c:
        c.execute("UPDATE reg SET state='revoked', reason=? WHERE name=? AND state IN ('published','review')" + (" AND version=?" if version else ""),
                  (reason, name, version) if version else (reason, name))
        hit = rows(c.execute("SELECT * FROM reg_installs WHERE name=?" + (" AND version=?" if version else ""), (name, version) if version else (name,)))
    emit("registry_revoke", "registry", name=name, version=version or "*", reason=reason, installs=len(hit))
    return hit


def sync(device: str = "local") -> list[str]:
    """Move revoked components out of the agent's reach. They go to quarantine for the investigation, not to the bin."""
    with db(SCHEMA) as c:
        bad = rows(c.execute("SELECT i.* FROM reg_installs i JOIN reg r ON r.name=i.name AND r.version=i.version WHERE r.state='revoked' AND i.device=?", (device,)))
    out = []
    for i in bad:
        p = Path(i["path"])
        if p.is_dir() and f"skill:{p}" in lock_load():
            q = home() / "quarantine" / f"{i['name']}-{i['version']}-{int(time.time() * 1000)}"
            q.parent.mkdir(exist_ok=True, mode=0o700)
            shutil.move(p, q)
            out.append(str(p))
        with db(SCHEMA) as c:
            c.execute("DELETE FROM reg_installs WHERE name=? AND device=? AND path=?", (i["name"], device, i["path"]))
        emit("registry_removed", "registry", name=i["name"], version=i["version"], device=device)
    return out


def rescan(llm: str = "off") -> list[dict]:
    """New rules find old problems. A component that is now rejected is revoked at once."""
    with db(SCHEMA) as c:
        live = rows(c.execute("SELECT * FROM reg WHERE state='published'"))
    out = []
    for r in live:
        with tempfile.TemporaryDirectory() as d:
            unpack(_blob(r["digest"]).read_bytes(), Path(d))
            rep = scan_path(Path(d), "skill", llm, use_cache=False)
        if any(f.severity >= Severity.HIGH for f in rep.findings):
            revoke(r["name"], r["version"], "重新扫描未通过：" + "、".join(sorted({f.rule for f in rep.findings})))
            out.append({"name": r["name"], "version": r["version"], "rules": sorted({f.rule for f in rep.findings})})
    return out


def listing() -> list[dict]:
    with db(SCHEMA) as c:
        return [{**r, "report": json.loads(r["report"])} for r in rows(c.execute("SELECT * FROM reg ORDER BY name, submitted"))]


def bom() -> dict:
    """CycloneDX 1.6: published components, approved models and their hashes."""
    from . import assets
    comp = [{"type": "library", "bom-ref": f"skill:{r['name']}@{r['version']}", "name": r["name"], "version": r["version"],
             "publisher": r["publisher"], "hashes": [{"alg": "SHA-256", "content": r["digest"]}],
             "properties": [{"name": "adss:kind", "value": "skill"},
                            {"name": "adss:reviewer", "value": r["reviewer"]}]} for r in listing() if r["state"] == "published"]
    comp += [{"type": "machine-learning-model", "bom-ref": a["id"], "name": a["name"], "version": str(a["card"].get("version", "")),
              "properties": [{"name": "adss:level", "value": a["level"]}]}
             for a in assets.listing() if a["type"] == "model" and assets.approved(a["id"])]
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"timestamp": now_iso()}, "components": comp}


def register(sub) -> None:
    p = sub.add_parser("registry", help="K04 内部组件仓库（Skill 市场）")
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("submit")
    x.add_argument("path", type=Path)
    x.add_argument("--version", required=True)
    x.add_argument("--by", required=True)
    x.add_argument("--origin", choices=list(COOLDOWN), default="internal")
    x.add_argument("--llm", choices=["on", "off"], default="on")
    x = s.add_parser("publish", help="由第二个人评审并签名")
    x.add_argument("name"), x.add_argument("version"), x.add_argument("--by", required=True)
    x = s.add_parser("install")
    x.add_argument("name"), x.add_argument("--version"), x.add_argument("--client", choices=list(SKILL_DIRS), default="claude")
    x.add_argument("--scope", choices=["user", "project"], default="project")
    x = s.add_parser("revoke")
    x.add_argument("name"), x.add_argument("--version"), x.add_argument("--reason", required=True)
    for n in ("sync", "rescan", "list", "bom"):
        s.add_parser(n)

    def run(a) -> int:
        if a.action == "submit":
            r = submit(a.path, a.version, a.by, a.origin, a.llm)
            print(f"{r['name']} {r['version']}  扫描 {r['verdict']}  状态 {r['state']}  运行了 {r['scripts_run']} 个脚本")
            for f in r["findings"]:
                print(f"   [{f['severity']}] {f['rule']} {f['title']}  {f['file']}:{f['line']}")
            return 2 if r["state"] == "rejected" else 0
        if a.action == "publish":
            people.login(a.by)
            print(json.dumps(publish(a.name, a.version, a.by), ensure_ascii=False))
        elif a.action == "install":
            print("已安装：", install(a.name, a.version, a.client, Path.home() if a.scope == "user" else Path.cwd()))
        elif a.action == "revoke":
            print(f"已撤销。需要清理的安装：{len(revoke(a.name, a.version, a.reason))}")
        elif a.action == "sync":
            print("\n".join(sync()) or "没有需要移除的组件")
        elif a.action == "rescan":
            bad = rescan()
            print(json.dumps(bad, ensure_ascii=False) if bad else "全部通过")
            return 2 if bad else 0
        elif a.action == "bom":
            print(json.dumps(bom(), ensure_ascii=False, indent=2))
        else:
            for r in listing():
                print(f"{r['name']:<24}{r['version']:<9}{r['state']:<10}{r['report']['verdict']:<8}{r['publisher']} → {r['reviewer'] or '-'}")
        return 0
    p.set_defaults(fn=run)

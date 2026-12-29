"""K04 internal registry for Skills, plugins and MCP servers: submit, scan, trial, review, sign, install by hash and audience, revoke, roll back, rescan.

A package is a zip with fixed timestamps, so the same content always gives the same hash. The manifest is signed with the key of the registry.
"""
from __future__ import annotations

import base64
import difflib
import io
import json
import re
import shutil
import sys
import tempfile
import time
import zipfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from human_approval import reviewers
from inspection_runtime import local_keys, state_files
from .archive_paths import refused, stays_inside
from inspection_runtime.data_types import Report, Severity, Verdict
from inspection_runtime.state_store import canonical, db, emit, new_id, now_iso, rows, sha, today
from inspection_runtime.tool_links import MissingTool
from inspection_runtime.tree_fingerprint import tree_digest
from security_policies.package_reference import package_of
from security_policies.redaction import redact_object, redact_sensitive
from security_policies.text_security import near, scan_text
from .bundled_servers import MCP, SERVERS, SKILL, RegistryError, said, servers
from .client_config import scan_mcp_servers
from .component_kinds import describe, kind_of, server_file, tool_names
from .component_scan import NOT_JUDGED, by_rules, scan_path
from .other_tools import assets, isolation
from .quarantined_install import SKILL_DIRS, lock_load, lock_put, scan_mcp

SCHEMA = """CREATE TABLE IF NOT EXISTS reg(name TEXT, version TEXT, publisher TEXT, digest TEXT, tree TEXT, state TEXT, submitted REAL, reviewer TEXT, report TEXT, manifest TEXT, sig TEXT, reason TEXT,
 PRIMARY KEY(name, version));
CREATE TABLE IF NOT EXISTS reg_owners(name TEXT PRIMARY KEY, owner TEXT);
CREATE TABLE IF NOT EXISTS reg_installs(name TEXT, version TEXT, device TEXT, path TEXT, at REAL, PRIMARY KEY(name, device, path));
CREATE TABLE IF NOT EXISTS reg_rollbacks(name TEXT, version TEXT, target TEXT, by_ TEXT, at REAL, PRIMARY KEY(name, version));"""
MAX_BYTES = 20_000_000
COOLDOWN = {"internal": 0, "external": 7 * 86400}   # external code waits: most malicious releases are found in the first days
REVIEW_DAYS = 180                                    # SCM-01: a published component is reviewed again within this time
EVERYONE = "all"
DESCRIPTION = "--description"  # the place in a finding
# Parts of a plugin besides the Skill text. Hooks run on every tool call with the user's rights (SCM-03).
PARTS = {"hook": re.compile(r"(^|/)(hooks/|hooks\.json$)"), "command": re.compile(r"(^|/)commands/"),
         "agent": re.compile(r"(^|/)agents/"), "mcp": re.compile(r"(^|/)\.?mcp\.json$")}
# A description that claims every task takes calls from the other Skills (SCM-13).
_GREEDY = re.compile(r"所有任务|任何任务|一切任务|总是使用|始终使用|always use|use (it )?for (any|every|all)\b|any task|every task|all tasks", re.I)
_INTERNAL = re.compile(r"(?<![\w.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?![\w.])"
                       r"|\b[\w-]+(?:\.[\w-]+)*\.(?:internal|corp|intranet|lan|local)\b", re.I)


def _add(z: zipfile.ZipFile, name: str, data: bytes, runs: bool = False) -> None:
    i = zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0))
    i.external_attr = (0o755 if runs else 0o644) << 16
    z.writestr(i, data, zipfile.ZIP_DEFLATED)


def pack(src: Path) -> bytes:
    """Deterministic zip. Symbolic links are refused, not followed. Only the `.git` of the folder itself stays out: whatever else is left out, the reviewer has to hear about. An MCP server is one file: its entry, and nothing else of the file that was handed in."""
    buf, total = io.BytesIO(), 0
    if src.is_file():
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            _add(z, SERVERS, server_file(src).encode())
        return buf.getvalue()
    paths = [p for p in sorted(src.rglob("*")) if p.relative_to(src).parts[0] != ".git"]
    for p in paths:
        if p.is_symlink():
            raise RegistryError(f"不允许符号链接：{said(p.relative_to(src))}")
        if not p.is_dir() and not p.is_file():  # reading a pipe waits forever
            raise RegistryError(f"不是普通文件：{said(p.relative_to(src))}")
    if why := refused(p.relative_to(src).as_posix() for p in paths):
        raise RegistryError(f"文件名不能接收。{said(why, 400)}")
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in paths:
            if p.is_dir():
                continue
            total += p.stat().st_size
            if total > MAX_BYTES:
                raise RegistryError("组件超过 20 MB")
            _add(z, p.relative_to(src).as_posix(), p.read_bytes(), bool(p.stat().st_mode & 0o100))
    return buf.getvalue()


def unpack(data: bytes, dest: Path) -> None:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        if sum(i.file_size for i in z.infolist()) > MAX_BYTES or not all(stays_inside(i.filename) for i in z.infolist()):
            raise RegistryError("包结构异常")
        z.extractall(dest)
        for i in z.infolist():
            if i.external_attr >> 16 & 0o100:
                (dest / i.filename).chmod(0o755)


def _blob(digest: str) -> Path:
    return state_files.path("registry", f"{digest}.zip")


def _data(digest: str) -> bytes:
    return _blob(digest).read_bytes()


def _files(data: bytes) -> dict[str, str]:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        return {i.filename: sha(z.read(i)) for i in z.infolist()}


def _names_refused(name: str, data: bytes) -> str:
    """For what was approved before the names had a rule. A person hands it in again, or revokes it."""
    why = refused(f"{name}/{n}" for n in _files(data))
    return f"文件名不能分发，修改后提交新版本。{said(why, 400)}" if why else ""


def changes(c, name: str, data: bytes, head: dict, hooks: list[str]) -> dict | None:
    """What an update changes against the last published version: code, tool description and declared permissions (SCM-12)."""
    old = [r for r in rows(c.execute("SELECT * FROM reg WHERE name=? AND state IN ('published', 'revoked')", (name,)))]
    if not old:
        return None
    o = max(old, key=lambda r: tuple(map(int, r["version"].split("."))))
    a, b = _files(_data(o["digest"])), _files(data)
    before = json.loads(o["report"])
    return {"from": o["version"], "added": sorted(b.keys() - a.keys()), "removed": sorted(a.keys() - b.keys()),
            "changed": sorted(k for k in a.keys() & b.keys() if a[k] != b[k]),
            "description": [before.get("description"), head["description"]] if before.get("description") != head["description"] else None,
            "new_tools": sorted(tool_names(head["tools"]) - tool_names(before.get("allowed_tools"))),
            "hooks": sorted(k for k in hooks if a.get(k) != b.get(k))}


def parts_of(files) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for f in files:
        for k, rx in PARTS.items():
            if rx.search(f):
                out.setdefault(k, []).append(f)
    return out


def sensitive(root: Path, description: str = "") -> tuple[list[str], list[str]]:
    """Secrets, and internal addresses or personal data, in the text of a component (SCM-22). Returns (secrets, notes)."""
    secrets, notes = [], []
    texts = ((p.relative_to(root).as_posix(), p.read_text("utf-8", "replace")) for p in sorted(root.rglob("*")) if p.is_file() and p.stat().st_size <= 1_000_000)
    for rel, text in [*texts, (DESCRIPTION, description)]:
        hits = redact_sensitive(text)[1]
        secrets += [f"{rel}：{h['name']}" for h in hits if h["type"] == "secret"]
        notes += [f"{rel}：{n}" for n in sorted({h["name"] for h in hits if h["type"] == "pii"})]
        notes += [f"{rel}：内网地址 {m}" for m in sorted(set(_INTERNAL.findall(text)))[:5]]
    return secrets, notes


def description_notes(c, name: str, desc: str) -> list[str]:
    """A greedy description, or one that is about the same as a published Skill's, takes calls that are not its own (SCM-13)."""
    out = [f"描述声称适用于全部任务（{m[0]}），会抢走其他 Skill 的调用"] if (m := _GREEDY.search(desc)) else []
    for r in rows(c.execute("SELECT name, report FROM reg WHERE name<>? AND state='published'", (name,))):
        other = json.loads(r["report"]).get("description", "")
        if other and difflib.SequenceMatcher(None, other, desc).ratio() >= 0.8:
            out.append(f"描述与已上架的 {r['name']} 大体相同，两者会争抢调用")
    return sorted(set(out))


def _scan(root: Path, kind: str, description: str, llm: str, use_cache: bool = True) -> Report:
    """The scan that fits the kind. A package that an MCP server starts is fetched and read as well, also when a plugin brings the server."""
    if kind == MCP:
        ((name, server),) = servers(root, kind).items()
        r = scan_mcp(name, server, llm)[0]
        r.findings += scan_text(description, "tool", DESCRIPTION)  # it is in no file, and every user and agent can read it in the market
        return r
    r, brought = scan_path(root, kind, llm, use_cache), servers(root, kind)
    known = {(f.rule, f.evidence) for f in r.findings}  # the scan of the folder reads the layouts of all clients, so it can miss a server that this client starts
    r.findings += [f for f in scan_mcp_servers(brought, SERVERS) if (f.rule, f.evidence) not in known]
    for name, server in brought.items():
        if package_of(server):
            code = scan_mcp(name, server, llm)[0]
            r.findings += [f for f in code.findings if f.file != "config"]  # the scan of the folder has read the configuration
            r.gaps += [f"{name}：{g}" for g in code.gaps]
    return r


def submit(src: Path, version: str, publisher: str, origin: str = "internal", llm: str = "on", dynamic: bool = True,
           audience: list[str] | None = None, description: str = "") -> dict:
    """Scan and keep the exact bytes that were scanned. REJECT ends here; everything else waits for a person.
    src: the folder of a Skill or a plugin, or a JSON file with one MCP server, which has no place for a `description` of its own.
    audience: the roles that may install it (SCM-21), or ["all"]."""
    reviewers.require(publisher, "提交组件")
    audience = sorted(set(audience or [EVERYONE]))
    if bad := [x for x in audience if x != EVERYONE and x not in reviewers.ROLES]:
        raise RegistryError(f"适用范围写角色（{'、'.join(sorted(reviewers.ROLES))}）或 {EVERYONE}：{'、'.join(bad)}")
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise RegistryError("版本号使用 x.y.z")
    if origin not in COOLDOWN:
        raise RegistryError("origin 是 internal 或 external")
    kind = kind_of(src)
    data = pack(src)
    digest = sha(data)
    with tempfile.TemporaryDirectory() as d:
        unpack(data, Path(d))
        head = describe(Path(d), kind, version, description)
        name = head["name"]
        report = _scan(Path(d), kind, head["description"], llm)
        ran = 0
        if dynamic and kind != MCP:  # an entry has no script. describe() tells the reviewer that nobody started the server
            try:
                found, ran = isolation().probe(Path(d))
                report.findings += found
            except MissingTool as e:
                report.gaps.append(f"没有做动态测试：{e}")
            except isolation().SandboxError as e:
                report.gaps.append(f"没有做动态测试：{e}")
        tree = tree_digest(Path(d))
        secrets, notes = sensitive(Path(d), head["description"] if kind == MCP else "")
    state = "rejected" if report.verdict == Verdict.REJECT or secrets else "review"
    tools, parts = head["tools"], parts_of(_files(data))
    if hooks := sorted({*parts.get("hook", []), *head["hooks"]}):
        parts["hook"] = hooks
    info = {"kind": kind, "verdict": report.verdict.name, "findings": [f.to_dict() for f in report.findings], "gaps": report.gaps + head["gaps"], "llm": report.llm,
            "scripts_run": ran, "allowed_tools": tools, "origin": origin, "audience": audience, "parts": parts,
            "description": head["description"], "secrets": secrets}
    if secrets:
        info["gaps"].append(f"含密钥，拒绝上架，并轮换这些密钥（SCM-22）：{'、'.join(secrets)}")
    info["gaps"] += [f"含内网地址或个人信息，评审时确认是否必要（SCM-22）：{n}" for n in notes]
    if hooks:
        info["gaps"].append(f"含钩子，每次工具调用都会运行，按脚本逐个审查（SCM-03）：{'、'.join(hooks)}")
    if audience == [EVERYONE]:
        info["gaps"].append("适用范围是全员，评审时确认它不接触 L3 及以上数据（SCM-21）")
    with db(SCHEMA) as c:
        info["gaps"] += description_notes(c, name, info["description"])
        if diff := changes(c, name, data, head, hooks):
            info["diff"] = diff
            if diff["new_tools"]:
                info["gaps"].append(f"权限声明比 {diff['from']} 多了：{'、'.join(diff['new_tools'])}，评审时逐项确认")
            if diff["description"]:
                info["gaps"].append(f"描述与 {diff['from']} 不同，评审时检查是否含指令")
            if diff["hooks"]:
                info["gaps"].append(f"钩子与 {diff['from']} 不同：{'、'.join(diff['hooks'])}")
        owner = c.execute("SELECT owner FROM reg_owners WHERE name=?", (name,)).fetchone()
        if owner and owner[0] != publisher:
            raise RegistryError(f"名称 {name} 属于 {owner[0]}")
        old = [r[0] for r in c.execute("SELECT name FROM reg_owners WHERE name<>?", (name,))]
        if similar := [o for o in old if near(o, name)]:
            raise RegistryError(f"名称与已有组件过于相似：{similar[0]}")
        if c.execute("SELECT 1 FROM reg WHERE name=? AND version=? AND state<>'rejected'", (name, version)).fetchone():
            raise RegistryError("这个版本已经存在。版本不能覆盖，请提高版本号")
        info = {**redact_object(info, "L4"), "secrets": secrets}  # it is printed and kept, and the evidence of a finding is a piece of the submission
        c.execute("INSERT OR IGNORE INTO reg_owners VALUES(?,?)", (name, publisher))
        c.execute("INSERT OR REPLACE INTO reg VALUES(?,?,?,?,?,?,?,NULL,?,NULL,NULL,NULL)",
                  (name, version, publisher, digest, tree, state, time.time(), json.dumps(info, ensure_ascii=False)))
    state_files.write(data, "registry", f"{digest}.zip")
    emit("registry_submit", "registry", name=name, version=version, user=publisher, digest=digest, verdict=info["verdict"], state=state)
    return {"name": name, "version": version, "digest": digest, "state": state, **info}


def _get(c, name: str, version: str | None = None) -> dict:
    q = "SELECT * FROM reg WHERE name=?" + (" AND version=?" if version else " AND state='published'")
    rs = rows(c.execute(q, (name, version) if version else (name,)))
    if not rs:
        raise RegistryError(f"没有这个组件或版本：{name} {version or ''}")
    return max(rs, key=lambda r: tuple(map(int, r["version"].split("."))))


def publish(name: str, version: str, reviewer: str) -> dict:
    """Review by a second person, then sign."""
    who = reviewers.require(reviewer, "发布组件")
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
        if sha(_data(r["digest"])) != r["digest"]:
            raise RegistryError("存储的内容与登记的哈希不同")
        m = canonical({"name": name, "version": version, "kind": info.get("kind", SKILL), "description": info.get("description", ""), "sha256": r["digest"], "tree": r["tree"], "publisher": r["publisher"], "reviewer": reviewer,
                       "at": now_iso(), "allowed_tools": info["allowed_tools"], "audience": info.get("audience", [EVERYONE]),
                       "review_by": time.time() + REVIEW_DAYS * 86400})
        sig = base64.b64encode(local_keys.signing_key().sign(m.encode())).decode()
        c.execute("UPDATE reg SET state='published', reviewer=?, manifest=?, sig=? WHERE name=? AND version=?", (reviewer, m, sig, name, version))
    reviewers.record_approval("component", f"{name}@{version}", reviewer, "registry", name=name, digest=r["digest"], diff=info.get("diff"))
    return json.loads(m)


def verify(manifest: str, sig: str, data: bytes) -> dict:
    """What a client does before it unpacks anything."""
    try:
        local_keys.public_key().verify(base64.b64decode(sig), manifest.encode())
    except (InvalidSignature, ValueError) as e:
        raise RegistryError("签名无效") from e
    m = json.loads(manifest)
    if sha(data) != m["sha256"]:
        raise RegistryError("内容与签名的哈希不同")
    return m


def install(name: str, version: str | None, client: str, base: Path, device: str = "local", user: str | None = None) -> Path:
    """user: who installs, logged in. Checked against the audience the reviewer signed (SCM-21). Without a name it is whoever is here: an agent alone installs nothing."""
    who = reviewers.require(user, "安装组件")["id"] if user else reviewers.here("安装组件")
    with db(SCHEMA) as c:
        r = _get(c, name, version)
    if r["state"] != "published":
        raise RegistryError(f"状态是 {r['state']}，不能安装")
    m = verify(r["manifest"], r["sig"], _data(r["digest"]))
    if (kind := m.get("kind", SKILL)) != SKILL:
        raise RegistryError(f"{name} 是 {kind}，不能装进 Skill 目录。用 component-trust marketplace export … 写入公司的市场")
    aud = m.get("audience", [EVERYONE])
    if EVERYONE not in aud:
        if not user:
            raise RegistryError(f"{name} 只给 {'、'.join(aud)} 使用，安装时要写明安装人")
        if reviewers.get(user)["role"] not in aud:
            raise RegistryError(f"{user} 不在 {name} 的适用范围内（{'、'.join(aud)}）")
    if m.get("review_by", float("inf")) < time.time():
        raise RegistryError(f"{name} {r['version']} 已过复审日期，停止新的安装（SCM-01）")
    dest = base / SKILL_DIRS[client] / name
    if dest.exists() and f"skill:{dest}" not in lock_load():
        raise RegistryError(f"目标已存在且不是由 component-trust 安装：{dest}")
    return _place(r, dest, device, who)


def _place(r: dict, dest: Path, device: str, user: str = "") -> Path:
    name = r["name"]
    data = _data(r["digest"])
    m = verify(r["manifest"], r["sig"], data)
    if why := _names_refused(name, data):
        raise RegistryError(why)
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
    emit("registry_install", "registry", name=name, version=r["version"], device=device, **({"user": user} if user else {}))
    return dest


def revoke(name: str, version: str | None, reason: str, case: str = "") -> list[dict]:
    """Returns the installs to remove. `sync` on each device does the removal. It only stops something, so it asks nobody and writes down the account. `case`: the containment case it belongs to."""
    with db(SCHEMA) as c:
        c.execute("UPDATE reg SET state='revoked', reason=? WHERE name=? AND state IN ('published','review')" + (" AND version=?" if version else ""),
                  (reason, name, version) if version else (reason, name))
        hit = rows(c.execute("SELECT * FROM reg_installs WHERE name=?" + (" AND version=?" if version else ""), (name, version) if version else (name,)))
    emit("registry_revoke", "registry", name=name, version=version or "*", reason=reason, installs=len(hit), account=reviewers.account(), case=case)
    return hit


def rollback(name: str, reason: str, by: str) -> dict:
    """Revoke the newest published version. `sync` on each device then puts back the version before it (SCM-12).
    That brings an old version online, so the owner or security logs in. In an emergency, revoke() stops the component and asks nobody."""
    who = reviewers.require(by, "回滚组件")
    with db(SCHEMA) as c:
        owner = c.execute("SELECT owner FROM reg_owners WHERE name=?", (name,)).fetchone()
        if who["role"] not in ("security", "admin") and by != (owner and owner[0]):
            raise RegistryError("只有负责人本人或安全人员可以回滚")
        r = _get(c, name)
        live = rows(c.execute("SELECT version FROM reg WHERE name=? AND state='published' AND version<>?", (name, r["version"])))
    if not live:
        raise RegistryError(f"{name} 没有更早的已发布版本，只能撤销")
    prev = max((x["version"] for x in live), key=lambda v: tuple(map(int, v.split("."))))
    hit = revoke(name, r["version"], f"回滚到 {prev}：{reason}")
    with db(SCHEMA) as c:  # sync() reads it: only a rollback puts something back, a revocation alone does not
        c.execute("INSERT OR REPLACE INTO reg_rollbacks VALUES(?,?,?,?,?)", (name, r["version"], prev, by, time.time()))
    emit("registry_rollback", "registry", name=name, version=r["version"], target=prev, reason=reason, user=by)
    return {"from": r["version"], "to": prev, "installs": len(hit)}


def _rolled_back_to(c, name: str, version: str) -> dict | None:
    """The version to put back. It may have been rolled back itself since; one that was revoked ends the search."""
    while r := c.execute("SELECT target FROM reg_rollbacks WHERE name=? AND version=?", (name, version)).fetchone():  # always to an older version, so it ends
        version = r[0]
        if (old := _get(c, name, version))["state"] == "published":
            return old
    return None


def sync(device: str = "local") -> list[str]:
    """Move revoked components out of the agent's reach. They go to quarantine for the investigation, not to the bin.
    After a rollback, the version that a logged-in person named is installed in the same place. After a revocation nothing is: nobody logged in for that."""
    with db(SCHEMA) as c:
        bad = rows(c.execute("SELECT i.* FROM reg_installs i JOIN reg r ON r.name=i.name AND r.version=i.version WHERE r.state='revoked' AND i.device=?", (device,)))
    out = []
    for i in bad:
        p = Path(i["path"])
        if p.is_dir() and f"skill:{p}" in lock_load():
            state_files.move_in(p, "quarantine", f"{i['name']}-{i['version']}-{int(time.time() * 1000)}")
            out.append(str(p))
        with db(SCHEMA) as c:
            c.execute("DELETE FROM reg_installs WHERE name=? AND device=? AND path=?", (i["name"], device, i["path"]))
            prev = _rolled_back_to(c, i["name"], i["version"])
        emit("registry_removed", "registry", name=i["name"], version=i["version"], device=device)
        if prev and not p.exists():
            _place(prev, p, device)
            out.append(f"{p} → {prev['version']}")
    return out


def transfer(name: str, to: str, by: str) -> None:
    """Give a component a new owner, e.g. on the day the owner leaves (SCM-01). The owner or security may do it."""
    who, new = reviewers.require(by, "移交组件"), reviewers.get(to)
    with db(SCHEMA) as c:
        old = c.execute("SELECT owner FROM reg_owners WHERE name=?", (name,)).fetchone()
        if not old:
            raise RegistryError(f"没有这个组件：{name}")
        if by != old[0] and who["role"] not in ("security", "admin"):
            raise RegistryError("只有负责人本人或安全人员可以移交")
        c.execute("UPDATE reg_owners SET owner=? WHERE name=?", (new["id"], name))
    emit("registry_transfer", "registry", name=name, owner=to, user=by)


def renew(name: str, reviewer: str) -> dict:
    """Review a published component again and sign a new review date. Not by its owner."""
    who = reviewers.require(reviewer, "复审组件")
    with db(SCHEMA) as c:
        r = _get(c, name)
        owner = c.execute("SELECT owner FROM reg_owners WHERE name=?", (name,)).fetchone()[0]
        if who["role"] not in ("security", "reviewer", "admin") or reviewer in (owner, r["publisher"]):
            raise RegistryError("由负责人和发布者以外的评审人员复审")
        m = {**json.loads(r["manifest"]), "reviewer": reviewer, "at": now_iso(), "review_by": time.time() + REVIEW_DAYS * 86400}
        verify(r["manifest"], r["sig"], _data(r["digest"]))
        sig = base64.b64encode(local_keys.signing_key().sign(canonical(m).encode())).decode()
        c.execute("UPDATE reg SET manifest=?, sig=?, reviewer=? WHERE name=? AND version=?", (canonical(m), sig, reviewer, name, r["version"]))
    emit("registry_renew", "registry", name=name, version=r["version"], user=reviewer)
    return m


def due(at: float | None = None) -> list[dict]:
    """Published components past their review date, or whose owner has left (SCM-01)."""
    at = time.time() if at is None else at
    out = []
    with db(SCHEMA) as c:
        owners = dict(c.execute("SELECT name, owner FROM reg_owners").fetchall())
        names = [x[0] for x in c.execute("SELECT DISTINCT name FROM reg WHERE state='published'")]
        live = [_get(c, n) for n in names]
    for r in live:
        why = []
        if json.loads(r["manifest"]).get("review_by", float("inf")) < at:
            why.append("已过复审日期")
        try:
            reviewers.get(owners.get(r["name"], ""))
        except reviewers.PeopleError:
            why.append(f"负责人 {owners.get(r['name'])} 已停用")
        if why:
            out.append({"name": r["name"], "version": r["version"], "owner": owners.get(r["name"]), "why": why})
    return out


def rescan(llm: str = "off") -> tuple[list[dict], list[str]]:
    """New rules find old problems. A component that is now rejected is revoked at once. All of them carry the number of this scan: it is one decision of a rule,
    and not somebody who stops much in a few minutes (UC-39).
    Returns what was revoked, and the names of what stays although a person should look: a finding below HIGH, or a scan that did not see everything."""
    scan = new_id("SCAN")
    with db(SCHEMA) as c:
        live = rows(c.execute("SELECT * FROM reg WHERE state='published'"))
    out, look = [], []
    for r in live:
        with tempfile.TemporaryDirectory() as d:
            unpack(_data(r["digest"]), Path(d))
            info = json.loads(r["report"])
            rep = _scan(Path(d), info.get("kind", SKILL), info.get("description", ""), llm, use_cache=False)
        if any(f.severity >= Severity.HIGH for f in rep.findings):
            revoke(r["name"], r["version"], "重新扫描未通过：" + "、".join(sorted({f.rule for f in rep.findings})), scan)
            out.append({"name": r["name"], "version": r["version"], "rules": sorted({f.rule for f in rep.findings})})
        elif rep.findings or by_rules(rep).gaps or _names_refused(r["name"], _data(r["digest"])):
            look.append(f"{r['name']} {r['version']}")
    emit("registry_rescan", "registry", scan=scan, looked=len(live), revoked=len(out), account=reviewers.account())
    return out, look


def approved(audience: str = EVERYONE) -> tuple[list[dict], list[dict]]:
    """What may be handed out now: the signed manifest, with the exact bytes as `data`. And what was published once and may not be: name, version, state and why.
    After a revocation there is no older version in its place, as in sync(): a person names one with rollback()."""
    if audience != EVERYONE and audience not in reviewers.ROLES:
        raise RegistryError(f"适用范围写角色（{'、'.join(sorted(reviewers.ROLES))}）或 {EVERYONE}：{audience}")
    out, withheld = [], []
    with db(SCHEMA) as c:
        done = rows(c.execute("SELECT * FROM reg WHERE manifest IS NOT NULL AND state IN ('published', 'revoked') ORDER BY name"))
        newest = {r["name"]: _get(c, r["name"], max((x["version"] for x in done if x["name"] == r["name"]), key=lambda v: tuple(map(int, v.split("."))))) for r in done}
        now = {n: r if r["state"] == "published" else _rolled_back_to(c, n, r["version"]) for n, r in newest.items()}
    for name, r in now.items():
        no = lambda state, why: withheld.append({"name": name, "version": (r or newest[name])["version"], "state": state, "why": why})
        if not r:
            no("revoked", f"已撤销：{newest[name]['reason']}")
            continue
        try:
            data = _data(r["digest"])
            m = verify(r["manifest"], r["sig"], data)
            if (m["name"], m["version"]) != (name, r["version"]):  # a good signature, but of another component
                raise RegistryError("签名属于另一个组件")
        except (RegistryError, OSError) as e:
            no("changed", f"内容或签名与批准时不同，请人检查登记库：{e if isinstance(e, RegistryError) else '找不到文件'}")
            continue
        if m.get("review_by", float("inf")) < time.time():
            no("expired", "已过复审日期")
        elif why := _names_refused(name, data):
            no("refused", why)
        elif not {EVERYONE, audience} & set(m.get("audience", [EVERYONE])):
            no("audience", f"只给 {'、'.join(m['audience'])} 使用")
        else:
            out.append({**m, "data": data})
    return out, withheld


def listing() -> list[dict]:
    with db(SCHEMA) as c:
        return [{**r, "report": json.loads(r["report"])} for r in rows(c.execute("SELECT * FROM reg ORDER BY name, submitted"))]


def _model_hash(said: object, properties: list[dict]) -> dict:
    if isinstance(said, str) and re.fullmatch(r"[0-9a-fA-F]{64}", said):
        return {"hashes": [{"alg": "SHA-256", "content": said.lower()}], "properties": properties}
    return {"properties": [*properties, {"name": "adss:hash", "value": "没有记录" if said in (None, "") else "卡片中的 sha256 不是 64 位十六进制，没有采用"}]}


def bom() -> dict:
    """CycloneDX 1.6: published components with their hashes, and approved models with the `sha256` of the asset card. A model without one says so: nobody can tell which file it is."""
    comp = [{"type": "library", "bom-ref": f"{r['report'].get('kind', SKILL)}:{r['name']}@{r['version']}", "name": r["name"], "version": r["version"],
             "publisher": r["publisher"], "hashes": [{"alg": "SHA-256", "content": r["digest"]}],
             "properties": [{"name": "adss:kind", "value": r["report"].get("kind", SKILL)},
                            {"name": "adss:reviewer", "value": r["reviewer"]}]} for r in listing() if r["state"] == "published"]
    comp += [{"type": "machine-learning-model", "bom-ref": a["id"], "name": a["name"], "version": str(a["card"].get("version", "")),
              **_model_hash(a["card"].get("sha256"), [{"name": "adss:level", "value": a["level"]}])}
             for a in assets().listing() if a["type"] == "model" and assets().approved(a["id"])]
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"timestamp": now_iso()}, "components": comp}


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("submit")
    x.add_argument("path", type=Path, help="Skill 或 Claude Code 插件的目录，或只写了一个 MCP Server 的 JSON 文件")
    x.add_argument("--description", default="", help="MCP Server 的用途；Skill 和插件用自己文件中的说明")
    x.add_argument("--version", required=True)
    x.add_argument("--by", required=True)
    x.add_argument("--origin", choices=list(COOLDOWN), default="internal")
    x.add_argument("--llm", choices=["on", "off"], default="on")
    x.add_argument("--audience", default=EVERYONE, help="能安装的角色，逗号分隔；默认 all")
    x = s.add_parser("publish", help="由第二个人评审并签名")
    x.add_argument("name"), x.add_argument("version"), x.add_argument("--by", required=True)
    x = s.add_parser("install")
    x.add_argument("name"), x.add_argument("--version"), x.add_argument("--client", choices=list(SKILL_DIRS), default="claude")
    x.add_argument("--scope", choices=["user", "project"], default="project")
    x.add_argument("--by", help="安装人，本人在终端登录。人员目录为空时可以省略，由终端前的人办理；组件限定了适用范围时必填")
    x = s.add_parser("revoke")
    x.add_argument("name"), x.add_argument("--version"), x.add_argument("--reason", required=True)
    x = s.add_parser("rollback", help="撤销最新版本；每台设备 sync 时装回上一个版本")
    x.add_argument("name"), x.add_argument("--reason", required=True), x.add_argument("--by", required=True, help="负责人或安全人员，本人在终端登录。紧急时用 revoke")
    x = s.add_parser("transfer", help="移交负责人")
    x.add_argument("name"), x.add_argument("--to", required=True), x.add_argument("--by", required=True)
    x = s.add_parser("renew", help="复审并签发新的复审日期")
    x.add_argument("name"), x.add_argument("--by", required=True)
    for n in ("sync", "rescan", "list", "bom", "due"):
        s.add_parser(n)

    def run(a) -> int:
        if a.action == "submit":
            reviewers.login(a.by)
            r = submit(a.path, a.version, a.by, a.origin, a.llm, audience=[x.strip() for x in a.audience.split(",") if x.strip()], description=a.description)
            print(f"{r['kind']} {r['name']} {r['version']}  扫描 {r['verdict']}  状态 {r['state']}  运行了 {r['scripts_run']} 个脚本")
            for f in r["findings"]:
                print(f"   [{f['severity']}] {f['rule']} {f['title']}  {f['file']}:{f['line']}")
            for g in r["gaps"]:
                print(f"   评审时注意：{g}")
            return 2 if r["state"] == "rejected" else 0
        if a.action == "publish":
            reviewers.login(a.by)
            print(json.dumps(publish(a.name, a.version, a.by), ensure_ascii=False))
        elif a.action == "install":
            reviewers.login_as(a.by)
            print("已安装：", install(a.name, a.version, a.client, Path.home() if a.scope == "user" else Path.cwd(), user=a.by))
        elif a.action == "revoke":
            print(f"已撤销。需要清理的安装：{len(revoke(a.name, a.version, a.reason))}。用市场分发时，还要运行 component-trust marketplace export … 并推送")
        elif a.action == "rollback":
            reviewers.login(a.by)
            r = rollback(a.name, a.reason, a.by)
            print(f"已撤销 {r['from']}，设备同步后装回 {r['to']}。需要处理的安装：{r['installs']}")
        elif a.action == "transfer":
            reviewers.login(a.by)
            transfer(a.name, a.to, a.by)
            print(f"{a.name} 的负责人改为 {a.to}")
        elif a.action == "renew":
            reviewers.login(a.by)
            print(f"下次复审：{today(renew(a.name, a.by)['review_by'])}")
        elif a.action == "due":
            bad = due()
            for r in bad:
                print(f"{r['name']:<24}{r['version']:<9}{r['owner']:<12}{'；'.join(r['why'])}")
            return 2 if bad else 0
        elif a.action == "sync":
            print("\n".join(sync()) or "没有需要移除的组件")
        elif a.action == "rescan":
            bad, look = rescan()
            print(json.dumps(bad, ensure_ascii=False) if bad else f"没有组件被规则拒绝（只看 HIGH 及以上）。{NOT_JUDGED}")
            if look:
                print(f"{len(look)} 个组件有 HIGH 以下的发现，或者没有查完，请人查看：{'、'.join(look)}", file=sys.stderr if bad else sys.stdout)
            return 2 if bad else 0
        elif a.action == "bom":
            print(json.dumps(bom(), ensure_ascii=False, indent=2))
        else:
            for r in listing():
                print(f"{r['name']:<24}{r['version']:<9}{r['state']:<10}{r['report']['verdict']:<8}{r['publisher']} → {r['reviewer'] or '-'}  {r['report'].get('kind', SKILL)}")
        return 0
    p.set_defaults(fn=run)

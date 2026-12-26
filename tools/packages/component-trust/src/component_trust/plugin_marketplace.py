"""K04 the approved components as a plugin marketplace for Claude Code: written into a checkout of the company's Git repository, and compared with it.

The registry is on one computer. The repository brings what it says to all others: Claude Code reads .claude-plugin/marketplace.json from it, and takes away what is no longer in it.
The format, the forced removal and the managed settings are those of the documentation of Claude Code, read on 2026-12-27:
  https://code.claude.com/docs/en/plugins/marketplace-reference   the fields of the file and of an entry; `metadata` is free for our hashes
  https://code.claude.com/docs/en/plugins/host-marketplace        `forceRemoveDeletedPlugins` and `renames`
  https://code.claude.com/docs/en/plugins/org                     `extraKnownMarketplaces`, `autoUpdate`, and `enabledPlugins` with false
Nothing here starts git. A person looks at the difference and pushes it."""
from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from pathlib import Path

from human_approval import reviewers
from inspection_runtime.data_types import printable
from inspection_runtime.state_store import canonical, db, emit, rows
from inspection_runtime.tree_fingerprint import tree_digest
from . import artifact_registry
from .artifact_registry import EVERYONE
from .bundled_servers import strict_json
from .component_kinds import SKILL, RegistryError, checked_name

FILE, PLUGINS = ".claude-plugin/marketplace.json", "plugins"
# In each folder that we write. The nearest file wins, so no rule elsewhere in the repository, and no setting for line ends on a computer, changes the bytes of a clone
GUARD, GUARD_TEXT = ".gitattributes", "* -text -eol -ident -filter -working-tree-encoding\n"
DOCS = "https://code.claude.com/docs/en/plugins/org 和 https://code.claude.com/docs/en/plugins/host-marketplace（2026-12-27 查阅）"
# https://code.claude.com/docs/en/plugins/marketplace-reference#reserved-names, read on 2026-12-27
RESERVED = set("""claude-code-marketplace claude-code-plugins claude-plugins-official anthropic-marketplace anthropic-plugins agent-skills anthropic-agent-skills life-sciences knowledge-work-plugins
 claude-for-legal claude-for-financial-services financial-services-plugins first-party-plugins claude-tag-plugins claude-community claude-plugins-community healthcare anthropic-plugin-directory
 claude-plugin-directory inline builtin skills-dir synced claude-plugin-test constructor""".split())
WITHDRAWN = ("revoked", "expired")
# What each market was given. The file in the checkout cannot say that: whoever can change the entries can change its name and owner too
SCHEMA = "CREATE TABLE IF NOT EXISTS market_exports(name TEXT, audience TEXT, owner TEXT, offered TEXT, PRIMARY KEY(name, audience));"


def _checked(checkout: Path) -> Path:
    if not (checkout / ".git").exists():
        raise RegistryError(f"{checkout} 不是 Git 检出目录的最上层。先克隆公司的市场仓库，再写它的路径")
    if link := next((p for p in (checkout / ".claude-plugin", checkout / FILE, checkout / PLUGINS) if p.is_symlink()), None):
        raise RegistryError(f"{link} 是符号链接，会写到仓库之外。请人检查")
    if odd := next((p for p in (checkout / ".claude-plugin", checkout / PLUGINS) if p.exists() and not p.is_dir()), None) or (checkout / FILE if (checkout / FILE).is_dir() else None):
        raise RegistryError(f"{odd} 不是应有的{'文件' if odd.is_dir() else '目录'}，什么都没有写。请人检查并移走它，再重新导出。在这之前，已撤销的组件还在市场中")
    return checkout


def _text(doc: dict) -> bytes:
    return (json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def _read(checkout: Path) -> dict | None:
    p = checkout / FILE
    if not p.is_file():
        return None
    try:
        doc = strict_json(p.read_bytes())
    except (ValueError, RecursionError) as e:
        raise RegistryError(f"无法读取 {p}，不能核对：不是有效的 JSON，或有重复的名称、NaN、不完整的 Unicode 字符。Claude Code 可能拒绝整个文件，撤销就不会到达各台电脑。请人检查，删除这个文件，再用原来的 --name 重新导出") from e
    if not isinstance(doc, dict) or not isinstance(doc.get("plugins"), list) or not isinstance(doc.get("name"), str):
        raise RegistryError(f"{p} 缺少 name 或 plugins，不能核对。请人检查")
    return doc


def _exports() -> dict[tuple[str, str], dict]:
    with db(SCHEMA) as c:
        return {(r["name"], r["audience"]): {"owner": r["owner"], "offered": set(json.loads(r["offered"]))} for r in rows(c.execute("SELECT * FROM market_exports"))}


def _offered(withheld: list[dict], offered: set[str]) -> list[dict]:
    """Without the withdrawn components that this market never had: everybody can read the file, and nobody has them from here."""
    return [w for w in withheld if w["state"] not in WITHDRAWN or w["name"] in offered]


def _entry(c: dict) -> dict:
    return {"name": c["name"], "source": f"./{PLUGINS}/{c['name']}", "description": c.get("description", ""), "version": c["version"],
            "metadata": {"kind": c.get("kind", SKILL), "tree_sha256": c["tree"], "package_sha256": c["sha256"]}}


def _document(name: str, owner: str, components: list[dict], withheld: list[dict]) -> dict:
    """No date in it: the same approvals give the same file, so every difference in Git means something."""
    return {"name": name, "description": "已批准的组件。由程序生成，不要手工修改", "owner": {"name": owner}, "forceRemoveDeletedPlugins": True, "plugins": [_entry(c) for c in components],
            "renames": {w["name"]: None for w in withheld if w["state"] in WITHDRAWN}}  # null: the client drops it from the settings of the user


def _lay_out(c: dict, dest: Path) -> None:
    """The folder of one plugin. A Skill goes one level down: at the top, a folder like `hooks` beside it would become a part of a plugin and run."""
    content = dest / "skills" / c["name"] if c.get("kind", SKILL) == SKILL else dest
    artifact_registry.unpack(c["data"], content)
    if tree_digest(content) != c["tree"]:
        raise RegistryError(f"{c['name']} 解包后的内容与批准时不同，没有导出")


def _folders(checkout: Path) -> list[str]:
    return sorted(p.name for p in (checkout / PLUGINS).iterdir() if p.name != GUARD) if (checkout / PLUGINS).is_dir() else []


def _git_reads(checkout: Path) -> list[tuple[str, str]]:
    """(name, why) for what makes Git run a command, bring other files, or give a clone other bytes than the ones here. The fingerprint of a folder leaves `.git` out, so it cannot see this."""
    out = []
    for d in (".claude-plugin", PLUGINS):
        p = checkout / d / GUARD
        if p.is_symlink() or not p.is_file() or p.read_bytes() != GUARD_TEXT.encode():
            out.append((f"{d}/{GUARD}", "缺少或被修改。没有它，Git 会在其他电脑上改变文件内容"))
        for cur, dirs, files in os.walk(checkout / d):
            here = Path(cur)
            out += [((here / n).relative_to(checkout).as_posix(), "Git 会读取它，它能运行命令或改变内容。先删除，再运行 git") for n in sorted(dirs + files) if n.lower().startswith(".git") and here / n != p]
            dirs[:] = [n for n in dirs if not n.lower().startswith(".git")]
    for p in sorted(checkout.iterdir()):
        if p.name.lower() == ".gitmodules":
            out.append((p.name, "其他电脑会按它下载子模块，内容没有批准。先删除"))
        elif p.name.lower() in (PLUGINS, ".claude-plugin") and p.name not in (PLUGINS, ".claude-plugin"):
            out.append((p.name, "大小写不对，在有些电脑上会与正确的目录混在一起。先删除"))
    return out


def export(checkout: Path, name: str = "", owner: str = "", audience: str = EVERYONE) -> dict:
    """Write what is approved, and remove what the registry has withdrawn. What the registry never knew is not listed, so no client loads it; its files stay for a person to look at."""
    who = reviewers.here("导出市场", "security", "reviewer", "admin")
    old = _read(_checked(checkout)) or {}
    there, exports = old.get("name", ""), _exports()
    known_names = {n for n, _ in exports}
    if there and not name and there not in known_names:
        raise RegistryError(f"登记库没有导出过名称是 {printable(there)} 的市场，名称可能被改过。用 --name 写原来的名称")
    name = name or there
    before = exports.get((name, audience), {"owner": "", "offered": set()})
    if not name or not (owner := owner or before["owner"]):
        raise RegistryError("第一次导出要写 --name（市场的名称）和 --owner（负责的团队）")
    if there and name != there and (there in known_names or name not in known_names):  # the other case puts a changed name right again
        raise RegistryError(f"这个目录的市场名称是 {printable(there)}。改名后，各台电脑收不到更新和撤销")
    checked_name(name, "市场")
    if not before["owner"] and (name in RESERVED or name.startswith("claudeai-")):
        raise RegistryError(f"Claude Code 保留了名称 {name}，不能用作市场的名称")
    components, withheld = artifact_registry.approved(audience)
    folders, live = _folders(checkout), {c["name"] for c in components}
    known = live | {w["name"] for w in withheld}
    offered = before["offered"] | live
    hidden = len(withheld) - len(withheld := _offered(withheld, offered))
    replaced = [n for n in folders if n.casefold() in known]  # in any letter case: some computers take `Notes` for `notes`
    doc = _document(name, owner, components, withheld)
    with tempfile.TemporaryDirectory(dir=checkout, prefix=".marketplace-") as d:  # beside the place, so that a folder is replaced as a whole
        stage = Path(d)
        for c in components:
            _lay_out(c, stage / c["name"])
        (stage / "marketplace.json").write_bytes(_text(doc))
        with db(SCHEMA) as c:  # before the files: a name too many does no harm, a missing one hides a revocation
            c.execute("INSERT OR REPLACE INTO market_exports VALUES(?,?,?,?)", (name, audience, owner, json.dumps(sorted(offered))))
        for folder in (PLUGINS, ".claude-plugin"):
            (checkout / folder).mkdir(exist_ok=True)
        os.replace(stage / "marketplace.json", checkout / FILE)  # before the folders: whatever stops the rest, the revoked components are no longer listed
        away = stage / "old.d"  # no component has a dot in its name
        away.mkdir()
        for n in replaced:  # moved and not deleted in place: that works in one step for a folder, a file and a link, and never follows the link
            os.rename(checkout / PLUGINS / n, away / n)
        for n in live:
            (stage / n).rename(checkout / PLUGINS / n)
        for folder in (PLUGINS, ".claude-plugin"):
            if os.path.lexists(guard := checkout / folder / GUARD):
                os.rename(guard, away / f"{folder}{GUARD}")
            guard.write_text(GUARD_TEXT, "utf-8", newline="\n")
    listed = {str(e.get("name")) if isinstance(e, dict) else str(e) for e in old.get("plugins", [])}
    emit("marketplace_export", "registry", marketplace=name, user=who, audience=audience, components=[f"{c['name']}@{c['version']}" for c in components], withheld=[f"{w['name']}: {w['state']}" for w in withheld])
    return {"name": name, "exported": [f"{c['name']} {c['version']}" for c in components], "removed": sorted((listed | set(replaced)) - live), "withheld": withheld, "never_offered": hidden,
            "unknown": [n for n in folders if n not in replaced], "git": _git_reads(checkout)}


def _below(root: Path) -> set[str]:
    return {".", *((Path(cur) / n).relative_to(root).as_posix() for cur, dirs, files in os.walk(root) for n in dirs + files)}


def _same_thing(a: Path, b: Path) -> bool:
    """Both are folders, or both are regular files with the same bytes that can both run or not. `a` is ours; of `b`, nothing is followed, and nothing is read that is no file or has another size."""
    x, y = a.lstat(), b.lstat()
    if stat.S_ISDIR(x.st_mode) and stat.S_ISDIR(y.st_mode):
        return True
    return stat.S_ISREG(x.st_mode) and stat.S_ISREG(y.st_mode) and x.st_size == y.st_size and x.st_mode & 0o100 == y.st_mode & 0o100 and a.read_bytes() == b.read_bytes()


def _same_folder(c: dict, there: Path) -> bool:
    """Exactly what the export writes, thing by thing. No fingerprint: it leaves out what some reader of it did not need.
    The folders too: Git keeps no empty one, so an empty one can be a submodule, which the other computers fill."""
    with tempfile.TemporaryDirectory() as d:
        _lay_out(c, want := Path(d) / "x")
        names = _below(want)
        try:
            return _same_thing(want, there) and names == _below(there) and all(_same_thing(want / n, there / n) for n in names)
        except OSError:  # it is not there, or cannot be read
            return False


def _other_clone(checkout: Path) -> str:
    """Why the files here can differ from the ones that Git gives other computers, or "". Without links, Git writes the target into a plain file, and that can be the approved text."""
    git = checkout / ".git"
    if not git.is_dir():
        return ".git 不是目录，不能确认 Git 的设置。用 git clone 得到一个新目录，再核对"
    text = (git / "config").read_bytes().decode("utf-8", "replace") if (git / "config").exists() else ""
    if m := re.search(r"^[ \t]*(symlinks|filemode)[ \t]*=[ \t]*\"?(false|no|off|0)\b", text, re.I | re.M):
        return f"这里的 Git 设置了 {m[1]} = {m[2]}，看不出符号链接或可执行标记，其他电脑可能收到不同的内容。在 macOS 或 Linux 上重新克隆，再核对"
    return ""


def _same(a, b) -> bool:
    """As JSON text: for Python, 1 is the same as true. Claude Code refuses the whole file for it, and then no revocation arrives."""
    return canonical(a) == canonical(b)


def compare(checkout: Path, audience: str = EVERYONE) -> list[dict]:
    """Every difference between the checkout and the registry: name, state and why. It looks at the files as they are here, not at what was pushed."""
    if (doc := _read(_checked(checkout))) is None:
        raise RegistryError(f"{checkout} 中没有 {FILE}，没有内容可以核对")
    components, withheld = artifact_registry.approved(audience)
    good, gone = {c["name"]: c for c in components}, {w["name"]: w for w in withheld}
    waiting = {r["name"]: r["state"] for r in artifact_registry.listing()}
    out: list[dict] = []
    add = lambda name, state, why: out.append({"name": name, "state": state, "why": why})
    export = _exports().get((doc["name"], audience), {"owner": "", "offered": set()})
    if not export["owner"]:
        add("marketplace.json", "changed", f"登记库没有为 {audience} 导出过名称是 {printable(doc['name'])} 的市场")
    want = _document(doc["name"], export["owner"], components, _offered(withheld, export["offered"]))
    fields = sorted(k for k in (doc.keys() | want.keys()) - {"plugins", "renames"} if not _same(doc.get(k), want.get(k)) and (k != "owner" or export["owner"]))
    listed = {e["name"] for e in doc["plugins"] if isinstance(e, dict) and isinstance(e.get("name"), str)}
    moved = doc.get("renames")  # what is still listed is named below, so its name is not missing here. A value other than null brings a user from one plugin to another
    if not isinstance(moved, dict) or any(v is not None for v in moved.values()) or moved.keys() != want["renames"].keys() - listed:
        fields.append("renames")
    if fields:
        add("marketplace.json", "changed", f"字段与导出的不同：{'、'.join(map(printable, fields))}")
    for n, why in _git_reads(checkout):
        add(n, "changed", why)
    if why := _other_clone(checkout):
        add(".git", "unchecked", why)
    seen: set[str] = set()
    for e in doc["plugins"]:
        name = e["name"] if isinstance(e, dict) and isinstance(e.get("name"), str) else ""
        if name in seen:
            add(name, "changed", "同一个名称有两个条目")
        elif name in gone:
            add(name, gone[name]["state"], gone[name]["why"])
        elif not (c := good.get(name)):
            add(name or str(e), "unapproved", f"登记库中没有批准它{f'，状态是 {waiting[name]}' if name in waiting else ''}")
        elif not _same(e, _entry(c)):
            other = sorted(k for k in e.keys() | _entry(c).keys() if not _same(e.get(k), _entry(c).get(k)))
            add(name, "changed", f"当前批准的是 {c['version']}，条目不同的字段：{'、'.join(map(printable, other))}")
        elif not _same_folder(c, checkout / PLUGINS / name):
            add(name, "changed", f"文件与批准的 {c['version']} 不同")
        seen.add(name)
    for n in good.keys() - seen:
        add(n, "missing", "已批准，还没有导出")
    for n in _folders(checkout):
        if n not in seen:
            add(n, "unlisted", f"在 {PLUGINS}/ 中，但市场文件没有列出它")
    # The export is the only writer, so another text means that somebody else wrote, also when the values are the same. The order of the entries counts when nothing else explains it
    if not fields and ((raw := (checkout / FILE).read_bytes()) != _text(doc) or not out and raw != _text(want)):
        add("marketplace.json", "changed", "内容的写法与导出的不同，不是由导出命令写的。请人查看 Git 中的改动，再重新导出")
    return sorted(out, key=lambda p: (p["name"], p["state"]))


def managed_settings(name: str, withheld: list[dict]) -> dict:
    """What the administrator puts into the managed settings. `false` blocks a plugin at every scope, also one that the managed settings themselves had installed."""
    off = {f"{w['name']}@{name}": False for w in withheld if w["state"] == "revoked"}
    return {"extraKnownMarketplaces": {name: {"source": {"source": "git", "url": "https://公司的 Git 地址/市场仓库.git"}, "autoUpdate": True}}, **({"enabledPlugins": off} if off else {})}


def _show(r: dict, checkout: Path) -> None:
    print(f"已写入 {checkout}：{len(r['exported'])} 个组件{'：' if r['exported'] else ''}{'、'.join(r['exported'])}")
    if r["removed"]:
        print(f"从市场移除：{'、'.join(map(printable, r['removed']))}")
    for w in r["withheld"]:
        print(f"没有导出 {w['name']} {w['version']}：{printable(w['why'])}")
    if r["never_offered"]:
        print(f"另有 {r['never_offered']} 个已撤销或过期的组件从未进入这个市场，这里不写名称。用 component-trust registry list 查看")
    if r["unknown"]:
        print(f"登记库不认识的目录，没有列入市场，也没有删除，请人处理：{'、'.join(map(printable, r['unknown']))}")
    for n, why in r["git"]:
        print(f"⛔ {printable(n)}：{why}")
    print("没有提交，也没有推送。推送以后，其他电脑才能收到。下一步，在这个目录中：")
    print("  1. claude plugin validate .\n  2. git rm -r --cached --quiet --ignore-unmatch .claude-plugin plugins（只清除 Git 的旧记录，不删除文件。留下的子模块记录会让 Git 漏掉新文件）\n"
          "  3. git add --all --force .claude-plugin plugins（--force：忽略规则不能漏掉已批准的文件）\n  4. git diff --cached，核对后提交并推送\n"
          "  5. 推送后，在另一个新目录中重新克隆，对它运行 component-trust marketplace check。其他电脑收到的是克隆的内容，不是这个目录")
    print("管理员的托管设置（managed settings）合并下面的内容，已撤销的组件才会在各台电脑上移除：")
    print(json.dumps(managed_settings(r["name"], r["withheld"]), ensure_ascii=False, indent=2))
    print("- 市场文件中的 forceRemoveDeletedPlugins 让 Claude Code 在下次启动会话时卸载已删除的条目。电脑先要更新市场的副本，autoUpdate 负责更新\n"
          "- enabledPlugins 中的 false 在所有范围阻止这个插件。只由托管设置安装的插件不会自动卸载，所以要把原来的 true 改成 false\n"
          + (f"- 已过期的组件没有写成 false：{'、'.join(old)}。托管设置中有它们的 true 时，删除或改成 false，否则它们留在电脑上\n" if (old := [w["name"] for w in r["withheld"] if w["state"] == "expired"]) else "") +
          "- 以后批准了新版本，再删除对应的 false\n"
          f"- 依据：{DOCS}")


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("export", help="写入检出目录；不提交，不推送")
    x.add_argument("checkout", type=Path, help="公司市场仓库的检出目录")
    x.add_argument("--name", default="", help="市场的名称，第一次导出时必填")
    x.add_argument("--owner", default="", help="负责的团队，第一次导出时必填")
    x.add_argument("--audience", default=EVERYONE, help="这个市场给哪个角色使用；默认 all，只含给全员的组件")
    reviewers.by_option(x)
    x = s.add_parser("check", help="核对检出目录与登记库：没有批准、内容改变、已撤销的条目")
    x.add_argument("checkout", type=Path, help="公司市场仓库的检出目录")
    x.add_argument("--audience", default=EVERYONE, help="与导出时相同")

    def run(a) -> int:
        if a.action == "export":
            reviewers.login_as(a.by)
            r = export(a.checkout, a.name, a.owner, a.audience)
            _show(r, a.checkout)
            return 2 if r["git"] or any(w["state"] in ("changed", "refused") for w in r["withheld"]) else 1 if r["unknown"] else 0
        found = compare(a.checkout, a.audience)
        for f in found:
            print(f"{'🟡' if f['state'] in ('missing', 'unlisted') else '⛔'} {printable(f['name'])}：{printable(f['why'], 300)}")
        print(f"有 {len(found)} 处与登记库不同" if found else "与登记库一致。只核对了这个目录中的文件，没有核对已推送的内容和各台电脑。推送后重新克隆，再核对一次")
        return 0 if not found else 1 if all(f["state"] in ("missing", "unlisted") for f in found) else 2
    p.set_defaults(fn=run)

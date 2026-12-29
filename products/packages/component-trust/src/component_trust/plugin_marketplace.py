"""K04 the approved components as a plugin marketplace for Claude Code: written into a checkout of the company's Git repository, and compared with it.

The registry is on one computer. The repository brings what it says to all others: Claude Code reads .claude-plugin/marketplace.json from it, and takes away what is no longer in it.
The format, the forced removal and the managed settings are those of the documentation of Claude Code, read on 2026-12-27:
  https://code.claude.com/docs/en/plugins/marketplace-reference   the fields of the file and of an entry; `metadata` is free for our hashes
  https://code.claude.com/docs/en/plugins/host-marketplace        `forceRemoveDeletedPlugins` and `renames`
  https://code.claude.com/docs/en/plugins/org                     `extraKnownMarketplaces`, `autoUpdate`, and `enabledPlugins` with false
The export does not start git: a person looks at the difference and pushes it. The check asks git for the names in the commit, because a disk that takes two names for one shows only one of them."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import tempfile
from pathlib import Path, PurePosixPath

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
# The only other names in the repository, in exactly this spelling. No client loads them, so their text is not compared
TOP = ("README.md", "LICENSE", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md", "CODEOWNERS")
FILE_MODE, PROGRAM_MODE = "100644", "100755"  # as Git writes them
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


def _wanted(components: list[dict], text: bytes) -> dict[str, tuple[str, bytes | None]]:
    """Every file that the repository may have: path, mode and bytes. None: any text, and the file may be missing."""
    want = {FILE: (FILE_MODE, text), **{f"{d}/{GUARD}": (FILE_MODE, GUARD_TEXT.encode()) for d in (".claude-plugin", PLUGINS)}, **{n: (FILE_MODE, None) for n in TOP}}
    with tempfile.TemporaryDirectory() as d:
        for c in components:
            _lay_out(c, Path(d) / c["name"])
        for p in Path(d).rglob("*"):
            if p.is_file():
                want[f"{PLUGINS}/{p.relative_to(d).as_posix()}"] = (PROGRAM_MODE if p.stat().st_mode & 0o100 else FILE_MODE, p.read_bytes())
    return want


def _folders_of(want: dict) -> set[str]:
    return {p.as_posix() for n in want for p in PurePosixPath(n).parents}


def _on_disk(checkout: Path, want: dict) -> set[str]:
    """The paths that differ from `want`. No link is followed, and nothing is read that is no file or has another size.
    A folder that should not be here is named and not entered. An empty one too: Git keeps none, so it can be a submodule, which other computers fill."""
    folders, have = _folders_of(want), {}

    def fits(p: Path, rel: str) -> bool:
        mode, data = want.get(rel, ("", None))
        try:
            st = p.lstat()
            return stat.S_ISREG(st.st_mode) and mode == (PROGRAM_MODE if st.st_mode & 0o100 else FILE_MODE) and (data is None or st.st_size == len(data) and p.read_bytes() == data)
        except OSError:  # what cannot be read is no pass
            return False

    def unreadable(e: OSError) -> None:
        have[Path(e.filename).relative_to(checkout).as_posix()] = False

    for cur, dirs, files in os.walk(checkout, onerror=unreadable):
        here, inside = Path(cur), []
        for n in dirs + files:
            rel = (here / n).relative_to(checkout).as_posix()
            if rel == ".git":
                continue
            if rel in folders and n in dirs and not os.path.islink(here / n):
                inside.append(n)
            else:
                have[rel] = fits(here / n, rel)
        dirs[:] = inside
    return _different(have, want)


def _different(have: dict[str, bool], want: dict) -> set[str]:
    return {n for n, fits in have.items() if not fits} | {n for n, (_, data) in want.items() if data is not None and n not in have}


def _git(checkout: Path, *args: str) -> bytes:
    """Read from the repository only. Its settings come from elsewhere: nothing may be fetched, as they can name a program for that, and no replacement may hide the real objects."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")} | {
        "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_TERMINAL_PROMPT": "0"}
    try:
        return subprocess.run(["git", "--no-pager", f"--git-dir={(checkout / '.git').absolute()}", *args], cwd=checkout, env=env, stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=120).stdout
    except (OSError, subprocess.SubprocessError) as e:
        raise RegistryError(f"无法从 {checkout} 读取 Git 的提交，不能核对。确认已安装 Git，并且内容已经提交。然后用 git clone 得到一个新目录，再核对") from e


def _commit(checkout: Path) -> str:
    return _git(checkout, "rev-parse", "--verify", "--end-of-options", "HEAD^{commit}").decode().strip()


def _in_commit(checkout: Path, commit: str, want: dict) -> set[str]:
    """The same for what Git gives to other computers. The hash of a file in Git says whether it has the wanted bytes, so nothing has to be written to a disk that merges names."""
    folders, have = _folders_of(want), {}
    for line in _git(checkout, "ls-tree", "-r", "-z", "--full-tree", commit).split(b"\0")[:-1]:
        about, _, raw = line.partition(b"\t")
        mode, _, oid = about.decode().split(" ")
        path = os.fsdecode(raw)
        steps = path.split("/")
        short = next((p for i in range(1, len(steps)) if (p := "/".join(steps[:i])) not in folders), path)  # the whole folder that should not be there
        right, data = want.get(path, ("", None))
        fits = mode == right and (data is None or oid == hashlib.new("sha1" if len(oid) == 40 else "sha256", b"blob %d\0" % len(data) + data).hexdigest())
        have[short] = fits and short == path and short not in have  # a damaged tree can have a name twice, and then the computers choose
    return _different(have, want)


def export(checkout: Path, name: str = "", owner: str = "", audience: str = EVERYONE) -> dict:
    """Write what is approved, and remove what the registry has withdrawn. What the registry never knew is not listed and not deleted: a person looks at it and takes it away, and until then the check does not pass."""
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
            "foreign": sorted(_on_disk(checkout, _wanted(components, _text(doc))))}


def _same(a, b) -> bool:
    """As JSON text: for Python, 1 is the same as true. Claude Code refuses the whole file for it, and then no revocation arrives."""
    return canonical(a) == canonical(b)


def _why(path: str, want: dict, places: list[str]) -> str:
    spelled = "" if path.isascii() else f"（完整写法 {ascii(path)}）"  # some letters look like others
    where = "和".join(places)
    if path in want:
        return f"{where}缺少它，或内容、类型、可执行标记与应有的不同。重新导出并提交"
    return f"{where}有它{spelled}，但它不是导出命令写的，也不是 {'、'.join(TOP)}。其他电脑可能把它当作正确的文件，或按它运行命令。请人检查，用 git rm --cached 和删除命令移走"


def compare(checkout: Path, audience: str = EVERYONE, commit: str = "") -> list[dict]:
    """Every difference between the registry and the checkout, both its commit and its files: name, state and why. It does not see what was pushed.
    This says what is allowed. Computers disagree about which names are the same, so no list of dangerous names is ever complete."""
    if (doc := _read(_checked(checkout))) is None:
        raise RegistryError(f"{checkout} 中没有 {FILE}，没有内容可以核对")
    components, withheld = artifact_registry.approved(audience)
    good, gone = {c["name"]: c for c in components}, {w["name"]: w for w in withheld}
    waiting = {r["name"]: r["state"] for r in artifact_registry.listing()}
    out: list[dict] = []
    add = lambda name, state, why: out.append({"name": name, "state": state, "why": why})
    export = _exports().get((doc["name"], audience), {"owner": "", "offered": set()})
    if not export["owner"]:
        add(FILE, "changed", f"登记库没有为 {audience} 导出过名称是 {printable(doc['name'])} 的市场")
    want = _document(doc["name"], export["owner"], components, _offered(withheld, export["offered"]))
    fields = sorted(k for k in (doc.keys() | want.keys()) - {"plugins", "renames"} if not _same(doc.get(k), want.get(k)) and (k != "owner" or export["owner"]))
    listed = {e["name"] for e in doc["plugins"] if isinstance(e, dict) and isinstance(e.get("name"), str)}
    moved = doc.get("renames")  # what is still listed is named below, so its name is not missing here. A value other than null brings a user from one plugin to another
    if not isinstance(moved, dict) or any(v is not None for v in moved.values()) or moved.keys() != want["renames"].keys() - listed:
        fields.append("renames")
    if fields:
        add(FILE, "changed", f"字段与导出的不同：{'、'.join(map(printable, fields))}")
    seen: set[str] = set()  # the names that the file lists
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
        seen.add(name)
    seen.discard("")
    for n in good.keys() - seen:
        add(n, "missing", "已批准，还没有导出")
    raw = (checkout / FILE).read_bytes()
    want_files = _wanted([good[n] for n in sorted(good.keys() & seen)], raw)  # the text of the market file itself is judged here, so the commit only has to have the same
    wrong = {"提交中": _in_commit(checkout, commit or _commit(checkout), want_files), "目录中": _on_disk(checkout, want_files)}
    named, parts = {f["name"] for f in out}, {}
    for path in sorted(set().union(*wrong.values())):
        folder, _, rest = path.partition("/")
        if folder == PLUGINS and (name := rest.split("/")[0]) in seen:
            parts.setdefault(name, []).append(path)
        else:
            add(path, "changed", _why(path, want_files, [where for where, paths in wrong.items() if path in paths]))
    for name in parts.keys() - named:
        where = "和".join(w for w, paths in wrong.items() if paths & set(parts[name]))
        add(name, "changed", f"{where}的文件与批准的 {good[name]['version']} 不同：{'、'.join(parts[name][:3])}{' 等' if len(parts[name]) > 3 else ''}")
    # The export is the only writer, so another text means that somebody else wrote, also when the values are the same. The order of the entries counts when nothing else explains it
    if not fields and (raw != _text(doc) or not out and raw != _text(want)):
        add(FILE, "changed", "内容的写法与导出的不同，不是由导出命令写的。请人查看 Git 中的改动，再重新导出")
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
    if r["foreign"]:
        print("⛔ 下面的内容不应在市场仓库中，没有列入市场，也没有删除。请人检查并移走，再运行 git，因为 Git 可能按其中的文件运行命令：")
    for n in r["foreign"]:
        print(f"  {printable(n)}{'' if n.isascii() else f'（完整写法 {ascii(n)}）'}")
    if r["foreign"]:
        print(f"除了导出的文件，仓库最上层只能有：{'、'.join(TOP)}")
    print("没有提交，也没有推送。推送以后，其他电脑才能收到。下一步，在这个目录中：")
    print("  1. claude plugin validate .\n  2. git rm -r --cached --quiet --ignore-unmatch .claude-plugin plugins（只清除 Git 的旧记录，不删除文件。留下的子模块记录会让 Git 漏掉新文件）\n"
          "  3. git add --all --force .claude-plugin plugins（--force：忽略规则不能漏掉已批准的文件）\n  4. git diff --cached，核对后提交并推送\n"
          "  5. 推送后，在另一个新目录中重新克隆，对它运行 component-trust marketplace check …。其他电脑收到的是克隆的内容，不是这个目录")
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
            return 2 if r["foreign"] or any(w["state"] in ("changed", "refused") for w in r["withheld"]) else 0
        commit = _commit(_checked(a.checkout))
        found = compare(a.checkout, a.audience, commit)
        for f in found:
            print(f"{'🟡' if f['state'] == 'missing' else '⛔'} {printable(f['name'])}：{printable(f['why'], 300)}")
        print(f"有 {len(found)} 处与登记库不同" if found else f"与登记库一致。核对了提交 {commit[:12]} 和这个目录中的文件，没有核对其他分支、已推送的内容和各台电脑。推送后重新克隆，再核对一次")
        return 0 if not found else 1 if all(f["state"] == "missing" for f in found) else 2
    p.set_defaults(fn=run)

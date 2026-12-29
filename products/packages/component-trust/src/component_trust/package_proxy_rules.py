"""K03 the refused packages as rules of the package proxy (Verdaccio 6). A server applies them and the waiting period, so nobody can change them on their own computer.

The list of refusals has one place, package_check.py. This module writes it into a copy of the configuration of the administrator, see products/deploy/services/package-proxy.
What Verdaccio does with a rule was read in its source at 6.11.5 (@verdaccio/package-filter 13.3.2, src/config/parser.ts and src/filtering/matcher.ts):
a range that is not valid semver, or a rule for one version of a package that has a rule for all versions, stops it at the start; an `allow` rule wins over every `block`
rule; a name is compared with its capitals. So a refusal that cannot be a safe rule is not written, and is named instead."""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from collections import Counter
from fnmatch import fnmatchcase
from pathlib import Path

import yaml

from human_approval import reviewers
from inspection_runtime.config_files import documents, named
from inspection_runtime.data_types import printable
from .package_check import ANY, ROLES, known, lookup

FILTER = "@verdaccio/package-filter"
NAME = re.compile(r"(@[a-z0-9._-]+/)?[a-z0-9._-]+")
_NUMBER, _LETTERS = r"(?:0|[1-9][0-9]{0,14})", r"[0-9]*[A-Za-z-][0-9A-Za-z-]*"  # 15 digits: a longer number can be more than semver takes
VERSION = re.compile(rf"v?({_NUMBER}\.{_NUMBER}\.{_NUMBER}(?:-(?:{_NUMBER}|{_LETTERS})(?:\.(?:{_NUMBER}|{_LETTERS}))*)?)(?:\+[0-9A-Za-z.-]+)?")
LONGEST = 256  # semver takes no longer version
KEYS = ("minAgeDays", "allow", "block")  # what _less() can compare


class BlocksLess(ValueError):
    """The new file blocks less, and no person said so. The list is apart, because an error is printed as one line."""

    def __init__(self, less: list[str]):
        super().__init__("新文件阻断得更少，没有写入。先确认状态目录（ADSS_HOME）没有用错。确实要放宽时，加 --by <人员编号>")
        self.less = less


def _spellings(name: str) -> list[str]:
    """The name in lower case, which npm uses, and a pattern for the same letters with capitals: npm still has a few old packages such as JSONStream.
    It starts from lower case, because a capital that the administrator wrote would otherwise fit only itself."""
    name = name.lower()
    return sorted({name, re.sub(r"[a-z]", lambda m: f"[{m[0]}{m[0].upper()}]", name)}, reverse=True)


def rules() -> tuple[list[dict], list[str]]:
    """(rules, what is not blocked and why). Sorted, so the same list gives the same file."""
    whole, single, open_ = set(), set(), []
    for r in known():
        package, version = r["package"], r["version"]
        eco, _, name = package.partition(":")
        label = printable(f"{package}@{'全部版本' if version == ANY else version or '没有版本'}", 200)
        if r["verdict"] not in ("reject", "review"):
            continue
        state = "reject"
        if version and re.fullmatch(r"(@[\w.-]+/)?[\w.-]+", name):  # lookup() cannot answer for the others: they stay in the list below
            state = lookup(eco, name, None if version == ANY else version, r["why"] if r["verdict"] == "review" else "")["state"]
        if r["verdict"] == "review":
            if state not in ("pass", "reject"):
                open_.append(f"{label}：需要评审，还没有人决定。用 component-trust package accept <包> --digest <SHA256> --by <人员> --days <天数> 放行，或用 component-trust package refuse <包> --reason <原因> --by <人员> 禁用")
        elif state != "reject":
            continue  # a person suspended it, until a date
        elif eco != "npm":
            open_.append(f"{label}：这个代理只有 npm 的包")
        elif not NAME.fullmatch(name):
            open_.append(f"{label}：名称不能写成规则")
        elif version == ANY:
            whole.add(name)
        elif (m := VERSION.fullmatch(version)) and len(m[1]) <= LONGEST:
            single.add((name, m[1]))
        else:
            open_.append(f"{label}：不是精确的 npm 版本，不能写成规则。改为禁用精确版本或整个包")
    out = [(n, "") for n in whole] + [(n, v) for n, v in single if n not in whole]
    return [{"package": p} | ({"versions": f"={v}"} if v else {}) for n, v in sorted(out) for p in _spellings(n)], sorted(set(open_))


def _twice(text: str) -> list[str]:
    """The keys that one mapping has more than once. Only the last would count, and a list of blocked scopes would be lost without a word."""
    out, seen, todo = [], set(), [yaml.compose(text, Loader=yaml.SafeLoader)]
    while todo:
        n = todo.pop()
        if id(n) in seen or not isinstance(n, yaml.CollectionNode):
            continue
        seen.add(id(n))
        if isinstance(n, yaml.MappingNode):
            keys = [k.value for k, _ in n.value if isinstance(k, yaml.ScalarNode)]
            out += {k for k, times in Counter(keys).items() if times > 1}
        todo += [x for pair in n.value for x in pair] if isinstance(n, yaml.MappingNode) else n.value
    return sorted(out)


def _json(c: dict) -> str:
    """The text of the new file. JSON is YAML too, and quotes every name: no name turns into a number or a date.
    What does not come back the same, such as a date or a key that is a number, would change its meaning without a word.
    It is read back as YAML, as the proxy does: JSON leaves some control characters as they are, and YAML refuses or changes them."""
    try:
        text = json.dumps(c, ensure_ascii=False, indent=2, allow_nan=False)
        same = documents(text) == [c]
    except (TypeError, ValueError, yaml.YAMLError):
        same = False
    if not same:
        raise ValueError("有不能原样写入新文件的内容，例如日期、控制字符，或者不是文字的键（数字、日期、on）。给日期和键加引号，删除控制字符")
    return text


def _read(path: Path) -> tuple[dict, dict]:
    """(the configuration, its filter), when the filter has the shape that the functions below need."""
    text = path.read_text("utf-8")
    found = documents(text)
    if len(found) == 1:
        if twice := _twice(text):
            raise ValueError(f"同一个键写了两次，只有最后一个有效：{printable('、'.join(twice), 200)}。合并成一个")
        _json(found[0])
    f = (found[0].get("filters") or {}).get(FILTER) if len(found) == 1 else None
    if not isinstance(f, dict):
        raise ValueError(f"没有配置过滤器 filters / {FILTER}")
    if type(f.get("minAgeDays")) is not int:
        raise ValueError("minAgeDays 要写整数天数")
    for key in ("allow", "block"):
        if not isinstance(f.get(key) or [], list) or not all(isinstance(r, dict) for r in f.get(key) or []):
            raise ValueError(f"{key} 要写成列表，每项是“键: 值”")
    return found[0], f


def _exception(r: dict) -> bool:
    """Whether an allow rule says exactly what it lets through. Verdaccio ignores a key it does not know: `version` for `versions` would exempt the whole package."""
    if set(r) not in ({"scope"}, {"package"}, {"package", "versions"}) or not all(isinstance(v, str) for v in r.values()):
        return False
    m = VERSION.fullmatch(r.get("versions", "0.0.0"))
    return bool(re.fullmatch(r"@[\w.-]+", r["scope"]) if "scope" in r else re.fullmatch(r"(@[\w.-]+/)?[\w.-]+", r["package"])) and bool(m) and m[0] == m[1] and len(m[1]) <= LONGEST


@named
def _base(path: Path) -> dict:
    """The configuration of the administrator. What could take the effect of the rules away, or cannot be judged here, is an error."""
    c, f = _read(path)
    if other := sorted(str(k) for k in f if k not in KEYS):
        raise ValueError(f"过滤器中只能写 {'、'.join(KEYS)}，不能写 {'、'.join(other)}：这个命令不能判断它是否放宽了")
    if not 1 <= f["minAgeDays"] <= 3650:
        raise ValueError("minAgeDays 要写 1 到 3650 的整数天数，否则没有冷静期")  # Verdaccio makes no date of a very large number, and then holds nothing back
    if any(r.keys() != {"scope"} for r in f.get("block") or []):
        raise ValueError("block 中只能写 scope。单个包用 component-trust package refuse <包> --reason <原因> --by <人员> 禁用，名单只有一处")  # a rule for the same name, or a pattern that fits it, would change ours
    if not all(isinstance(r["scope"], str) and re.fullmatch(r"@[A-Za-z0-9_.*-]+", r["scope"]) for r in f.get("block") or []):
        raise ValueError("block 中的 scope 要以 @ 开头，只能有英文字母、数字和 _ . - *，例如 '@bad-*'")
    allow = f.get("allow") or []
    if not all(map(_exception, allow)):
        raise ValueError("allow 中每项只能写 scope，或 package，或 package 和 versions。名称不能用通配符，versions 写一个精确版本，例如 '1.2.3'")
    if {r["package"] for r in allow if "versions" in r} & {r["package"] for r in allow if r.keys() == {"package"}}:
        raise ValueError("allow 中同一个包既写了全部版本，又写了一个版本：Verdaccio 不能启动")
    return c


def _allowed(allow: list[dict], package: str) -> bool:
    """Whether an exception of the administrator is about this package. One with versions counts too: a person compares them."""
    return any(str(r.get("package", "")).lower() == package or str(r.get("scope", "")).lower() == package.partition("/")[0] for r in allow)


def _missing(rules: list[dict], others: list[dict]) -> list[str]:
    """The rules that no rule of the others covers. A whole package covers its versions, and a scope covers its packages."""
    def text(r: dict) -> str:
        return json.dumps(r, ensure_ascii=False, sort_keys=True)
    have = set(map(text, others))  # a set: a long list is compared at every run

    def covered(r: dict) -> bool:
        package = str(r.get("package", ""))
        return text(r) in have or "scope" not in r and (text({"package": package}) in have or text({"scope": package.partition("/")[0]}) in have)
    return sorted({printable(text(r), 400) for r in rules if not covered(r)})


def _less(was: dict, now: dict) -> list[str]:
    """What the new filter no longer blocks."""
    out = [f"不再阻断 {x}" for x in _missing(was.get("block") or [], now["block"])]
    out += [f"新增例外 {x}" for x in _missing(now.get("allow") or [], was.get("allow") or [])]
    out += [f"不再有 {printable(str(k))}" for k in was if k not in KEYS]
    return out + ([f"冷静期从 {was['minAgeDays']} 天改为 {now['minAgeDays']} 天"] if was["minAgeDays"] > now["minAgeDays"] else [])


@named
def _written(path: Path) -> dict:
    return _read(path)[1]


def save(config: Path, out: Path, by: str) -> tuple[int, list[str], list[str]]:
    """Write the configuration with the rules. A file that blocks less than the one before needs a person: a wrong state directory has an empty list, and would open everything.
    Returns (refusals that became rules, what is not blocked, what is blocked no longer, or the exceptions in a first file)."""
    if out.exists() and out.samefile(config):
        raise ValueError("--out 不能是 --config 的文件")
    c = _base(config)
    f = c["filters"][FILTER]
    made, open_ = rules()
    names = {r["package"] for r in made if "[" not in r["package"]}
    open_ += [f"npm:{n}：禁用了，但是配置中的 allow 规则优先，会放过它。删除这条 allow 规则，或由人核对版本" for n in sorted(names) if _allowed(f.get("allow") or [], n)]
    open_ += [f"scope {x}：阻断了，但是配置中的 allow 规则优先，会放过其中的 {'、'.join(through)}。由人核对" for x in sorted({r["scope"] for r in f.get("block") or []})
              if (through := sorted({r.get("scope") or r["package"] for r in f.get("allow") or [] if fnmatchcase((r.get("scope") or r["package"]).lower().partition("/")[0], x.lower())}))]
    f["block"] = [*({"scope": s} for r in f.get("block") or [] for s in _spellings(r["scope"])), *made]
    first = not out.exists()
    less = _less({"minAgeDays": 0} if first else _written(out), f)
    if less and not first:
        if not by:
            raise BlocksLess(less)
        reviewers.require(by, "放宽包代理的规则", *ROLES)
    text = "# 由 component-trust package-proxy-rules 生成，不要手工修改\n" + _json(c) + "\n"
    if not out.parent.exists():
        out.parent.mkdir(parents=True)
        os.chmod(out.parent, 0o755)  # as for the file below, whatever the umask of this account is
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=out.parent, prefix=".new-", delete=False) as t:
        t.write(text)
    os.chmod(t.name, 0o644)  # the proxy reads it under another account
    os.replace(t.name, out)
    return sum("[" not in r["package"] for r in made), open_, less


def arguments(p) -> None:
    p.add_argument("--config", type=Path, required=True, help="管理员维护的 Verdaccio 配置，例如 deploy/services/package-proxy/config.yaml。不会修改它")
    p.add_argument("--out", type=Path, required=True, help="写到这个文件，由 Verdaccio 读取，例如 deploy/services/package-proxy/conf/config.yaml")
    p.add_argument("--by", default="", metavar="PERSON", help="新文件比原来阻断得更少时，由安全人员在终端登录确认")

    def run(a) -> int:
        if a.by:
            reviewers.login(a.by)
        try:
            count, open_, less = save(a.config, a.out, a.by)
        except BlocksLess as e:
            print("新文件会放宽：", *e.less, sep="\n  ", file=sys.stderr)
            raise
        except (OSError, ValueError, KeyError, RuntimeError):
            raise  # the command line ends with 3
        except Exception as e:  # Python would end with 1, which says here that the file was written
            raise RuntimeError(f"没有写入：{type(e).__name__}：{e}") from e
        sys.stdout.reconfigure(errors="backslashreplace")  # the file is there: a terminal that cannot show Chinese must not turn this into 3
        print(f"已写入 {a.out}：{count} 条禁用。重新启动代理后生效")
        for x in less:
            print(f"  放宽：{x}")
        if open_:
            print(f"🟡 有 {len(open_)} 项没有阻断，需要人处理：", *open_, sep="\n  ")
        return 1 if open_ else 0
    p.set_defaults(fn=run)

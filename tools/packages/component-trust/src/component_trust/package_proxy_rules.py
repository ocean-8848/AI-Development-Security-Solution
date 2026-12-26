"""K03 the refused packages as rules of the package proxy (Verdaccio 6). A server applies them and the waiting period, so nobody can change them on their own computer.

The list of refusals has one place, package_check.py. This module writes it into a copy of the configuration of the administrator, see tools/deploy/package-proxy.
What Verdaccio does with a rule was read in its source at 6.11.5 (@verdaccio/package-filter 13.3.2, src/config/parser.ts and src/filtering/matcher.ts):
a range that is not valid semver, or a rule for one version of a package that has a rule for all versions, stops it at the start; an `allow` rule wins over every `block`
rule; a name is compared with its capitals. So a refusal that cannot be a safe rule is not written, and is named instead."""
from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path

import yaml

from human_approval import reviewers
from inspection_runtime.config_files import named
from inspection_runtime.data_types import printable
from .package_check import ANY, ROLES, known, lookup

FILTER = "@verdaccio/package-filter"
NAME = re.compile(r"(@[a-z0-9._-]+/)?[a-z0-9._-]+")
_NUMBER, _LETTERS = r"(?:0|[1-9][0-9]{0,14})", r"[0-9]*[A-Za-z-][0-9A-Za-z-]*"  # 15 digits: a longer number can be more than semver takes
VERSION = re.compile(rf"v?({_NUMBER}\.{_NUMBER}\.{_NUMBER}(?:-(?:{_NUMBER}|{_LETTERS})(?:\.(?:{_NUMBER}|{_LETTERS}))*)?)(?:\+[0-9A-Za-z.-]+)?")


def _spellings(name: str) -> list[str]:
    """The name, and a pattern for the same letters with capitals. package_check keeps lower case, and npm still has a few old packages such as JSONStream."""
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
                open_.append(f"{label}：需要评审，还没有人决定。用 component-trust package accept 或 refuse 决定")
        elif state != "reject":
            continue  # a person suspended it, until a date
        elif eco != "npm":
            open_.append(f"{label}：这个代理只有 npm 的包")
        elif not NAME.fullmatch(name):
            open_.append(f"{label}：名称不能写成规则")
        elif version == ANY:
            whole.add(name)
        elif m := VERSION.fullmatch(version):
            single.add((name, m[1]))
        else:
            open_.append(f"{label}：不是精确的 npm 版本，不能写成规则。改为禁用精确版本或整个包")
    out = [(n, "") for n in whole] + [(n, v) for n, v in single if n not in whole]
    return [{"package": p} | ({"versions": f"={v}"} if v else {}) for n, v in sorted(out) for p in _spellings(n)], sorted(set(open_))


@named
def _base(path: Path) -> dict:
    """The configuration of the administrator. What could take the effect of the rules away, or cannot be judged here, is an error."""
    c = yaml.safe_load(path.read_text("utf-8"))
    f = (c.get("filters") or {}).get(FILTER) if isinstance(c, dict) else None
    if not isinstance(f, dict):
        raise ValueError(f"没有配置过滤器 filters / {FILTER}")
    if type(f.get("minAgeDays")) is not int or f["minAgeDays"] < 1:
        raise ValueError("minAgeDays 要写不小于 1 的整数天数，否则没有冷静期")
    for key in ("allow", "block"):
        if not isinstance(f.get(key) or [], list):
            raise ValueError(f"{key} 要写成列表")
    if any(not isinstance(r, dict) or r.keys() != {"scope"} for r in f.get("block") or []):
        raise ValueError("block 中只能写 scope。单个包用 component-trust package refuse 禁用，名单只有一处")  # a rule for the same name, or a pattern that fits it, would change ours
    for r in f.get("allow") or []:
        if not isinstance(r, dict) or not r.keys() & {"scope", "package"} or not all(re.fullmatch(p, str(r[k])) for k, p in (("scope", r"@[\w.-]+"), ("package", r"(@[\w.-]+/)?[\w.-]+")) if k in r):
            raise ValueError("allow 中只能写完整的 scope 或 package，不能用通配符：看不出它是否放过了禁用的包")
    return c


def _allowed(allow: list[dict], package: str) -> bool:
    """Whether an exception of the administrator is about this package. One with versions counts too: a person compares them."""
    return any(str(r.get("package", "")).lower() == package or str(r.get("scope", "")).lower() == package.partition("/")[0] for r in allow)


def _less(old: dict, new: dict) -> list[str]:
    """What the new file no longer blocks."""
    text = lambda r: json.dumps(r, ensure_ascii=False, sort_keys=True)
    was, now = old["filters"][FILTER], new["filters"][FILTER]
    out = [f"不再阻断 {x}" for x in sorted({text(r) for r in was.get("block") or []} - {text(r) for r in now["block"]})]
    out += [f"新增例外 {x}" for x in sorted({text(r) for r in now.get("allow") or []} - {text(r) for r in was.get("allow") or []})]
    return out + ([f"冷静期从 {was['minAgeDays']} 天改为 {now['minAgeDays']} 天"] if was["minAgeDays"] > now["minAgeDays"] else [])


@named
def _written(path: Path) -> dict:
    c = yaml.safe_load(path.read_text("utf-8"))
    if type(c["filters"][FILTER]["minAgeDays"]) is not int:
        raise ValueError("minAgeDays 不是整数")
    return c


def save(config: Path, out: Path, by: str) -> tuple[int, list[str], list[str]]:
    """Write the configuration with the rules. A file that blocks less than the one before needs a person: a wrong state directory has an empty list, and would open everything.
    Returns (refusals that became rules, what is not blocked, what is blocked no longer)."""
    if out.exists() and out.samefile(config):
        raise ValueError("--out 不能是 --config 的文件")
    c = _base(config)
    f = c["filters"][FILTER]
    made, open_ = rules()
    names = {r["package"] for r in made if "[" not in r["package"]}
    open_ += [f"npm:{n}：禁用了，但是配置中的 allow 规则优先，会放过它。删除这条 allow 规则，或由人核对版本" for n in sorted(names) if _allowed(f.get("allow") or [], n)]
    f["block"] = [*(f.get("block") or []), *made]
    if less := _less(_written(out), c) if out.exists() else []:
        if not by:
            raise ValueError("新文件阻断得更少，没有写入：\n  " + "\n  ".join(less) + "\n先确认状态目录（ADSS_HOME）没有用错。确实要放宽时，加 --by <人员编号>")
        reviewers.require(by, "放宽包代理的规则", *ROLES)
    # JSON is YAML too, and quotes every name: no name turns into a number or a date
    text = "# 由 component-trust package-proxy-rules 生成，不要手工修改\n" + json.dumps(c, ensure_ascii=False, indent=2, default=str) + "\n"
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=out.parent, prefix=".new-", delete=False) as t:
        t.write(text)
    os.chmod(t.name, 0o644)  # the proxy reads it under another account
    os.replace(t.name, out)
    return sum("[" not in r["package"] for r in made), open_, less


def arguments(p) -> None:
    p.add_argument("--config", type=Path, required=True, help="管理员维护的 Verdaccio 配置，例如 deploy/package-proxy/config.yaml。不会修改它")
    p.add_argument("--out", type=Path, required=True, help="写到这个文件，由 Verdaccio 读取，例如 deploy/package-proxy/conf/config.yaml")
    p.add_argument("--by", default="", metavar="PERSON", help="新文件比原来阻断得更少时，由安全人员在终端登录确认")

    def run(a) -> int:
        if a.by:
            reviewers.login(a.by)
        count, open_, less = save(a.config, a.out, a.by)
        print(f"已写入 {a.out}：{count} 条禁用。重新启动代理后生效")
        for x in less:
            print(f"  放宽：{x}")
        if open_:
            print(f"🟡 有 {len(open_)} 项没有阻断，需要人处理：", *open_, sep="\n  ")
        return 1 if open_ else 0
    p.set_defaults(fn=run)

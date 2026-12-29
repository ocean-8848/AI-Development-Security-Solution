"""K26 known vulnerabilities in AI components: the versions in deployment and lock files against a local copy of the public OSV data. A check sends no request."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from inspection_runtime.data_types import printable
from inspection_runtime.finding_output import CRIT, HIGH, LOW, MED, Found, conclude
from inspection_runtime.state_files import path as state_path
from .component_versions import Use, uses
from .vulnerability_records import UPDATED, advice, gateway_table, load, match, span, with_advisories
from .vulnerability_update import SOURCE, coverage, update

STALE_DAYS = 30  # older data cannot show that a version is clean
SEV = {0: MED, 1: LOW, 2: MED, 3: HIGH, 4: CRIT}  # 0: the advisory has no usable rating, so a person looks
NAMES = {0: "未评级", 1: "低", 2: "中", 3: "高", 4: "严重"}


def summary(use: Use, data: dict) -> Found:
    """One finding for one component. For the checks that look at more than versions (deployment, model-gateway)."""
    f = Found()
    if not use.component or not use.version or not (hits := match(use.component.name, use.version, data)):
        return f
    c, worst = use.component, hits[0]
    levels = "、".join(f"{NAMES[s]} {n}" for s in (4, 3, 2, 1, 0) if (n := sum(v["severity"] == s for v in hits)))
    malicious = any(v["id"].startswith("MAL-") for v in hits)
    f.add("V005" if malicious else "V001", CRIT if malicious else SEV[worst["severity"]],
          f"{c.name} {use.version} " + ("被植入恶意代码。隔离主机并更换全部密钥" if malicious else f"有 {len(hits)} 条公开漏洞（{levels}）"), use.file,
          f"{advice(c.name, use.version, data)}。{worst['id']} {worst['summary']}", "CLD-13", use.line)
    return f


def unread(uses: list[Use], data: dict) -> list[str]:
    """The components that could not be compared: the version moves or cannot be read, or there is no data."""
    return list(dict.fromkeys(printable(u.component.name if u.component else "由变量决定的镜像") for u in uses if not u.version or not data["by"].get(u.component.name)))


def days_old(data: dict, now: datetime | None = None) -> int:
    return ((now or datetime.now(timezone.utc)) - datetime.fromisoformat(data["date"])).days


def old_advisories(names: set[str], data: dict) -> list[str]:
    """The same for the advisories of the gateway projects, when one of these components is used."""
    g = data.get("gateways") or {"stale": "", "components": []}
    return [g["stale"]] if g["stale"] and names & set(g["components"]) else []


def names_of(uses: list[Use]) -> set[str]:
    return {u.component.name for u in uses if u.component}


def old(data: dict) -> str:
    """A note for a result that rests on data that is no longer fresh, or nothing."""
    return f"漏洞数据已经 {n} 天没有更新，不能说明版本没有漏洞。运行 configuration-checks component-vulnerabilities update" if (n := days_old(data)) > STALE_DAYS else ""


def brief(path: Path) -> tuple[Found, list[str]]:
    """For the deployment check: one finding for each vulnerable component, one note for all versions that cannot be read."""
    f, data = Found(), load()
    try:
        found, _, broken = uses(path)
    except ValueError as e:  # one file of a type that only the caller knows
        return f, [f"没有比较漏洞：{e}"]
    for u in found:
        f += summary(u, data)
    late = [*filter(None, [old(data)]), *old_advisories(names_of(found), data)]
    if vague := unread(found, data) + broken:
        return f, [f"没有比较漏洞：{'、'.join(vague)}（版本不固定、读不出来或没有数据）。用 configuration-checks component-vulnerabilities check <目录> 查看", *late]
    return f, late


def check(path: Path, data: dict, now: datetime | None = None, limit: int | None = None) -> tuple[Found, list[str]]:
    f = Found()
    found, n, broken = uses(path)
    if not n and not broken:
        raise ValueError("没有找到 Compose、Dockerfile、Kubernetes 清单、依赖文件或锁文件")
    for rel in broken:
        f.add("V002", MED, "无法判断：文件不能解析", rel, "", "CLD-13")
    clean = []
    for u in found:
        if not u.component:
            f.add("V002", MED, "无法判断：镜像名由变量决定", u.file, u.raw, "CLD-13", u.line)
            continue
        c, name = u.component, u.component.name
        gaps = data.get("unusable", {}).get(name, [])
        if not u.version:
            f.add("V002", MED, f"无法判断 {name} 的版本：没有版本，或者版本会变", u.file, u.raw, "CLD-13", u.line)
            continue
        hits = match(name, u.version, data)
        if hits:
            clean.append(f"{name} {u.version}：{advice(name, u.version, data)}")
        if limit and len(hits) > limit:
            clean.append(f"{name} {u.version}：只列出最严重的 {limit} 条，另有 {len(hits) - limit} 条。用 --all 或 --format json 查看全部")
        for v in hits[:limit]:  # the worst are first, so the exit code does not change
            where, fixed = span(v, u.version, c.order)
            bad = v["id"].startswith("MAL-")
            also = f"（{'、'.join(v['aliases'][:2])}）" if v.get("aliases") else ""
            f.add("V005" if bad else "V001", CRIT if bad else SEV[v["severity"]], f"{name} {u.version} " + ("被植入恶意代码" if bad else f"有公开漏洞，评级{NAMES[v['severity']]}"), u.file,
                  f"{v['id']}{also} 受影响 {where}；修复版本 {fixed or '公告没有写'}；" + (f"公告又写明这个分支在 {v['doubt']} 已经修复，请人工确认；" if v.get("doubt") else "")
                  + (f"两个数据库不一致：{v['disputed']} 说受影响，{v['id']} 说不受影响，请人工确认；" if v.get("disputed") else "") + v["summary"], "CLD-13", u.line)
        if not hits and not data["by"].get(name):
            f.add("V003", MED, f"无法判断 {name}：数据中没有这个组件的漏洞记录，不等于没有漏洞", u.file, u.raw, "CLD-13", u.line)
        elif not hits:
            clean.append(f"{name} {u.version}：在 {len(data['by'][name])} 条公告中没有匹配" + (f"；另有 {len(gaps)} 条没有版本信息，不能比较：{'、'.join(gaps[:4])}" if gaps else ""))
    if (age := days_old(data, now)) > STALE_DAYS:
        f.add("V004", MED, f"漏洞数据已经 {age} 天没有更新，不能说明版本没有漏洞", "ai_vulns.json", "运行 configuration-checks component-vulnerabilities update", "CLD-13")
    return f, [f"检查了 {n} 个文件，找到 {len(found)} 处 AI 组件。数据来源 {data['source']}，日期 {data['date'][:10]}，共 {len(data['vulns'])} 条" + ("，包括网关项目自己的公告" if data.get("gateways") else ""), *old_advisories(names_of(found), data), *dict.fromkeys(clean)]




def arguments(p) -> None:
    todo = p.add_subparsers(dest="action", required=True)
    c = todo.add_parser("check", help="检查 Compose、Dockerfile、Kubernetes 清单、依赖文件和锁文件，不发送网络请求")
    c.add_argument("path", type=Path)
    c.add_argument("--data", type=Path, help="漏洞数据文件。默认使用自带的数据和 update 的结果中较新的一份")
    c.add_argument("--format", choices=["text", "json"], default="text")
    c.add_argument("--all", action="store_true", help="列出每个组件的全部公告，不只是最严重的 5 条")
    s = todo.add_parser("list", help="列出认识的组件和每个组件的公告数量")
    s.add_argument("--data", type=Path)
    u = todo.add_parser("update", help="从 OSV 的公开导出重新生成本地数据（约 530 MB 下载）")
    u.add_argument("--source", default=SOURCE, help="https 地址，或者放有 <生态>/all.zip 的目录")
    u.add_argument("--out", type=Path, help="写到这个文件，用 check --data 读取。默认写入状态目录，以后的检查都使用它")
    u.add_argument("--force", action="store_true", help="记录大量减少时仍然更新")

    def run_check(a) -> int:
        found, notes = check(a.path, load(a.data), limit=None if a.all or a.format == "json" else 5)
        return conclude(found, "component-vulnerabilities", str(a.path), a.format, notes)

    def run_list(a) -> int:
        d = load(a.data)
        print("\n".join([f"数据日期 {d['date'][:10]}，共 {len(d['vulns'])} 条，来源 {d['source']}", *coverage(d)]))
        return 0

    def run_update(a) -> int:
        d = update(a.source, a.out, a.force)
        print("\n".join([f"✅ 已写入 {a.out or state_path(UPDATED)}：{len(d['vulns'])} 条，数据日期 {d['date'][:10]}", *coverage(with_advisories(d, gateway_table()))]))
        return 0
    c.set_defaults(fn=run_check)
    s.set_defaults(fn=run_list)
    u.set_defaults(fn=run_update)

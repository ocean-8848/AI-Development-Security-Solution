"""K02 One question after an incident: this component, in this version or with this fingerprint — who has it, on which computer, since when, is it still there,
and which computers did not report, so that nobody knows."""
from __future__ import annotations

import csv
import io
import re
import secrets

from inspection_runtime.data_types import Severity
from inspection_runtime.finding_output import Found, outcome
from inspection_runtime.state_store import emit, now_iso
from . import collector_health, device_registry, report_store, version_ranges

UNSURE = ("unknown", "unpinned", "latest", "")
STATE = {"present": "仍在", "removed": "已移除", "unsure": "不确定"}
FIELDS = {"state": "状态", "match": "匹配", "person": "使用者", "device": "设备", "client": "客户端", "kind": "类型", "name": "组件", "version": "版本", "digest": "内容指纹", "installed": "安装时间",
          "installed_from": "时间依据", "first_seen": "首次上报", "last_seen": "最近上报", "removed": "发现移除", "place": "位置", "account": "本机账号", "note": "说明"}


def split(ref: str) -> tuple[str, str, str | None]:
    """(how to search, value, version or range or None) of `npm:postmark-mcp@^1.0.16`, `pypi:pkg>=1.0,<2`, `@scope/pkg`, `plugin:market/name@1.2` or a fingerprint of at least 12 hex digits."""
    ref = ref.strip()
    if re.fullmatch(r"[0-9a-f]{12,64}", ref):
        return "digest", ref, None
    ref = re.sub(r"^(mcp|skill|client|endpoint|plugin|extension|package|credential):", "", ref)
    if m := re.fullmatch(r"(pypi:[\w.-]+)(?:\[[\w.,-]*\])?\s*((?:[=!~]=|[<>]).+)", ref):  # as pip writes it
        ref = f"{m[1]}@{m[2]}"
    name, at, version = ref.rpartition("@")
    if not name or name.endswith(("/", ":")):  # the only @ belongs to the scope
        name, at, version = ref, "", ""
    if not re.fullmatch(r"[\w@:./ +-]{1,200}", name) or (at and not version):
        raise ValueError(f"看不懂 {ref[:80]!r}。写 名称、名称@版本，或内容指纹（至少 12 位十六进制）")
    if name.startswith("pypi:"):
        name = re.sub(r"[-_.]+", "-", name).lower()
    if version and name.partition(":")[0] in ("npm", "pypi"):
        version_ranges.matcher(name.partition(":")[0], version)
    return "name", name, version or None


def _matcher(version: str):
    """One question for every row. A name without a registry finds packages of npm and of PyPI, and each of them has its own rules for versions."""
    known, wrong = {}, None
    for eco in ("npm", "pypi", ""):
        try:
            known[eco] = version_ranges.matcher(eco, version)
        except ValueError as e:
            known[eco], wrong = (lambda _: None), e
    if wrong and version in UNSURE:  # `name@latest` asks for nothing that a computer could have
        raise wrong

    def of(name: str, found: str) -> bool | None:
        eco = name.partition(":")[0]
        return None if found in UNSURE else known[eco if eco in ("npm", "pypi") else ""](found)
    return of


def affected(ref: str, fresh_hours: float = device_registry.FRESH_HOURS) -> dict:
    how, value, version = split(ref)
    known, failed = device_registry.devices(fresh_hours), report_store.failed_sources()
    strange = collector_health.unconfirmed(known)
    rows, others, here, of = [], set(), set(), _matcher(version) if version else None
    for r in report_store.spans(how, value):
        hit = of(r["name"], r["version"]) if of else True
        if hit is False:
            others.add(r["version"])
            continue
        d = known[r["device"]]
        if r["gone"] is not None:
            state, note = ("removed", "") if r["device"] not in strange else ("unsure", "采集器来源未确认，不能证明已经移除")
        elif d["state"] != "fresh":
            state, note = "unsure", {"revoked": "设备已停用"}.get(d["state"], "设备之后没有上报")
        elif r["last"] < d["last"]:
            state, note = "unsure", "最近一次上报没有读到这个位置"
        else:
            here.add(r["device"])
            state, note = ("present", "") if hit else ("unsure", "组件在，但不知道是不是这个版本")
        rows.append({"state": state, "match": "确定" if hit else "可能（没有锁定版本）" if r["version"] in UNSURE else "可能（不能比较这个版本号）", "person": d["person"], "device": r["device"], "client": r["client"], "kind": r["kind"], "name": r["name"],
                     "version": r["version"], "digest": r["digest"], "installed": report_store.installed_time(r["installed"]), "installed_from": "客户端记录" if r["installed_basis"] == "record" else "文件时间",
                     "first_seen": now_iso(r["first"])[:16], "last_seen": now_iso(r["last"])[:16], "removed": now_iso(r["gone"])[:16] if r["gone"] else "", "place": r["place"], "account": r["account"], "note": note})
    rows.sort(key=lambda x: (list(STATE).index(x["state"]), x["match"] != "确定", x["person"] or "", x["device"], x["place"]))
    unknown = [{"device": d["device"], "person": d["person"], "silent": True, "reason": {"never": "从来没有上报", "silent": f"最近一次上报是 {now_iso(d['last'])[:16]} UTC" if d["last"] else ""}[d["state"]]}
               for d in known.values() if d["state"] in ("never", "silent")]
    unknown += [{"device": d, "person": known[d]["person"], "silent": False, "reason": f"有 {len(x)} 个位置没有读到：{'、'.join(x[:3])}"} for d, x in failed.items() if known[d]["state"] == "fresh" and d not in here]
    unknown += [{"device": d, "person": known[d]["person"], "silent": False, "reason": "采集器来源未确认"} for d in strange - here - failed.keys() if d in known and known[d]["state"] == "fresh"]
    return {"ref": ref, "searched": how, "rows": rows, "unknown": sorted(unknown, key=lambda x: x["device"]), "other_versions": sorted(others),
            "devices": len([d for d in known.values() if d["state"] != "revoked"]), "enrolled": sum(d["enrolled"] for d in known.values()),
            "next": collector_health.next_step() if strange else ""}


def without_names(r: dict) -> dict:
    """The same answer, and nobody in it can be recognised: a number for each computer, that means something only in this answer. The place and the source can hold a name, so they are left out."""
    number = {d: f"设备-{i}" for i, d in enumerate(sorted({x["device"] for x in [*r["rows"], *r["unknown"]]}, key=lambda _: secrets.token_hex(8)), 1)}
    hide = lambda x: x | {"device": number[x["device"]], "person": ""}
    unknown = [hide(x) | {"reason": "没有按时上报" if x["silent"] else "有位置没有读到"} for x in r["unknown"]]
    return r | {"rows": [hide(x) | {"place": "", "account": ""} for x in r["rows"]], "unknown": sorted(unknown, key=lambda x: x["device"])}


def code(r: dict) -> int:
    """0: on no computer, and every computer has reported. 1: a person has to look. 2: it is there. 3: no computer was ever enrolled, so there is nothing to ask yet."""
    return 3 if not r["enrolled"] else 2 if any(x["state"] == "present" and x["match"] == "确定" for x in r["rows"]) else 1 if r["rows"] and any(x["state"] != "removed" for x in r["rows"]) or r["unknown"] else 0


def as_check(r: dict) -> dict:
    """The form of every check in this project, so that ticket systems and ai-asset-registry read it like the others."""
    if not r["enrolled"]:
        return outcome(r["ref"], 1, [], [NOT_READY], affected=[], unknown_devices=[], other_versions=[])
    f = Found()
    for x in r["rows"]:
        if x["state"] != "removed":
            sure = x["state"] == "present" and x["match"] == "确定"
            f.add("A001" if sure else "A002", Severity.HIGH if sure else Severity.MEDIUM, "设备上有这个组件" if sure else "设备上可能有这个组件", x["device"],
                  f"{x['person'] or '没有给出人名'}，{x['client']}，{x['kind']} {x['name']}@{x['version']}，安装于 {x['installed']}", "SCM-18")
    for x in r["unknown"]:
        f.add("A003", Severity.MEDIUM, "设备没有完整上报，不知道有没有", x["device"], f"{x['person'] or '没有给出人名'}：{x['reason']}", "SCM-18")
    return outcome(r["ref"], code(r), f, affected=r["rows"], unknown_devices=r["unknown"], other_versions=r["other_versions"])


def as_csv(r: dict) -> str:
    """One line for each thing to do: a computer that has it, may have it, or has to be asked."""
    lines = [[STATE[x[k]] if k == "state" else x[k] for k in FIELDS] for x in r["rows"]]
    lines += [["未知", "", x["person"], x["device"], *[""] * (len(FIELDS) - 5), x["reason"]] for x in r["unknown"]]
    return table(list(FIELDS.values()), lines)


def table(head: list[str], lines: list[list]) -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(head)
    # A name comes from the computer of somebody else. A spreadsheet runs a cell that starts with one of these
    w.writerows([[f"'{v}" if isinstance(v, str) and v.startswith(("=", "+", "-", "@", "\t")) else v for v in line] for line in lines])
    return out.getvalue()


def announce(r: dict) -> int:
    """One event for each computer that has it now, for the alerts of K16 (UC-33) and their playbook."""
    found = {(x["device"], x["person"], x["client"], f"{x['kind']}:{x['name']}@{x['version']}") for x in r["rows"] if x["state"] == "present" and x["match"] == "确定"}
    for device, person, client, asset in sorted(found):
        emit("endpoint_risk", "shadow", device=device, user=person or "", client=client, asset=asset, severity="high", rules=["AFFECTED"], controls=["SCM-18"])
    return len(found)


NOT_READY = ("还没有初始化：没有登记任何设备，所以没有结论。下一步：endpoint-inventory expected-devices <MDM 导出的清单> --by <管理员>，"
             "再用 endpoint-inventory enroll … 或 endpoint-inventory enrollment-batch issue … 登记设备，步骤见 docs/agent-security.md")


def text(r: dict) -> str:
    if not r["enrolled"]:
        return NOT_READY
    n = {k: len({x["device"] for x in r["rows"] if x["state"] == k}) for k in STATE}
    out = [f"{r['ref']}：仍在 {n['present']} 台，不确定 {n['unsure']} 台，曾经有、已移除 {n['removed']} 台；没有完整上报 {len(r['unknown'])} 台；共 {r['devices']} 台设备"]
    for x in r["rows"]:
        when = f"安装 {x['installed']}（{x['installed_from']}）" + (f"，{x['removed']} UTC 发现已移除" if x["removed"] else "")
        out.append(f"{ {'present': '⛔', 'unsure': '🟡', 'removed': '✅'}[x['state']]} {STATE[x['state']]}  {x['person']}  {x['device']}  {x['client']}  {x['kind']} {x['name']}@{x['version']}  {when}  {x['place']}"
                   + (f"  匹配：{x['match']}" if x["match"] != "确定" else "") + (f"  {x['note']}" if x["note"] else ""))
    out += [f"❓ 未知  {x['person']}  {x['device']}  {x['reason']}" for x in r["unknown"]]
    if r["next"]:
        out.append(f"下一步：{r['next']}")
    if r["other_versions"]:
        out.append(f"另有其他版本，没有列出：{'、'.join(r['other_versions'][:10])}")
    return "\n".join(out)

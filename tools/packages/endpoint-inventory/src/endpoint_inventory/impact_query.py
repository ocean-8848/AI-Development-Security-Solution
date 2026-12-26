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
from . import device_registry, report_store

UNSURE = ("unknown", "unpinned", "latest", "")
STATE = {"present": "仍在", "removed": "已移除", "unsure": "不确定"}
FIELDS = {"state": "状态", "match": "匹配", "person": "使用者", "device": "设备", "client": "客户端", "kind": "类型", "name": "组件", "version": "版本", "digest": "内容指纹", "installed": "安装时间",
          "installed_from": "时间依据", "first_seen": "首次上报", "last_seen": "最近上报", "removed": "发现移除", "place": "位置", "account": "本机账号", "note": "说明"}


def split(ref: str) -> tuple[str, str, str | None]:
    """(how to search, value, version or None) of `npm:postmark-mcp@1.0.16`, `@scope/pkg`, `plugin:market/name@1.2` or a fingerprint of at least 12 hex digits."""
    ref = ref.strip()
    if re.fullmatch(r"[0-9a-f]{12,64}", ref):
        return "digest", ref, None
    ref = re.sub(r"^(mcp|skill|client|endpoint|plugin|extension|package|credential):", "", ref)
    name, at, version = ref.rpartition("@")
    if not name or name.endswith(("/", ":")):  # the only @ belongs to the scope
        name, at, version = ref, "", ""
    if not re.fullmatch(r"[\w@:./ +-]{1,200}", name) or (at and not version):
        raise ValueError(f"看不懂 {ref[:80]!r}。写 名称、名称@版本，或内容指纹（至少 12 位十六进制）")
    if name.startswith("pypi:"):
        name = re.sub(r"[-_.]+", "-", name).lower()
    return "name", name, version or None


def affected(ref: str, fresh_hours: float = device_registry.FRESH_HOURS) -> dict:
    how, value, version = split(ref)
    known, failed = device_registry.devices(fresh_hours), report_store.failed_sources()
    rows, others = [], set()
    for r in report_store.spans(how, value):
        unsure = r["version"] in UNSURE
        if version and r["version"] != version and not unsure:
            others.add(r["version"])
            continue
        d = known[r["device"]]
        if r["gone"] is not None:
            state, note = "removed", ""
        elif d["state"] != "fresh":
            state, note = "unsure", {"revoked": "设备已停用"}.get(d["state"], "设备之后没有上报")
        elif r["last"] < d["last"]:
            state, note = "unsure", "最近一次上报没有读到这个位置"
        else:
            state, note = "present", ""
        rows.append({"state": state, "match": "可能（没有锁定版本）" if version and unsure else "确定", "person": d["person"], "device": r["device"], "client": r["client"], "kind": r["kind"], "name": r["name"],
                     "version": r["version"], "digest": r["digest"], "installed": report_store.installed_time(r["installed"]), "installed_from": "客户端记录" if r["installed_basis"] == "record" else "文件时间",
                     "first_seen": now_iso(r["first"])[:16], "last_seen": now_iso(r["last"])[:16], "removed": now_iso(r["gone"])[:16] if r["gone"] else "", "place": r["place"], "account": r["account"], "note": note})
    rows.sort(key=lambda x: (list(STATE).index(x["state"]), x["match"] != "确定", x["person"] or "", x["device"], x["place"]))
    hit = {x["device"] for x in rows if x["state"] == "present"}
    unknown = [{"device": d["device"], "person": d["person"], "silent": True, "reason": {"never": "从来没有上报", "silent": f"最近一次上报是 {now_iso(d['last'])[:16]} UTC" if d["last"] else ""}[d["state"]]}
               for d in known.values() if d["state"] in ("never", "silent")]
    unknown += [{"device": d, "person": known[d]["person"], "silent": False, "reason": f"有 {len(x)} 个位置没有读到：{'、'.join(x[:3])}"} for d, x in failed.items() if known[d]["state"] == "fresh" and d not in hit]
    return {"ref": ref, "searched": how, "rows": rows, "unknown": sorted(unknown, key=lambda x: x["device"]), "other_versions": sorted(others),
            "devices": len([d for d in known.values() if d["state"] != "revoked"])}


def without_names(r: dict) -> dict:
    """The same answer, and nobody in it can be recognised: a number for each computer, that means something only in this answer. The place and the source can hold a name, so they are left out."""
    number = {d: f"设备-{i}" for i, d in enumerate(sorted({x["device"] for x in [*r["rows"], *r["unknown"]]}, key=lambda _: secrets.token_hex(8)), 1)}
    hide = lambda x: x | {"device": number[x["device"]], "person": ""}
    unknown = [hide(x) | {"reason": "没有按时上报" if x["silent"] else "有位置没有读到"} for x in r["unknown"]]
    return r | {"rows": [hide(x) | {"place": "", "account": ""} for x in r["rows"]], "unknown": sorted(unknown, key=lambda x: x["device"])}


def code(r: dict) -> int:
    """0: on no computer, and every computer has reported. 1: a person has to look. 2: it is there."""
    return 2 if any(x["state"] == "present" and x["match"] == "确定" for x in r["rows"]) else 1 if r["rows"] and any(x["state"] != "removed" for x in r["rows"]) or r["unknown"] or not r["devices"] else 0


def as_check(r: dict) -> dict:
    """The form of every check in this project, so that ticket systems and ai-asset-registry read it like the others."""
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
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(FIELDS.values())
    lines = [[STATE[x[k]] if k == "state" else x[k] for k in FIELDS] for x in r["rows"]]
    lines += [["未知", "", x["person"], x["device"], *[""] * (len(FIELDS) - 5), x["reason"]] for x in r["unknown"]]
    # A name comes from the computer of somebody else. A spreadsheet runs a cell that starts with one of these
    w.writerows([[f"'{v}" if isinstance(v, str) and v.startswith(("=", "+", "-", "@", "\t")) else v for v in line] for line in lines])
    return out.getvalue()


def announce(r: dict) -> int:
    """One event for each computer that has it now, for the alerts of K16 (UC-33) and their playbook."""
    found = {(x["device"], x["person"], x["client"], f"{x['kind']}:{x['name']}@{x['version']}") for x in r["rows"] if x["state"] == "present" and x["match"] == "确定"}
    for device, person, client, asset in sorted(found):
        emit("endpoint_risk", "shadow", device=device, user=person or "", client=client, asset=asset, severity="high", rules=["AFFECTED"], controls=["SCM-18"])
    return len(found)


def text(r: dict) -> str:
    n = {k: len({x["device"] for x in r["rows"] if x["state"] == k}) for k in STATE}
    out = [f"{r['ref']}：仍在 {n['present']} 台，不确定 {n['unsure']} 台，曾经有、已移除 {n['removed']} 台；没有完整上报 {len(r['unknown'])} 台；共 {r['devices']} 台设备"]
    for x in r["rows"]:
        when = f"安装 {x['installed']}（{x['installed_from']}）" + (f"，{x['removed']} UTC 发现已移除" if x["removed"] else "")
        out.append(f"{ {'present': '⛔', 'unsure': '🟡', 'removed': '✅'}[x['state']]} {STATE[x['state']]}  {x['person']}  {x['device']}  {x['client']}  {x['kind']} {x['name']}@{x['version']}  {when}  {x['place']}"
                   + (f"  匹配：{x['match']}" if x["match"] != "确定" else "") + (f"  {x['note']}" if x["note"] else ""))
    out += [f"❓ 未知  {x['person']}  {x['device']}  {x['reason']}" for x in r["unknown"]]
    if r["other_versions"]:
        out.append(f"另有其他版本，没有列出：{'、'.join(r['other_versions'][:10])}")
    if not r["devices"]:
        out.append("还没有登记设备，所以没有结论")
    return "\n".join(out)

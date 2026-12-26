"""K02 One question after an incident: this component, in this version or with this fingerprint — who has it, on which computer, since when, is it still there,
and which computers did not report, so that nobody knows."""
from __future__ import annotations

import csv
import io
import secrets
import time
from collections import defaultdict

from inspection_runtime.data_types import Severity
from inspection_runtime.finding_output import Found, outcome
from inspection_runtime.state_store import emit, now_iso, sha, timestamp
from . import browser_extensions, collector_health, component_reference, device_registry, report_store, snapshot_history, version_ranges
from .client_catalog import MCP_READ
from .snapshot_inventory import FLEET_TABLES, label

UNSURE = ("unknown", "unpinned", "latest", "")
STATE = {"present": "仍在", "removed": "已移除", "unsure": "不确定"}
FIELDS = {"state": "状态", "match": "匹配", "person": "使用者", "device": "设备", "client": "客户端", "kind": "类型", "name": "组件", "version": "版本", "digest": "内容指纹", "installed": "安装时间",
          "installed_from": "时间依据", "first_seen": "首次上报", "last_seen": "最近上报", "removed": "发现移除", "place": "位置", "account": "本机账号", "note": "说明"}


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


def _match(hit: bool | None, version: str) -> str:
    return "确定" if hit else "可能（没有锁定版本）" if version in UNSURE else "可能（不能比较这个版本号）"


def _with_fleet(q: component_reference.Question, of, collected: list[tuple[dict, dict | None]], known: dict, fresh_hours: float) -> tuple[list[dict], set[str], dict[str, str], set[str], set[str]]:
    """(rows, other versions, computer -> why Fleet cannot say no, computers with a result, clients whose place no collector reads) from the results of Fleet. `collected`: what the collectors said about the same name, each with its row in the answer.
    The collector says more: an item that it has too gets no second row, and one that it saw go later is gone."""
    tables, items = snapshot_history.fleet_sightings()
    recent = lambda t: time.time() - t <= fresh_hours * 3600
    same = lambda name: label(name, sha(name)).lower()
    wanted, found, others, blind = {x for name in q.names for x in (name.lower(), same(name))}, [], set(), set()
    extensions = {name: version and _matcher(version) for name, version in q.extensions.items()}
    collectors = defaultdict(list)  # by what a twin has in common, so that each computer is looked at once
    for r, row in collected:
        collectors[r["device"], r["client"].replace(" ", "-"), r["kind"], same(r["name"])].append((r, row))
    for x in items if q.how == "name" else ():
        kind, _, rest = x["key"].partition(":")
        name, _, version = rest.rpartition("@")
        if name in extensions:
            ask = extensions[name]
        elif any(name.lower() == w or name.lower().endswith((f":{w}", f"/{w}")) for w in wanted):
            ask = of
        else:
            continue
        now, hit = x["last"] and x["device"] in tables and recent(x["seen"]), ask(name, version) if ask else True
        twins = [(r, row) for r, row in collectors[x["device"], x["client"], kind, name.lower()] if r["version"] in (version, "unknown") or version == "unknown"]
        there = [(r, row) for r, row in twins if r["gone"] is None]
        if here := [(r, row) for r, row in there if version in ("unknown", r["version"])]:
            for r, row in here:  # the collector is silent or could not read the place, and Fleet has seen it since
                if row and row["state"] == "unsure" and row["match"] == "确定" and now and x["seen"] > r["last"] and known[x["device"]]["state"] != "revoked":
                    row |= {"state": "present", "last_seen": now_iso(x["seen"])[:16], "note": "采集器之后没有读到，Fleet 看到它还在"}
            continue
        if not there and any(r["gone"] >= x["seen"] for r, _ in twins):
            continue
        if hit is False:
            others.add(version)
            continue
        if now and hit and known.get(x["device"], {}).get("state") != "revoked" and (row := next((row for _, row in there if row and row["version"] == "unknown"), None)):
            row |= {"version": version, "match": "确定", "state": "present", "last_seen": max(row["last_seen"], now_iso(x["seen"])[:16]), "note": "版本来自 Fleet"}
            continue
        # It is in a client that the collector does not read, or the collector of this computer answers and has never had it
        if kind == "mcp" and x["client"] not in MCP_READ or kind in ("mcp", "extension") and not collectors[x["device"], x["client"], kind, name.lower()] and known.get(x["device"], {}).get("state") == "fresh":
            blind.add(x["client"])
        note = "设备已退出清单" if x["device"] not in tables else "最近一次 Fleet 的结果中没有它。Fleet 不能证明已经移除" if not x["last"] else "Fleet 的结果太旧，或没有时间" if not now else "" if hit else "组件在，但不知道是不是这个版本"
        found.append({"state": "unsure" if note else "present", "match": _match(hit, version), "person": known.get(x["device"], x).get("person", x["user"]), "device": x["device"], "client": x["client"], "kind": kind, "name": name, "version": version,
                      "digest": "", "installed": "不知道", "installed_from": "Fleet 没有给出", "first_seen": now_iso(x["first"])[:16], "last_seen": now_iso(x["seen"])[:16], "removed": "", "place": "导入的批次", "account": "", "note": note})
    why = {}
    for d, seen in tables.items():
        missing, old = [t for t in FLEET_TABLES if t not in seen], [t for t, at in seen.items() if not at or not recent(timestamp(at))]
        why[d] = "，".join([f"Fleet 没有 {'、'.join(missing)} 的结果"] * bool(missing) + [f"Fleet 的 {'、'.join(old)} 结果太旧，或没有时间"] * bool(old)
                          + ["Fleet 不能按内容指纹查" if q.how == "digest" else "Fleet 没有看到它，但 Fleet 不看全部位置"] * bool(seen))
    return found, others, why, {d for d, seen in tables.items() if seen}, blind


def affected(ref: str, fresh_hours: float = device_registry.FRESH_HOURS) -> dict:
    q = component_reference.read(ref)
    known, failed = device_registry.devices(fresh_hours), report_store.failed_sources()
    strange = collector_health.unconfirmed(known)
    rows, collected, others, here, of = [], [], set(), set(), _matcher(q.version) if q.version else None
    for r in (r for name in q.names for r in report_store.spans(q.how, name)):
        hit = of(r["name"], r["version"]) if of else True
        if hit is False:
            others.add(r["version"])
            collected.append((r, None))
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
        rows.append({"state": state, "match": _match(hit, r["version"]), "person": d["person"], "device": r["device"], "client": r["client"], "kind": r["kind"], "name": r["name"],
                     "version": r["version"], "digest": r["digest"], "installed": report_store.installed_time(r["installed"]), "installed_from": "客户端记录" if r["installed_basis"] == "record" else "文件时间",
                     "first_seen": now_iso(r["first"])[:16], "last_seen": now_iso(r["last"])[:16], "removed": now_iso(r["gone"])[:16] if r["gone"] else "", "place": r["place"], "account": r["account"], "note": note})
        collected.append((r, rows[-1]))
    more, versions, why, asked, blind = _with_fleet(q, of, collected, known, fresh_hours)
    rows += more
    others |= versions
    seen_now = {x["device"] for x in rows if x["state"] == "present"}
    rows.sort(key=lambda x: (list(STATE).index(x["state"]), x["match"] != "确定", x["person"] or "", x["device"], x["place"]))
    unknown = [{"device": d["device"], "person": d["person"], "silent": True, "reason": {"never": "从来没有上报", "silent": f"最近一次上报是 {now_iso(d['last'])[:16]} UTC" if d["last"] else ""}[d["state"]]}
               for d in known.values() if d["state"] in ("never", "silent")]
    unknown += [{"device": d, "person": known[d]["person"], "silent": False, "reason": f"有 {len(x)} 个位置没有读到：{'、'.join(x[:3])}"} for d, x in failed.items() if known[d]["state"] == "fresh" and d not in here | seen_now]
    unknown += [{"device": d, "person": known[d]["person"], "silent": False, "reason": "采集器来源未确认"} for d in strange - here - seen_now - failed.keys() if d in known and known[d]["state"] == "fresh"]
    unnamed = defaultdict(list)
    for x in report_store.unreadable():
        if q.can_be(x) and known[x["device"]]["state"] == "fresh" and x["device"] not in seen_now:
            unnamed[x["device"]].append(f"{x['place']}（{x['problem']}）")
    # A computer that only Fleet knows, or whose collector is silent: found now, or not known. A collector that answers says more than Fleet
    open_ = {d: f"没有采集器的上报，{x}" for d, x in why.items() if d not in seen_now and known.get(d, {"state": "never"})["state"] in ("never", "silent")}
    # Nothing found is "on no computer" only when the question says what it is about: component_reference
    silent = q.silent or ((component_reference.NO_DIGEST if q.how == "digest" else component_reference.NOT_SAID) if q.unsaid and not (q.how == "digest" and collected) else "")
    if not silent and any(browser_extensions.is_one(x["kind"], x["name"]) for x in more):  # Fleet has seen one with this identifier, so it is one
        silent = component_reference.BROWSER
    if not silent and blind:
        silent = f"Fleet 在采集器没有读的位置看到了它（{'、'.join(sorted(blind))}）"
    if silent:
        about = {d: why.get(d, "Fleet 没有这台设备的结果") for d in known} if silent in (component_reference.BROWSER, component_reference.DISPLAY) else why
        open_ |= {d: "，".join(x for x in (silent, about.get(d)) if x) for d, x in known.items() if x["state"] == "fresh" and d not in seen_now}
    for d, x in unnamed.items():
        open_[d] = "，".join(filter(None, (open_.get(d), f"有 {len(x)} 个组件看不出是什么：{'、'.join(x[:3])}")))
    unknown = [x | {"reason": f"{x['reason']}，{open_.pop(x['device'])}"} if x["device"] in open_ else x for x in unknown if not (x["silent"] and x["device"] in seen_now)]
    unknown += [{"device": d, "person": known.get(d, {"person": ""})["person"], "silent": False, "reason": x} for d, x in open_.items()]
    return {"ref": ref, "searched": q.how, "rows": rows, "unknown": sorted(unknown, key=lambda x: x["device"]), "other_versions": sorted(others),
            "devices": len([d for d in known.values() if d["state"] != "revoked"]) + len(why.keys() - known.keys()), "enrolled": sum(d["enrolled"] for d in known.values()) + len({x for x in asked if not known.get(x, {}).get("enrolled")}),
            "note": NO_DIGEST * (not rows) if q.how == "digest" else HOW_TO_ASK if q.unsaid or silent in (component_reference.CLIENT, component_reference.PLUGIN, component_reference.DISPLAY, component_reference.OWN_NAME)
            else DISPLAY_NAMES if q.extension and not (q.extensions and silent) else q.covers if not silent and not seen_now else "",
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
    return outcome(r["ref"], code(r), f, affected=r["rows"], unknown_devices=r["unknown"], other_versions=r["other_versions"], note=r["note"])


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


DISPLAY_NAMES = "没有按显示名称查浏览器和编辑器的插件。编辑器插件写 editor:发布者.名称，浏览器插件写 browser:编号"
HOW_TO_ASK = ("没有找到时，只有写清楚查的是什么，才能回答“没有”。写 npm:包名、pypi:包名、plugin:市场/名称、editor:发布者.名称、client:Claude-Code，或内容指纹。"
              "mcp:名称 和 skill:名称 只能用来找，没有找到时不回答“没有”：名称是使用者自己写的，用 npx 或 uvx 启动的 MCP 服务按包名记录。这样的服务写 npm: 或 pypi: 加包名，Skill 和本机的 MCP 服务写内容指纹。"
              "浏览器插件写 browser:编号，采集器不读浏览器，所以也不回答“没有”。不能按显示名称或网址查")
NO_DIGEST = "没有上报过这个内容指纹，但不能说没有。只有 Skill、插件和本机的 MCP 配置有内容指纹。查软件包和编辑器插件时，写名称和版本"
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
    if r["note"]:
        out.append(f"说明：{r['note']}")
    if r["next"]:
        out.append(f"下一步：{r['next']}")
    if r["other_versions"]:
        out.append(f"另有其他版本，没有列出：{'、'.join(r['other_versions'][:10])}")
    return "\n".join(out)

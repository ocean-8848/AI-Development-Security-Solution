"""K02 Exported results of Fleet (fleetdm.com, osquery) as snapshots, so that Windows computers and browser extensions are in the inventory too. A file only: no connection to Fleet.

The queries are in examples/fleetdm-queries.sql. Read in the repository fleetdm/fleet on 2026-12-26 (commit f1df007):
  schema/tables/ai_tools.yml, orbit/pkg/table/ai_tools/tables.go    columns of ai_tools for macOS, Windows and Linux; `detail` is JSON with `command` and `args` (a JSON list in a text)
  schema/osquery_fleet_schema.json                                  chrome_extensions, vscode_extensions, system_info.hardware_serial
  docs/API/rest-api.md, "Get report data"                           {report_clipped, count, results: [{host_id, host_name, last_fetched, columns}]}; errors of a computer are not in it
  cmd/fleetctl/fleetctl/query_output.go                             `fleetctl report`: one line for each computer, {host, rows, error}, without a time
Fleet does not look everywhere and does not say where it could not look. So what is not in its result is not known: a computer of Fleet is never `complete`."""
from __future__ import annotations

import json
import re
from pathlib import Path

from inspection_runtime.data_types import printable
from inspection_runtime.state_store import now_iso, sha, timestamp
from security_policies.package_reference import package_name, packages_of, published
from .browser_extensions import stored
from .component_inventory import unique_object
from .device_registry import FRESH_HOURS
from .snapshot_history import BatchRefused
from .snapshot_inventory import FLEET_TABLES, label, version_label

LIMIT = 200_000_000
QUERIES = "用 examples/fleetdm-queries.sql 中的查询，导出 JSON"
KINDS = {"mcp_server": "mcp", "ide_plugins": "extension", "browser_extension": "extension", "agents": "client", "apps": "client"}
# The names of Fleet for what the collector and the local inventory name in another way. Every other name stays
CLIENTS = {"claude-code": "Claude-Code", "claude-desktop": "Claude-Desktop", "codex": "Codex", "cursor": "Cursor", "windsurf": "Windsurf", "vscode": "VS-Code", "gemini": "Gemini-CLI", "gemini-cli": "Gemini-CLI",
           "opencode": "OpenCode", "openclaw": "OpenClaw", "continue": "Continue", "aider": "Aider", "goose": "Goose", "trae": "Trae"}


def _answers(path: Path) -> tuple[list[tuple[str, str | None, dict]], int]:
    """((host, time or None in the form that has none, columns) of every row, computers with an error or without a row) of one file."""
    with path.open("rb") as f:
        raw = f.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise BatchRefused(f"Fleet 的结果 {path} 过大")
    try:
        text = raw.decode("utf-8-sig")
        try:
            docs = [json.loads(text, object_pairs_hook=unique_object)]
        except json.JSONDecodeError:
            docs = [json.loads(line, object_pairs_hook=unique_object) for line in text.split("\n") if line.strip()]
        if len(docs) == 1 and "results" in docs[0]:
            d = docs[0]
            if d["report_clipped"] is not False:
                raise BatchRefused(f"{path}：Fleet 截断了这份报告，不知道少了哪些设备。调大 report_cap，或用 fleetctl report 导出")
            if d["count"] != len(d["results"]):
                raise BatchRefused(f"{path}：共 {int(d['count'])} 行，只有 {len(d['results'])} 行。导出时不写 per_page 和 page")
            found, failed = [(str(r["host_id"]), str(r["last_fetched"]), r["columns"]) for r in d["results"]], 0
        elif docs:
            found = [(str(d["host"]), None, x) for d in docs for x in d["rows"] or [] if not d.get("error")]
            failed = sum(bool(d.get("error")) or not d["rows"] for d in docs)
        else:
            raise ValueError("empty")
        for _, _, x in found:
            if x["source_table"] not in FLEET_TABLES or "hardware_serial" not in x or not all(v is None or isinstance(v, str) for v in x.values()):
                raise ValueError("columns")
    except BatchRefused:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError):  # OverflowError: a count of Infinity
        raise BatchRefused(f"{path} 不是能读懂的 Fleet 结果。{QUERIES}") from None
    return [(h, t, {k: v or "" for k, v in x.items()}) for h, t, x in found], failed


def _name(text: str) -> str:
    return label(text, sha(text))


def _client(text: str) -> str:
    text = text.lower().replace("_", "-")
    return CLIENTS.get(text) or (text if re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,60}", text) else "unknown")


def _asset(client: str, kind: str, name: str, version: str) -> dict:
    return dict(client=client, kind=kind, name=name, version=version_label(version), source="fleet")


def _browser(browser: str, identifier: str, version: str) -> dict:
    return _asset(_client(browser), "extension", stored(identifier), version)


def _read(x: dict) -> tuple[dict | None, str]:
    """(asset, why there is none) of one row. Both empty: the computer answered that it found nothing."""
    get = lambda k: x.get(k, "")
    if x["source_table"] == "chrome_extensions":
        return (_browser(get("browser_type"), get("identifier"), get("version")), "") if get("identifier") else (None, "no-identifier" if get("browser_type") else "")
    if x["source_table"] == "vscode_extensions":
        return (_asset(_client(get("vscode_edition")), "extension", _name(get("name").lower()), get("version")), "") if get("name") else (None, "no-identifier" if get("vscode_edition") else "")
    if not get("type"):
        return None, ""
    if not (kind := KINDS.get(get("type"))):
        return None, "ignored"
    if kind == "client":
        if get("type") == "agents" and get("confidence") != "100":  # below 100 Fleet guesses from the files that it saw
            return None, "unsure-agent"
        product = _client(get("name") if get("type") == "agents" else get("identifier"))
        name = _name(get("name")) if product == "unknown" else product
        return _asset(product, "client", name, get("version")), ""
    if get("type") == "browser_extension":
        return _browser(get("source"), get("identifier"), get("version")), ""
    if kind == "extension":
        return _asset(_client(get("source")), kind, _name(get("identifier").lower()), get("version")), ""
    try:
        args = json.loads(get("args") or "[]")
    except (ValueError, RecursionError):
        args = []
    # The same name as the collector gives: the package and its version. Without a package only the name is known: a digest needs the whole definition, which Fleet does not give
    packages, _, perhaps = packages_of({"command": get("command"), "args": args if isinstance(args, list) else []})
    package = packages[0] if packages else None
    if package and published(package[1]) and package not in perhaps:  # a sighting says that it is there, and of a candidate nobody can say that
        return _asset(_client(get("source")), kind, _name(package_name(package[0], package[1])), package[2] or "unpinned"), ""
    return _asset(_client(get("source")), kind, _name(get("name")), "unknown"), ""


def merge(raw: dict, files: list[Path], observed: str | None) -> list[str]:
    """Add the results to the snapshots of a batch, and return what a person has to know. What a snapshot has already stays as it is: it says more than Fleet."""
    now = timestamp(observed) if observed else timestamp(now_iso())
    found: dict[str, dict[str, list[tuple[str, dict]]]] = {}
    failed, nameless, ignored = 0, set(), 0
    for path in files:
        answers, n = _answers(path)
        failed += n
        for host, at, x in answers:
            serial = x["hardware_serial"].strip()
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}", serial):
                nameless.add(host)
                continue
            try:
                seen = timestamp(at) if at is not None else now if observed else None
            except (ValueError, TypeError, OverflowError):
                raise BatchRefused(f"{path}：last_fetched 不是时间") from None
            if seen and seen > now:
                raise BatchRefused(f"{path} 中有晚于 --observed 的结果。--observed 写导出的时间")
            found.setdefault(serial, {}).setdefault(x["source_table"], []).append((now_iso(seen) if seen else "", x))
    if outside := sorted(found.keys() - set(raw["expected"])):
        raise BatchRefused(f"Fleet 有 {len(outside)} 台设备不在 expected 中：{'、'.join(outside[:20])}。在范围内的写进 expected，其他的在 Fleet 中按 fleet_id 筛掉")
    given = {t for tables in found.values() for t in tables}
    snapshots = {s["device"]: s for s in raw["snapshots"]}
    for device, tables in sorted(found.items()):
        if device not in snapshots:
            raw["snapshots"].append(snapshots.setdefault(device, dict(device=device, coverage="partial", assets=[])))
        s = snapshots[device]
        problems = s.setdefault("problems", [])
        s["fleet"] = {t: min(at for at, _ in xs) for t, xs in sorted(tables.items())}  # the oldest: never newer than it is
        same = lambda a: (a["client"], a["kind"], a["name"])
        there: dict[tuple, dict[str, list[dict]]] = {}
        for a in s["assets"]:
            if isinstance(a, dict) and {"client", "kind", "name", "version"} <= a.keys():  # inventory() reports the others
                a.pop("fleet", None)  # only this import says what Fleet has seen
                there.setdefault(same(a), {}).setdefault(a["version"], []).append(a)
        assets, told = [], set()
        for t, at, x in ((t, at, x) for t, xs in tables.items() for at, x in xs):
            a, why = _read(x)
            if a:
                assets.append((a, t, at))
            elif why == "ignored":
                ignored += 1
            elif why and (item := (_name(x.get("name") or "unknown"), why)) not in told:
                told.add(item)
                problems.append(dict(client="Fleet", kind="agent" if why == "unsure-agent" else "extension", item=item[0], reason=why))
        for a, t, at in sorted(assets, key=lambda x: x[0]["version"] == "unknown"):  # a row that knows the version comes first
            versions = there.setdefault(same(a), {})
            if a["version"] not in versions and not (versions and a["version"] == "unknown"):
                versions[a["version"]] = [a]
                s["assets"].append(a)
                s["coverage"] = "partial"
            for has in versions.get(a["version"]) or [y for x in versions.values() for y in x]:  # each sighting keeps its own time: two tables are asked at different times
                has.setdefault("fleet", {})[t] = max(has.get("fleet", {}).get(t, ""), at)
        for t in sorted(given | {"ai_tools"}):
            seen = s["fleet"].get(t)
            if why := "no-result" if seen is None else "no-time" if not seen else "old-result" if now - timestamp(seen) > FRESH_HOURS * 3600 else "":
                problems.append(dict(client="Fleet", kind="table", item=t, reason=why))
    return [text for n, text in ((failed, f"{failed} 台设备在 Fleet 中出错或没有返回行，仍算不知道。在文件中按 host 查是哪些"),
                                 (len(nameless), f"{len(nameless)} 台设备没有可用的序列号，没有导入"), (ignored, f"{ignored} 行是不导入的类型，已略过"),
                                 (len(FLEET_TABLES) - len(given), f"没有 {'、'.join(t for t in FLEET_TABLES if t not in given)} 的结果，这部分不知道")) if n]

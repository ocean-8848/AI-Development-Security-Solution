"""K02 and K30 together: a computer has a coding agent, and the gateway has never heard of the person; or a client points at an address that is not the gateway.

It compares names and counts only. It says that somebody should look, not that somebody did something wrong: a person can be on holiday."""
from __future__ import annotations

import csv
import io
import ipaddress
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from conversation_records.conversation_sessions import pseudonym
from inspection_runtime.finding_output import HIGH, LOW, MED, Found
from inspection_runtime.state_store import Audit, timestamp
from security_policies.service_catalog import service
from . import device_registry, endpoint_alerts, report_store

CODING = {"Claude Code", "Codex", "Gemini CLI", "OpenCode", "Qwen Code", "Cursor", "Windsurf", "Aider", "Continue", "Trae", "CodeBuddy", "ZCode", "OpenClaw", "Goose"}
RULES = ("B001", "B002", "B003")


def usage(days: float, file: Path | None = None) -> tuple[Counter, str, set[str]]:
    """(requests of each person, where that comes from, pseudonyms in the records that belong to nobody in the list of devices).
    From the audit log: calls of our own gateway, which names the person, and imported records of LiteLLM, which have a pseudonym. Or from an export: CSV with user and, if there is one, requests."""
    if file:
        r = csv.DictReader(io.StringIO(file.read_text("utf-8-sig")))
        if "user" not in (r.fieldnames or []):
            raise ValueError(f"{file} 需要 user 列")
        out: Counter = Counter()
        for x in r:
            n = (x.get("requests") or "1").strip()
            if not n.isdigit():
                raise ValueError(f"{file} 第 {r.line_num} 行的 requests 不是整数")
            out[(x["user"] or "").strip().lower()] += int(n)
        return +out, str(file), set()
    since = time.time() - days * 86400
    # The pseudonym is made with the key of this state directory, so only here it can be made again for the people that we know. Whoever the others are, nobody can say
    people = {pseudonym(form): p.lower() for d in device_registry.devices().values() if (p := d["person"]) for form in (p, p.lower())}
    out, strangers = Counter(), set()
    for e in Audit().read():
        if e.get("event") == "model_call" and e.get("component") == "modelgw" and timestamp(e["time"]) >= since:
            out[str(e.get("user") or "").lower()] += 1
        elif e.get("event") == "gateway_use" and e.get("component") == "gwlog" and timestamp(e.get("called_at") or e["time"]) >= since:
            who = str(e.get("subject") or "")
            if who in people:
                out[people[who]] += 1
            else:
                strangers.add(who)
    return out, "本机的审计日志（自研网关和导入的 LiteLLM 记录）", strangers


def _local(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def check(gateways: list[str], used: Counter, source: str, fresh_hours: float = device_registry.FRESH_HOURS, strangers: set[str] = frozenset()) -> tuple[Found, list[str], list[dict]]:
    """`gateways`: every address of the company gateway. (findings, notes, the same findings for the alerts).
    `strangers`: pseudonyms that belong to nobody we know. While there are some, a person without records may be one of them, so the answer is "not known" and not "never used it"."""
    ours = {(urlsplit(g if "://" in g else f"https://{g}").hostname or "").lower() for g in gateways}
    if "" in ours:
        raise ValueError("网关地址无效")
    known, f, flags = device_registry.devices(fresh_hours), Found(), []

    def add(rule, severity, title, device, subject, control):
        f.add(rule, severity, title, device, f"{known[device]['person']}：{subject}", control)
        if severity >= MED:
            flags.append({"rule": rule, "device": device, "user": known[device]["person"], "subject": subject, "severity": severity.name.lower()})

    on: dict[str, set[str]] = {}
    for r in report_store.present(("endpoint", "key", "client")):
        d = r["device"]
        if known[d]["state"] == "revoked":
            continue
        if r["kind"] == "endpoint" and r["name"] not in ours and not _local(r["name"]):
            what = service(r["name"])
            add("B001", HIGH, "客户端的请求地址不是公司网关", d, f"{r['client']} → {r['name']}（{what['app'] if what else '目录中没有这个域名，可能是中转站'}）", "CLD-42")
        elif r["kind"] == "key":
            add("B002", HIGH, "电脑上有模型提供商的密钥", d, f"{r['name']}，在 {r['place']}", "CLD-42")
        elif r["kind"] == "client" and r["client"] in CODING:
            on.setdefault(d, set()).add(r["client"])
    for d, clients in sorted(on.items()):
        if known[d]["state"] == "fresh" and not used[(known[d]["person"] or "").lower()]:
            if strangers:
                f.add("B005", MED, "装有编码 Agent，不能确定有没有经过网关", d, f"{known[d]['person']}：{'、'.join(sorted(clients))}。有 {len(strangers)} 个假名对不上人员代号", "CLD-42")
            else:
                add("B003", MED, "装有编码 Agent，但网关没有这个人的使用记录", d, "、".join(sorted(clients)), "CLD-42")
    people = {(d["person"] or "").lower() for d in known.values()}
    if strange := sorted(u for u in used if u and u not in people):
        f.add("B004", LOW, "网关有使用记录，但没有这个人的设备", "-", f"{len(strange)} 人：{'、'.join(strange[:10])}", "CLD-42")
    notes = [f"使用记录来自{source}，{len(used)} 人。人员代号要和设备清单中的一致，否则会误报", "只说明需要核对。休假、刚装好还没有使用，也会这样"]
    if silent := [d for d in known.values() if d["state"] in ("silent", "never")]:
        notes.append(f"{len(silent)} 台设备没有按时上报，没有对账：endpoint-inventory coverage")
    return f, notes, flags


def alert(flags: list[dict]) -> int:
    return endpoint_alerts.update("gateway_bypass", RULES, flags)

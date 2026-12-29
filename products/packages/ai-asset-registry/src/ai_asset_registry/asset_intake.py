"""K01 asset inventory and intake. The level follows from the answers; nobody types it in."""
from __future__ import annotations

import getpass
import json
import re
import time
import unicodedata
from collections import namedtuple
from dataclasses import asdict
from datetime import date, timedelta
from pathlib import Path

import yaml

from human_approval import reviewers
from inspection_runtime import config_files, finding_output
from inspection_runtime.data_types import Severity, printable
from inspection_runtime.state_store import canonical, day_ends, db, emit, rows, sha, today
from security_policies import tool_call_policy
from . import training_data

TYPES = {"saas": "SAAS", "model": "MDL", "app": "APP", "agent": "AGT", "plugin": "PLG", "kb": "KB", "prompt": "PRM", "devtool": "DEV", "dataset": "DST"}
NUMBER = re.compile(r"\s*AI-[A-Z]+-\d+\s*", re.I)  # add() makes the numbers. A name of this form would read as another asset
DATA, OPS = ["L1", "L2", "L3", "L4"], ["R0", "R1", "R2", "R3"]
REVIEW_DAYS = {"S1": 365, "S2": 182, "S3": 91}          # GOV-11
ACCEPT_DAYS = {"S1": 365, "S2": 365, "S3": 182}         # GOV-07
APPROVALS = {"S1": {"any": 1}, "S2": {"security": 1}, "S3": {"security": 1, "business": 1, "admin": 1}}  # GOV-06; admin = committee chair
# GOV-06, the other column of the table: who signs a risk acceptance. All of them sign, or it has no effect. "owner" is the business owner of the asset.
SIGNERS = {"S1": {"owner": "业务责任人"}, "S2": {"business": "业务部门负责人", "security": "安全负责人"}, "S3": {"admin": "AI 安全委员会主席"}}
SCHEMA = """CREATE TABLE IF NOT EXISTS assets(id TEXT PRIMARY KEY, type TEXT, name TEXT, card TEXT, level TEXT, state TEXT, reviewed TEXT,
 next_review TEXT);
CREATE TABLE IF NOT EXISTS asset_approvals(asset TEXT, person TEXT, role TEXT, at REAL, PRIMARY KEY(asset, person));
CREATE TABLE IF NOT EXISTS risks(id TEXT PRIMARY KEY, asset TEXT, kind TEXT, control TEXT, text TEXT, compensating TEXT, accepted_by TEXT,
 expires TEXT, state TEXT);
CREATE TABLE IF NOT EXISTS risk_signatures(risk TEXT, person TEXT, role TEXT, at REAL, PRIMARY KEY(risk, person));
CREATE TABLE IF NOT EXISTS approval_basis(asset TEXT, person TEXT, basis TEXT, PRIMARY KEY(asset, person));
CREATE TABLE IF NOT EXISTS signature_basis(risk TEXT, person TEXT, item TEXT, PRIMARY KEY(risk, person, item));
CREATE TABLE IF NOT EXISTS asset_checks(n INTEGER PRIMARY KEY AUTOINCREMENT, asset TEXT, name TEXT, target TEXT, blocking TEXT, review INTEGER,
 by TEXT, at REAL, counted INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS check_evidence(n INTEGER PRIMARY KEY, digest TEXT);
CREATE TABLE IF NOT EXISTS check_runs(run TEXT PRIMARY KEY, digest TEXT, at REAL);"""
# GOV-12: only words about the asset for people. They decide neither the level nor who answers for it. Every other field sends the asset back to review
# when its value changes, also one that the program does not know.
DESCRIPTIVE = ("description", "notes", "tags", "links")
# Written by the program, not claimed by the card. The approval is about what they are made from
DERIVED = ("declared_by", "operation_level_from")


# A limit that somebody else set for us. No signature of ours changes what the vendor may get: assess the vendor again (T01 section 8, T03), or send less.
NO_ACCEPTANCE = {"MDL-03": "供应商评估允许的数据等级不能用风险接受覆盖。先重新评估供应商并更新 vendor_max_data_level，或者降低实际处理的数据等级"}


class AssetError(ValueError):
    pass


Validity = namedtuple("Validity", "ok reason text")  # reason: valid | unregistered | wrong_type | not_approved | review_due | exception_ended (a risk acceptance lapsed) | right_ended (of a data set)


# The three facts of the level that nobody can read from a tool list or a data scan, as the page and T01 name them.
FACTS = (("exposure", "面向公众开放"), ("affects_people_or_money", "输出直接影响资金、法律权益或人身安全"), ("in_business_process", "输出进入业务流程"))


def answer(card: dict, key: str) -> tuple[str, str]:
    """(yes | no | unconfirmed, the written reason). Only an explicit no with a reason in `reasons` is a no. The grade reads unconfirmed as yes.
    `exposure` (internal | partner | public) is the finer answer for `public`; a card may have either."""
    if key == "exposure" and card.get("exposure") is not None:
        yes, no = card["exposure"] == "public" or card.get("public") is True, card["exposure"] in ("internal", "partner")
    else:
        v = card.get("public" if key == "exposure" else key)
        yes, no = v is True, v is False
    reason = card["reasons"].get(key) if isinstance(card.get("reasons"), dict) else None
    reason = reason.strip() if isinstance(reason, str) else ""
    return "yes" if yes else "no" if no and reason else "unconfirmed", reason


def unconfirmed(card: dict) -> list[str]:
    return [k for k, _ in FACTS if answer(card, k)[0] == "unconfirmed"]


def operation_level(card: dict) -> tuple[str, str]:
    """The highest operation level and where it comes from. A tool on the card counts even when the card claims less (AGT-01)."""
    said, tools = card.get("max_operation_level", "R0" if card.get("type") == "dataset" else "R3"), card.get("tools")  # data executes nothing
    if said not in OPS:
        raise AssetError("max_operation_level 必须是 R0–R3")
    if tools is None:
        return said, "只有申报值，卡片没有工具清单，不能核对"
    listed = [(t.get("risk"), t.get("name")) if isinstance(t, dict) else (None, t) for t in tools] if isinstance(tools, list) else [(None, "tools")]
    top, name = max(((r if r in OPS else "R3", str(n)) for r, n in listed), default=("R0", ""))  # a tool without a valid level counts as R3
    return (top, f"工具 {name} 是 {top}，申报的是 {said}，按工具定级") if top > said else (said, "不低于工具清单中的最高等级")


def fact_lines(card: dict) -> list[str]:
    """What an approver has to see: the answers that decide the level, with their reasons and who wrote them."""
    word = {"yes": "是", "no": "否", "unconfirmed": "没有确认或没有写依据，按是处理"}
    out = [f"{name}：{word[a]}{f'。依据：{printable(why, 400)}' if why else ''}" for k, name in FACTS for a, why in [answer(card, k)]]
    level, source = operation_level(card)
    return [*out, f"最高操作等级：{level}（{printable(card.get('operation_level_from') or source, 200)}）", *training_data.lines(card), f"申报人：{printable(card.get('declared_by') or '没有记录', 100)}"]


def grade(card: dict) -> tuple[str, list[str]]:
    """Handbook chapter 01, section 5. Returns (level, reasons). A missing answer, and a no without a reason, count as the worst answer."""
    d, (r, source) = card.get("max_data_level", "L4"), operation_level(card)
    if d not in DATA:
        raise AssetError("max_data_level 必须是 L1–L4")
    if card.get("vendor_max_data_level", "L4") not in DATA:
        raise AssetError("vendor_max_data_level 必须是 L1–L4")
    op = f"能执行 {r} 操作" + (f"（{source}）" if r > card.get("max_operation_level", "R3") else "")
    is_, text = {}, {}
    for k, name in FACTS:
        a = answer(card, k)[0]
        is_[k], text[k] = a != "no", name + ("（没有确认或没有写依据，按是处理）" if a == "unconfirmed" else "")
    s3 = [t for ok, t in ((d == "L4", "处理 L4 数据"), (r == "R3", op), *((is_[k], text[k]) for k in ("exposure", "affects_people_or_money"))) if ok]
    if s3:
        return "S3", s3
    s2 = [t for ok, t in ((d == "L3", "处理 L3 数据"), (r == "R2", op), (is_["in_business_process"], text["in_business_process"])) if ok]
    return ("S2", s2) if s2 else ("S1", ["没有命中 S2 和 S3 条件"])


def _checked(card: dict, by: str) -> dict:
    """The card as it is stored. The policy file of the gateway is read once, here: its tools and local servers correct what the card claims."""
    owners = card.get("owners") if isinstance(card.get("owners"), dict) else {}
    if any(not isinstance(owners.get(k), str) or not owners[k].strip() for k in ("business", "technical")):
        raise AssetError("需要业务责任人和技术责任人（GOV-02）")
    if not isinstance(card.get("required_checks") or [], list):  # refused here, or the asset is registered and only then the command fails
        raise AssetError("required_checks 必须是检查名称的列表")
    card = {**card, "declared_by": by or f"{getpass.getuser()}（操作系统账号，没有登录）"}
    card.pop("operation_level_from", None), card.pop("policy_digest", None)
    if isinstance(card.get("right_until"), date):  # YAML reads a date without quotes as one, and the store keeps text
        card["right_until"] = card["right_until"].isoformat()
    level, source = operation_level(card)
    if isinstance(card.get("policy_gateway"), str):
        path = card["policy_gateway"]
        try:
            policy = tool_call_policy.Policy.load(Path(path))
        except (OSError, ValueError, TypeError, KeyError, AttributeError, yaml.YAMLError, tool_call_policy.PolicyError) as e:
            raise AssetError(f"读不出策略文件 {path}，不能核对工具的操作等级：{type(e).__name__}。写策略文件的路径；网关不用这种文件时写 true，并在 tools 中列出工具") from e
        card["policy_digest"] = sha(canonical(asdict(policy)))[:16]  # the approval is about this content, not only about the path
        top, name = max(((tool_call_policy.fixed_risk(t)[0], n) for n, t in policy.tools.items()), default=("R0", ""))
        if top > level:
            level, source = top, f"策略文件 {path} 中的 {name} 是 {top}，申报的是 {card.get('max_operation_level', 'R3')}，按策略定级"
        if any("command" in s for s in policy.servers.values()):  # started by command = a local stdio server
            card["local_mcp"] = True
    if level > card.get("max_operation_level", "R3"):
        card.update(max_operation_level=level, operation_level_from=source)
    try:
        canonical(card).encode("utf-8")
    except (TypeError, ValueError) as e:  # half of a surrogate pair, a date without quotes, a key that is no text
        raise AssetError("卡片中有不能保存的内容。字段名和值都写成文字、数字、是否或列表；日期加上引号；不要用 \\uD800 这类单独的代理字符") from e
    return card


def problems(card: dict) -> list[str]:
    """Combinations that the intake review must not let through unexplained. None of them asks for the level: a control that follows from a
    technical fact is needed in S1 too (chapter 01, section 5)."""
    out, (op, _) = [], operation_level(card)
    if card.get("reads_t4", True) and op >= "R2" and not card.get("policy_gateway"):
        out.append("读取 T4 内容，又能执行 R2 及以上操作，但没有接入策略网关（AGT-07）")
    if op == "R3" and not card.get("human_approval"):
        out.append("能执行 R3 操作，但没有人工确认（AGT-08）")
    # Only an agent must answer the question; for other types only an explicit yes counts
    if card.get("local_mcp", False if card.get("type") != "agent" else None) is not False and not str(card.get("mcp_sandbox") or "").strip():
        out.append("使用本地 stdio MCP Server，或者没有回答 local_mcp，但没有在 mcp_sandbox 写明隔离方式（AGT-18）")
    if card.get("type") in ("agent", "app") and not card.get("kill_switch"):
        out.append("没有登记止损手段（DET-02）")
    if card.get("autonomy") == "A3" and card.get("reversible") is not True and grade(card)[0] == "S3":
        out.append("S3 且不可逆的决定不能使用 A3（BIZ-06）")
    if (d := card.get("max_data_level", "L4")) > (v := card.get("vendor_max_data_level", "L4")):
        out.append(f"处理 {d} 数据，但供应商评估只允许 {v}（MDL-03）")
    return out


def data_limit(card: dict) -> str:
    """The highest data level that a model may get: what the asset was approved for, and never more than the vendor assessment allows (T03)."""
    return min(card.get("max_data_level", "L1"), card.get("vendor_max_data_level", "L4"))


def gaps(a: dict) -> list[str]:
    """Problems that no risk acceptance covers today. A problem that was fixed on the card needs no acceptance any more."""
    return [p for p, _ in _open(a, _card_gaps(a))]


# A signature is about what the signer had in front of them: this card, and these results of checks. `item` names one of them. When the card or a
# result changes, it is another item, and nobody has signed for it yet.

def _card_item(card: dict) -> str:
    return "card:" + sha(canonical(card))[:16]


def _card_gaps(a: dict) -> list[tuple[str, str]]:
    return [(p, _card_item(a["card"])) for p in problems(a["card"])]


def _check_gaps(found: list[dict]) -> list[tuple[str, str]]:
    return [(p, f"check:{x['n']}") for x in found for p in _failures([x])]


def _control(problem: str) -> str:
    return problem.rpartition("（")[2].rstrip("）")


def _acceptance(a: dict, problem: str, item: str, running: bool = False) -> str | None:
    """The risk acceptance that covers this problem today. running: the question is about an approval that was given already. A signature from before
    signatures had items counts only there: it was one of the conditions of that approval."""
    if item.startswith("card:") and _control(problem) in NO_ACCEPTANCE:
        return None
    for r in a["risks"]:
        if r["control"] == _control(problem) and r["state"] == "open" and r["expires"] >= today().isoformat() and not _unsigned(a, r, {item}, running and a["state"] == "approved"):
            return r["id"]
    return None


def _open(a: dict, found: list[tuple[str, str]], running: bool = False) -> list[tuple[str, str]]:
    return [(p, item) for p, item in found if not _acceptance(a, p, item, running)]


def _unsigned(a: dict, r: dict, items: set[str], old: bool = False) -> list[str]:
    """Who still has to sign this acceptance for these items, at the level that the asset has now. The signature of a person who left, or who does
    not have the role any more in which they signed, does not count: nobody answers for the risk any more (GOV-07)."""
    return [name for role, name in SIGNERS[a["level"]].items()
            if not any(_signs_as(role, a, s) and _still(role, s) and (items <= set(s["items"]) or old and not s["items"]) for s in r["signatures"])]


def _still(role: str, who: dict) -> bool:
    return reviewers.active(who["person"]) if role in ("owner", "any") else reviewers.holds(who["person"], who["role"])


def record_check(aid: str, name: str, target: str, findings: list[dict], by: str = "", evidence: dict | None = None, build: str = "") -> bool:
    """Keep the result of a check with the asset it is about. `findings` are dicts with severity, title and control. The next approval reads
    the latest result of every name, so a retest under the same name replaces a failure. Returns whether the check blocks an approval.
    `evidence`: the whole report, with the number of its run; `build`: what was checked. The same evidence sent again is the same result, and
    signatures for it stay. Only the latest result counts for that: a result that comes back after another one is a new one.
    The number of a run belongs to one content: the first report that arrives with it. Another content under that number is refused, for every asset."""
    a = get(aid)
    if not name.strip():
        raise AssetError("检查需要名称")
    stops: dict[str, list[str]] = {}
    review = 0
    for f in findings:
        level = f.get("severity") if isinstance(f, dict) else None
        if level not in Severity.__members__:
            raise AssetError("检查结果的格式不对：每条发现都要有 severity")
        if Severity[level] >= Severity.HIGH:
            stops.setdefault(str(f.get("control") or ""), []).append(str(f.get("title") or "没有标题"))
        review += Severity[level] == Severity.MEDIUM
    said = (evidence or {}).get("result")  # a check that did not finish has no finding for it, only a note
    why = "；".join(map(str, (evidence or {}).get("notes") or [])) or "检查自己的结论"
    if said == "reject" and not stops:
        stops[""] = [why]
    elif said == "review" and not stops:
        review = max(review, 1)
    by = by or f"{getpass.getuser()}（操作系统账号，没有登录）"
    with db(SCHEMA) as c:
        digest = sha(canonical([target, findings, evidence, build]))
        if run := str((evidence or {}).get("run") or ""):
            c.execute("INSERT OR IGNORE INTO check_runs VALUES(?,?,?)", (run, digest, time.time()))
            if c.execute("SELECT digest FROM check_runs WHERE run=?", (run,)).fetchone()["digest"] != digest:
                raise AssetError(f"运行编号 {run[:60]} 已经属于另一份报告，或同一份报告对应的构建不同。重新运行检查，得到新的编号")
        last = c.execute("SELECT n, digest FROM asset_checks LEFT JOIN check_evidence USING(n) WHERE asset=? AND name=? ORDER BY n DESC LIMIT 1", (a["id"], name)).fetchone()
        repeated = bool(last) and last["digest"] == digest
        if not repeated:
            n = c.execute("INSERT INTO asset_checks(asset, name, target, blocking, review, by, at) VALUES(?,?,?,?,?,?,?)", (a["id"], name, target, canonical(stops), review, by, time.time())).lastrowid
            c.execute("INSERT INTO check_evidence VALUES(?,?)", (n, digest))
    emit("asset_check", "assets", asset=a["id"], check=name, target=target, blocking=sorted(stops), review=review, user=by, build=build, evidence=digest[:16], repeated=repeated)
    return bool(stops)


def checks(aid: str, counted: bool = False) -> list[dict]:
    """The latest result of every check. counted: only those that the last approval was based on."""
    return _latest(get(aid)["id"], counted)


def _latest(asset: str, counted: bool = False) -> list[dict]:
    with db(SCHEMA) as c:
        found = rows(c.execute(f"SELECT * FROM asset_checks WHERE n IN (SELECT max(n) FROM asset_checks WHERE asset=?{' AND counted=1' if counted else ''} GROUP BY name) ORDER BY n", (asset,)))
    return [{**x, "blocking": json.loads(x["blocking"])} for x in found]


def _failures(found: list[dict]) -> list[str]:
    return [f"检查 {x['name']} 没有通过：{titles[0]}{f' 等 {len(titles)} 条' if len(titles) > 1 else ''}（{control or '没有写控制编号'}）"
            for x in found for control, titles in x["blocking"].items()]


def check_gaps(a: dict) -> list[str]:
    """What the checks still have against an approval. A required check without a result is not a pass, and no risk acceptance stands in for it."""
    found, need = checks(a["id"]), a["card"].get("required_checks") or []
    if not isinstance(need, list):
        raise AssetError("required_checks 必须是检查名称的列表")
    have = {x["name"] for x in found}
    return [f"必需的检查 {n} 没有结果" for n in map(str, need) if n not in have] + [p for p, _ in _open(a, _check_gaps(found))]


def _registry() -> training_data.Registry:
    return training_data.Registry(listing(), validity, inherited)


def data_gaps(a: dict, known: training_data.Registry | None = None) -> list[str]:
    """What stands against an approval because of data: of a data set itself, or of the data behind what the card names. No risk acceptance covers it.
    `known`: _registry(), for a caller that asks about many."""
    out = training_data.dataset_gaps(a["card"], today())
    return out + (known or _registry()).chain_gaps(a) if _has_sources(a["card"]) else out


def data_notes(a: dict) -> list[str]:
    """What an approver has to know about the sources, because the program cannot judge it."""
    return _registry().notes(a) if _has_sources(a["card"]) else []


def _has_sources(card: dict) -> bool:
    return "training_data" in card or bool(training_data.sources(card))


def _basis(a: dict) -> str:
    """What an approval is about: the card, the latest result of every check, the risk acceptances that cover their gaps, and the cards of everything that it is built on."""
    found = checks(a["id"])
    used = {_acceptance(a, p, item) for p, item in _card_gaps(a) + _check_gaps(found)} - {None}
    # Only for a card that names some: the signatures of all other cards stay as they are
    named = _has_sources(a["card"])
    data = [{k: v for k, v in x["card"].items() if k not in DESCRIPTIVE} for x in _registry().chain(a)[1:]] if named else []
    return sha(canonical([a["card"], [x["n"] for x in found], sorted(used), *([data] if named else [])]))


def inherited(card: dict, assets: list[dict] | None = None) -> str | None:
    """Data and models made from other assets keep the highest level of their sources (DAT-11). A summary or redaction may lower it when
    the business owner of such a source signs off with a reason; a model also needs an extraction test, because redaction does not stop a
    model from repeating rare strings. Returns the inherited level, or None when the card has no sources."""
    src = training_data.sources(card)
    if not src:
        return None
    if "" in src:
        raise AssetError("derived_from 看不懂，写成来源的名称或编号的列表（DAT-11）")
    assets = listing() if assets is None else assets
    # A number means that asset, also when another one has it as a name. Of several with one name, the highest level counts
    found = {r["name"]: r["card"] for r in sorted(assets, key=lambda r: r["card"].get("max_data_level", "L4"))} | {r["id"]: r["card"] for r in assets}
    if missing := [x for x in src if x not in found]:
        raise AssetError(f"来源未登记：{printable('、'.join(missing), 300)}（DAT-11）")
    top = max(found[x].get("max_data_level", "L4") for x in src)
    if card.get("max_data_level", "L4") >= top:
        return top
    g = card.get("regraded") if isinstance(card.get("regraded"), dict) else {}
    owners = {(found[x].get("owners") or {}).get("business") for x in src if found[x].get("max_data_level", "L4") == top}
    need = [t for ok, t in ((str(g.get("reason", "")).strip(), "reason：怎样汇总或脱敏"),
                            (isinstance(g.get("approved_by"), str) and g["approved_by"] in owners, f"approved_by：{top} 来源的业务责任人（{'、'.join(sorted(map(str, owners)))}）"),
                            (card.get("type") != "model" or str(g.get("extraction_test", "")).strip(), "extraction_test：训练数据提取测试的结果")) if not ok]
    if need:
        raise AssetError(f"来源中最高是 {top}，派生资产写的是 {card.get('max_data_level')}。降级需要在 regraded 写明 {'；'.join(need)}（DAT-11）")
    return top


def lineage(aid: str) -> dict:
    """Upstream sources and downstream users of an asset, from the cards."""
    a = get(aid)
    trained_on = lambda card: [n for n, _ in training_data.named(card)]
    down = [r["name"] for r in listing() if {a["name"], a["id"]} & {*training_data.sources(r["card"]), *trained_on(r["card"])}]
    return {"asset": a["name"], "level": a["card"].get("max_data_level"), "from": a["card"].get("derived_from") or [], "training_data": trained_on(a["card"]),
            "regraded": a["card"].get("regraded"), "used_by": down}


def add(card: dict, by: str = "") -> str:
    """`by` is a person whom the caller has authenticated. Without one, the account of the operating system is recorded."""
    if card.get("type") not in TYPES or not card.get("name"):
        raise AssetError(f"需要 name 和 type（{'、'.join(TYPES)}）")
    if isinstance(card["name"], bool) or not isinstance(card["name"], (str, int, float)) or not str(card["name"]).strip():
        raise AssetError("name 要写成文字")
    name = str(card["name"])
    if NUMBER.fullmatch(unicodedata.normalize("NFKC", name)):
        raise AssetError("name 不能写成资产编号的形式（AI-XXX-0001），否则会与另一个资产混淆")
    card = _checked(card, by)
    inherited(card)
    level, why = grade(card)
    with db(SCHEMA) as c:
        n = c.execute("SELECT count(*) FROM assets WHERE type=?", (card["type"],)).fetchone()[0] + 1
        aid = f"AI-{TYPES[card['type']]}-{n:04d}"
        c.execute("INSERT INTO assets VALUES(?,?,?,?,?,'review',NULL,NULL)", (aid, card["type"], name, canonical(card), level))
    emit("asset_added", "assets", asset=aid, level=level, reasons=why, user=card["declared_by"])
    return aid


def get(aid: str) -> dict:
    with db(SCHEMA) as c:
        r = c.execute("SELECT * FROM assets WHERE id=? OR name=? ORDER BY id<>?, rowid", (aid, aid, aid)).fetchone()
        if not r:
            raise AssetError(f"资产未登记：{aid}")
        r = dict(r)
        r["approvals"] = rows(c.execute("SELECT person, role FROM asset_approvals WHERE asset=?", (r["id"],)))
        r["risks"] = rows(c.execute("SELECT * FROM risks WHERE asset=?", (r["id"],)))
        for x in r["risks"]:
            x["signatures"] = rows(c.execute("SELECT person, role FROM risk_signatures WHERE risk=? ORDER BY at", (x["id"],)))
            for s in x["signatures"]:
                s["items"] = [i[0] for i in c.execute("SELECT item FROM signature_basis WHERE risk=? AND person=? ORDER BY item", (x["id"], s["person"]))]
    r["card"] = json.loads(r["card"])
    for x in r["risks"]:
        # Worked out at every read: when the card, a result or the level changes, the signatures from before are not enough any more.
        x["missing"] = _unsigned(r, x, _items_of(r, x["control"]))
        x["lapsed"] = [s["person"] for s in x["signatures"] if not _still("owner" if r["level"] == "S1" else s["role"], s)]
        x["in_force"] = x["state"] == "open" and not x["missing"] and x["expires"] >= today().isoformat()
    return r


def _items_of(a: dict, control: str) -> set[str]:
    """What a risk acceptance for this control is about now: the card, or the results of checks, with a gap in it. Without a gap it is the card."""
    return {item for p, item in _card_gaps(a) + _check_gaps(_latest(a["id"])) if _control(p) == control} or {_card_item(a["card"])}


def _signs_as(role: str, asset: dict, who: dict) -> bool:
    return who["person"] == asset["card"]["owners"]["business"] if role == "owner" else who["role"] == role


def change(aid: str, by: str = "", **fields) -> str:
    """Any change of model, tools, data or exposure sends the asset back to review (GOV-12). A synchronisation that brings the values that are
    there already changes nothing, and new words in a DESCRIPTIVE field change only the card."""
    a = get(aid)
    if any(k in fields and fields[k] != a["card"].get(k) for k in ("type", "name")):  # the questions follow from the type, and other cards use the name
        raise AssetError("不能改变资产的名称和类型，请登记为新的资产")
    card = _checked({**a["card"], **fields}, by)
    inherited(card)
    level, _ = grade(card)
    changed = {k for k in {*card, *a["card"]} - {*DERIVED} if card.get(k) != a["card"].get(k) or (k in card) != (k in a["card"])}
    if a["state"] in ("approved", "review") and level == a["level"] and changed <= {*DESCRIPTIVE}:
        if changed:
            _reword(a, card | {k: a["card"][k] for k in DERIVED if k in a["card"]})
        emit("asset_synced", "assets", asset=a["id"], fields=sorted(fields), changed=sorted(changed), state=a["state"], user=card["declared_by"])
        return level
    with db(SCHEMA) as c:
        c.execute("UPDATE assets SET card=?, level=?, state='review' WHERE id=?", (canonical(card), level, a["id"]))
        c.execute("DELETE FROM asset_approvals WHERE asset=?", (a["id"],))
    emit("asset_changed", "assets", asset=a["id"], fields=sorted(fields), changed=sorted(changed), level_before=a["level"], level=level, user=card["declared_by"])
    return level


def _reword(a: dict, card: dict) -> None:
    """Signatures for the old card are signatures for the new one: nothing that somebody decided on is different."""
    with db(SCHEMA) as c:
        before = _basis(a)
        c.execute("UPDATE assets SET card=? WHERE id=?", (canonical(card), a["id"]))
        c.execute("UPDATE OR REPLACE signature_basis SET item=? WHERE item=? AND risk IN (SELECT id FROM risks WHERE asset=?)", (_card_item(card), _card_item(a["card"]), a["id"]))
        c.execute("UPDATE approval_basis SET basis=? WHERE asset=? AND basis=?", (_basis(get(a["id"])), a["id"], before))


def approve(aid: str, person: str, shown: str = "") -> str:
    """Returns the new state. The caller has authenticated `person`. `shown`: the basis() of what the person saw; when it differs by now, nobody approved it."""
    reviewers.require(person, "批准资产")
    with db(SCHEMA):  # the card and the results that are judged are the ones that get approved
        return _approve(get(aid), person, shown)


def _approve(a: dict, person: str, shown: str) -> str:
    who = reviewers.get(person)
    if a["state"] == "retired":
        raise AssetError("资产已退役")
    if person in a["card"]["owners"].values() and a["level"] != "S1":
        raise AssetError("责任人不能批准自己的 S2–S3 资产")
    if open_gaps := gaps(a) + check_gaps(a) + data_gaps(a):
        raise AssetError("不能批准：" + "；".join(open_gaps))
    with db(SCHEMA) as c:
        basis = _basis(a)
        if shown and shown != basis:
            raise AssetError("显示之后，资产卡片、检查结果或风险接受有变化。请重新查看后再批准")
        c.execute("INSERT OR REPLACE INTO asset_approvals VALUES(?,?,?,?)", (a["id"], person, who["role"], time.time()))
        c.execute("INSERT OR REPLACE INTO approval_basis VALUES(?,?,?)", (a["id"], person, basis))
        # Only the people who approved exactly this card with exactly these results count
        have = [r for r in rows(c.execute("SELECT role, p.person FROM asset_approvals p JOIN approval_basis b ON b.asset=p.asset AND b.person=p.person WHERE p.asset=? AND b.basis=?", (a["id"], basis)))]
        done = all(sum(role in ("any", r["role"]) and _still(role, r) for r in have) >= n for role, n in APPROVALS[a["level"]].items())
        if done:
            c.execute("UPDATE assets SET state='approved', reviewed=?, next_review=? WHERE id=?",
                      (today().isoformat(), (today() + timedelta(REVIEW_DAYS[a["level"]])).isoformat(), a["id"]))
            c.execute("DELETE FROM asset_approvals WHERE asset=?", (a["id"],))  # the next review needs every approver again; the audit log keeps the names
            c.execute("UPDATE asset_checks SET counted=0 WHERE asset=?", (a["id"],))
            c.execute("UPDATE asset_checks SET counted=1 WHERE n IN (SELECT max(n) FROM asset_checks WHERE asset=? GROUP BY name)", (a["id"],))
    reviewers.record_approval("asset", a["id"], person, "assets", complete=done)
    return "approved" if done else "review"


def basis(aid: str) -> str:
    """The digest of what an approval would be about now."""
    return _basis(get(aid))


def lapsed_approvals(aid: str) -> list[str]:
    """People who approved in this round before the card, a check or a risk acceptance changed. They have to look again; for one who left or has another role now, somebody else has."""
    a = get(aid)
    with db(SCHEMA) as c:
        now = {r[0] for r in c.execute("SELECT person FROM approval_basis WHERE asset=? AND basis=?", (a["id"], _basis(a)))}
    return [x["person"] for x in a["approvals"] if x["person"] not in now or not reviewers.holds(x["person"], x["role"])]


def set_state(aid: str, state: str, by: str) -> None:
    if state not in ("rejected", "retired", "suspended"):
        raise AssetError("状态无效")
    reviewers.require(by, "改变资产状态")
    a = get(aid)
    with db(SCHEMA) as c:
        c.execute("UPDATE assets SET state=? WHERE id=?", (state, a["id"]))
        c.execute("DELETE FROM asset_approvals WHERE asset=?", (a["id"],))
    emit("asset_state", "assets", asset=a["id"], state=state, user=by)


def accept_risk(aid: str, control: str, text: str, compensating: str, person: str, days: int, change: str = "") -> str:
    """Write a risk acceptance with its first signature. It covers a gap only after everybody in SIGNERS has signed (sign_risk)."""
    reviewers.require(person, "接受风险")
    a = get(aid)
    if not text.strip() or not compensating.strip():
        raise AssetError("风险接受必须写明理由和补偿控制（GOV-07）")
    if control in NO_ACCEPTANCE and any(_control(p) == control for p in problems(a["card"])):
        raise AssetError(f"{NO_ACCEPTANCE[control]}（{control}）")
    if days < 1:
        raise AssetError(f"{a['level']} 的有效期是 1 至 {ACCEPT_DAYS[a['level']]} 天（GOV-07）")
    expires = (today() + timedelta(days)).isoformat()
    with db(SCHEMA) as c:
        rid = f"RA-{today().year}-{c.execute('SELECT count(*) FROM risks').fetchone()[0] + 1:03d}"
        _sign(c, a, {"id": rid, "control": control, "expires": expires, "signatures": []}, person)
        c.execute("INSERT INTO risks VALUES(?,?,'acceptance',?,?,?,?,?,'open')", (rid, a["id"], control, text, compensating, person, expires))
    _record_signature(a["id"], rid, person, change)
    return rid


def open_problems(aid: str, control: str) -> list[str]:
    """What somebody who signs for this control accepts today."""
    a = get(aid)
    return [p for p, _ in _card_gaps(a) + _check_gaps(_latest(a["id"])) if _control(p) == control]


def risk(rid: str) -> dict:
    with db(SCHEMA) as c:
        r = c.execute("SELECT asset FROM risks WHERE id=?", (rid,)).fetchone()
    if not r:
        raise AssetError(f"没有这条风险接受：{rid}")
    return next(x for x in get(r["asset"])["risks"] if x["id"] == rid)


def sign_risk(rid: str, person: str, shown: str = "", change: str = "") -> list[str]:
    """Add one signature for the card and the results of today. Returns who still has to sign. The caller has authenticated `person`. `shown` as in approve()."""
    reviewers.require(person, "签署风险接受")
    with db(SCHEMA) as c:
        r = risk(rid)
        if shown and shown != basis(r["asset"]):
            raise AssetError("显示之后，资产卡片、检查结果或风险接受有变化。请重新查看后再签字")
        if r["expires"] < today().isoformat():
            raise AssetError(f"{rid} 已经到期，请重新写一条")
        _sign(c, get(r["asset"]), r, person)
        if person not in [s["person"] for s in r["signatures"]]:
            c.execute("UPDATE risks SET accepted_by=accepted_by||'、'||? WHERE id=?", (person, rid))
    return _record_signature(r["asset"], rid, person, change)


def signed_by(person: str) -> list[dict]:
    """Risk acceptances that this person signed and that have not ended. `missing`: who has to sign so that they count."""
    with db(SCHEMA) as c:
        ids = [r[0] for r in c.execute("SELECT id FROM risks JOIN risk_signatures ON risk=id WHERE person=? AND state='open' AND expires>=? ORDER BY id", (person, today().isoformat()))]
    return [risk(i) for i in ids]


def close_risk(rid: str, reason: str) -> None:
    """End a risk acceptance before its date. The gap that it covered is open again."""
    risk(rid)
    with db(SCHEMA) as c:
        c.execute("UPDATE risks SET state='closed' WHERE id=?", (rid,))
    emit("risk_closed", "assets", id=rid, reason=reason, account=reviewers.account())


def _sign(c, a: dict, r: dict, person: str) -> None:
    """Every signature passes the rules of the level that the asset has now, also when the acceptance was written at a lower level."""
    level, who = a["level"], reviewers.get(person)
    if r["expires"] > (today() + timedelta(ACCEPT_DAYS[level])).isoformat():
        raise AssetError(f"{level} 的有效期最长 {ACCEPT_DAYS[level]} 天（GOV-07）")
    if level == "S3" and r["control"] == "AGT-08":
        raise AssetError("不能对 S3 场景的 R3 人工确认要求批准例外（GOV-08）")
    if not any(_signs_as(role, a, {"person": person, "role": who["role"]}) for role in SIGNERS[level]):
        raise AssetError(f"{level} 的风险接受由{'和'.join(SIGNERS[level].values())}签署，{person} 不能签（GOV-06）")
    items = _items_of(a, r["control"])
    if any(s["person"] == person and items <= set(s["items"]) for s in r["signatures"]):
        raise AssetError(f"{person} 已经签过 {r['id']}")
    if a["state"] == "approved" and any(s["person"] == person and not s["items"] for s in r["signatures"]):
        # Signed by an older version, and the running approval still rests on it: write down what it was about before the new items join it
        items = items | {_card_item(a["card"])} | {f"check:{x['n']}" for x in _latest(a["id"], counted=True)}
    c.execute("INSERT OR REPLACE INTO risk_signatures VALUES(?,?,?,?)", (r["id"], person, who["role"], time.time()))
    c.executemany("INSERT OR IGNORE INTO signature_basis VALUES(?,?,?)", [(r["id"], person, i) for i in sorted(items)])  # what was signed before stays signed


def _record_signature(aid: str, rid: str, person: str, change: str = "") -> list[str]:
    r = risk(rid)
    reviewers.record_approval("risk", aid, person, "assets", change, id=rid, control=r["control"], expires=r["expires"], complete=not r["missing"])
    return r["missing"]


def due(day: str | None = None, window: int = 14) -> list[dict]:
    """Reviews and risk acceptances that are late or end within `window` days."""
    limit = (date.fromisoformat(day) if day else today()) + timedelta(window)
    with db(SCHEMA) as c:
        return [{"what": "复审", **r} for r in rows(c.execute(
                    "SELECT id, name, next_review AS date FROM assets WHERE state='approved' AND next_review<=?", (limit.isoformat(),)))] + \
               [{"what": "风险接受到期", **r} for r in rows(c.execute(
                   "SELECT id, asset AS name, expires AS date FROM risks WHERE state='open' AND expires<=?", (limit.isoformat(),)))]


def listing() -> list[dict]:
    with db(SCHEMA) as c:
        out = rows(c.execute("SELECT * FROM assets ORDER BY id"))
    return [{**r, "card": json.loads(r["card"])} for r in out]


def validity(name_or_id: str, kind: str | None = None) -> Validity:
    """The only judgement on whether an approval counts today. Worked out at every call; the stored state stays as the record of what was decided."""
    try:
        a = get(name_or_id)
    except AssetError as e:
        return Validity(False, "unregistered", str(e))
    if kind not in (None, a["type"]):
        return Validity(False, "wrong_type", f"{a['id']} 的类型是 {a['type']}，不是 {kind}")
    if a["state"] != "approved":
        return Validity(False, "not_approved", f"{a['id']} 尚未批准（{a['state']}）")
    # Before the review date: a late review may get days of grace, an exception that ended gets none.
    # Only the checks that the approval was based on. A new failure is about a version that is not approved yet; it stops the next approval, not the service.
    if open_gaps := [p for p, _ in _open(a, _card_gaps(a) + _check_gaps(checks(a["id"], counted=True)), running=True)]:
        return Validity(False, "exception_ended", f"{a['id']} 依赖的例外已失效：{'；'.join(open_gaps)}")
    if ended := training_data.dataset_gaps(a["card"], today()):
        return Validity(False, "right_ended", f"{a['id']}：{'；'.join(ended)}")
    if (a["next_review"] or "") < today().isoformat():
        return Validity(False, "review_due", f"{a['id']} 的复审已到期（{a['next_review']}）")
    return Validity(True, "valid", "有效")


def approved(name_or_id: str, kind: str | None = None) -> bool:
    return validity(name_or_id, kind).ok


def _say(line: str) -> None:
    """One line for the person at the terminal. Everything that the commands of this module print goes through here: a card, a report or a policy file can hold
    a line break or an escape sequence, and would write lines of its own."""
    print(printable(line, 4000))


def _say_yaml(value: dict) -> None:
    for line in yaml.safe_dump(value, allow_unicode=True, sort_keys=False).split("\n"):
        print(printable(line, len(line) * 12))  # nothing is cut: this is the whole card


def _card_arguments(s) -> None:
    """An asset from its card to its end."""
    x = s.add_parser("add", help="从 YAML 资产卡片登记")
    x.add_argument("card", type=Path)
    x.add_argument("--by", default="", help="申报人，本人在终端登录；不写时记录操作系统账号")
    s.add_parser("show").add_argument("id")
    for n in ("approve", "reject", "retire"):
        x = s.add_parser(n)
        x.add_argument("id")
        x.add_argument("--by", required=True)


def _risk_arguments(s) -> None:
    """A gap that people accept for a time."""
    x = s.add_parser("accept-risk", help="写一条风险接受，并签第一个名字")
    x.add_argument("id")
    for f in ("control", "text", "compensating", "by"):
        x.add_argument(f"--{f}", required=True)
    x.add_argument("--days", type=int, default=90), reviewers.change_option(x)
    x = s.add_parser("sign-risk", help="在风险接受上签字；签齐才生效（GOV-06）")
    x.add_argument("id")
    x.add_argument("--by", required=True), reviewers.change_option(x)


def _check_arguments(s) -> None:
    """What a check found on the asset."""
    x = s.add_parser("record-check", help="把检查命令的 JSON 结果记到资产上；没有通过时不能批准")
    x.add_argument("id")
    x.add_argument("name", help="检查的名称，例如 deployment；复测用同一个名称")
    x.add_argument("report", type=Path, help="检查命令加 --format json 的输出文件")
    x.add_argument("--build", default="", help="被检查的构建或提交编号。报告中没有运行编号（run）时必须写：否则内容相同的两次检查分不开，按同一个结果处理")


def _list_arguments(s) -> None:
    """What there is, what is due, and who uses what."""
    s.add_parser("list")
    s.add_parser("due")
    s.add_parser("lineage", help="来源和下游使用者（DAT-11）").add_argument("id")


def arguments(p):
    """Returns the group of commands: asset_commands.py adds those of the other modules."""
    s = p.add_subparsers(dest="action", required=True)
    _card_arguments(s)
    _risk_arguments(s)
    _check_arguments(s)
    _list_arguments(s)
    p.set_defaults(fn=run)
    return s


def _signed(missing: list[str]) -> str:
    return f"还没有生效，等待签署：{'、'.join(missing)}" if missing else "已签齐，生效"


def _add_card(a) -> None:
    card = config_files.mapping(a.card)
    if a.by:
        reviewers.login(a.by)
    with config_files.naming(a.card):
        aid = add(card, a.by)
    r = get(aid)
    _say(f"{aid}  {r['level']}：{'；'.join(grade(r['card'])[1])}")
    for x in fact_lines(r["card"]) + data_notes(r):
        _say(f"   {x}")
    for x in problems(r["card"]) + check_gaps(r) + data_gaps(r):
        _say(f"  ⛔ {x}")


def _show_and_approve(a) -> None:
    """The approver sees everything that the signature is for, and then gives the passphrase."""
    r, shown = get(a.id), basis(a.id)
    _say(f"{r['id']}  {printable(r['name'], 100)}  {r['level']}：{printable('；'.join(grade(r['card'])[1]), 600)}")
    for x in fact_lines(r["card"]) + data_notes(r):  # before the passphrase: the approver confirms these answers too
        _say(f"   {x}")
    for x in checks(a.id):
        _say(f"   检查 {printable(x['name'], 60)}：{'没有通过' if x['blocking'] else '需要人工评审' if x['review'] else '通过'}（对象 {printable(x['target'], 200)}，记录人 {printable(x['by'], 60)}）")
    if old := lapsed_approvals(a.id):
        _say(f"   资产卡片、检查结果或风险接受在签字之后有变化，这些人要重新批准：{'、'.join(old)}")
    reviewers.login(a.by)
    _say(approve(a.id, a.by, shown))


def _take_report(a) -> int:
    """The result of a check goes to the asset. 2: it did not pass."""
    try:
        report = finding_output.outcome_of(json.loads(a.report.read_text("utf-8")))
    except (OSError, ValueError) as e:
        raise AssetError(f"读不出检查结果 {a.report}：{e}") from e
    target, found = report["target"], report["findings"]
    last = {x["name"]: x["n"] for x in checks(a.id)}.get(a.name)
    blocked = record_check(a.id, a.name, str(target), found, evidence=report, build=a.build)
    if last in {x["n"] for x in checks(a.id)}:
        _say("与上一次上报的内容、运行编号和构建相同，按同一个结果处理，已有的签字不变")
    _say(f"{a.name}：{'没有通过，复测通过或签齐风险接受之前不能批准' if blocked else '已记录，不阻止批准'}")
    return 2 if blocked else 0


def _show_and_sign(a) -> None:
    """The signer sees the whole risk and the gaps of today, and then gives the passphrase."""
    r = risk(a.id)
    shown = basis(r["asset"])
    for name, v in (("资产", r["asset"]), ("控制", r["control"]), ("理由", r["text"]), ("补偿控制", r["compensating"]), ("有效期至", f"{r['expires']}（{day_ends(r['expires'])}）"), ("已签", r["accepted_by"]), ("还缺（对现在的卡片和检查结果）", "、".join(r["missing"]) or "无"),
                    ("现在的缺口", "；".join(open_problems(r["asset"], r["control"])) or "没有")):
        _say(f"{name}：{printable(v, 400)}")
    reviewers.login(a.by)
    _say(f"{a.id} {_signed(sign_risk(a.id, a.by, shown, a.change))}")


def _lapsed(r: dict, known: training_data.Registry) -> str:
    """Why an approved asset does not count any more, for its line in the list."""
    v = known.validity(r["id"])
    if r["state"] != "approved":
        return ""
    # Withdrawn training data does not stop a running model, but somebody has to decide about it
    return f"  ⛔ {v.text}" if not v.ok else "".join(f"  ⛔ {x}" for x in data_gaps(r, known)[:1])


def run(a) -> int:
    if a.action == "add":
        _add_card(a)
    elif a.action == "show":
        _say_yaml({**get(a.id), "facts": fact_lines(get(a.id)["card"]) + data_notes(get(a.id)), "checks": checks(a.id), "validity": validity(a.id).text})
    elif a.action == "approve":
        _show_and_approve(a)
    elif a.action in ("reject", "retire"):
        reviewers.login(a.by)
        set_state(a.id, {"reject": "rejected", "retire": "retired"}[a.action], a.by)
    elif a.action == "record-check":
        return _take_report(a)
    elif a.action == "accept-risk":
        reviewers.login(a.by)
        rid = accept_risk(a.id, a.control, a.text, a.compensating, a.by, a.days, a.change)
        _say(f"{rid}  {_signed(risk(rid)['missing'])}  {day_ends(risk(rid)['expires'])}")
    elif a.action == "sign-risk":
        _show_and_sign(a)
    elif a.action == "lineage":
        _say_yaml(lineage(a.id))
    elif a.action == "due":
        for r in due():
            _say(f"{r['date']}  {r['what']}  {r['id']}  {printable(r['name'], 100)}  {day_ends(r['date'])}")
    else:
        known = _registry()
        for r in known.assets:
            _say(f"{r['id']:<14}{r['level']:<4}{r['state']:<10}{r['next_review'] or '-':<12}{printable(r['name'], 100)}{_lapsed(r, known)}")
    return 0

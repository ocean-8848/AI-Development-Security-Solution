"""K01 asset inventory and intake. The level follows from the answers; nobody types it in."""
from __future__ import annotations

import json
import time
from collections import namedtuple
from datetime import date, timedelta
from pathlib import Path

import yaml

from . import people
from .models import printable
from .store import canonical, db, emit, rows

TYPES = {"saas": "SAAS", "model": "MDL", "app": "APP", "agent": "AGT", "plugin": "PLG", "kb": "KB", "prompt": "PRM", "devtool": "DEV"}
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
CREATE TABLE IF NOT EXISTS risk_signatures(risk TEXT, person TEXT, role TEXT, at REAL, PRIMARY KEY(risk, person));"""


class AssetError(ValueError):
    pass


Validity = namedtuple("Validity", "ok reason text")  # reason: valid | unregistered | wrong_type | not_approved | review_due | exception_ended


def _is_public(card: dict) -> bool:
    """`exposure` (internal | partner | public) is the finer answer. Any other value, for example 待确认, counts as public, and so does a missing answer."""
    if card.get("exposure") is None:
        return card.get("public") is not False
    return card["exposure"] not in ("internal", "partner") or card.get("public") is True


def grade(card: dict) -> tuple[str, list[str]]:
    """Handbook chapter 01, section 5. Returns (level, reasons). A missing answer counts as the worst answer."""
    d, r = card.get("max_data_level", "L4"), card.get("max_operation_level", "R3")
    if d not in DATA or r not in OPS:
        raise AssetError("max_data_level 必须是 L1–L4，max_operation_level 必须是 R0–R3")
    if card.get("vendor_max_data_level", "L4") not in DATA:
        raise AssetError("vendor_max_data_level 必须是 L1–L4")
    yes = lambda k: card.get(k) is not False  # an empty answer or 待确认 is not a no
    s3 = [t for ok, t in ((d == "L4", "处理 L4 数据"), (r == "R3", "能执行 R3 操作"), (_is_public(card), "面向公众开放"),
                          (yes("affects_people_or_money"), "输出直接影响资金、法律权益或人身安全")) if ok]
    if s3:
        return "S3", s3
    s2 = [t for ok, t in ((d == "L3", "处理 L3 数据"), (r == "R2", "能执行 R2 操作"), (yes("in_business_process"), "输出进入业务流程")) if ok]
    return ("S2", s2) if s2 else ("S1", ["没有命中 S2 和 S3 条件"])


def problems(card: dict) -> list[str]:
    """Combinations that the intake review must not let through unexplained."""
    out = []
    if card.get("reads_t4", True) and card.get("max_operation_level", "R3") >= "R2" and not card.get("policy_gateway"):
        out.append("读取 T4 内容，又能执行 R2 及以上操作，但没有接入策略网关（AGT-07）")
    if card.get("max_operation_level", "R3") == "R3" and not card.get("human_approval"):
        out.append("能执行 R3 操作，但没有人工确认（AGT-08）")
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
    covered = {r["control"] for r in a["risks"] if r["in_force"]}
    return [p for p in problems(a["card"]) if p.rpartition("（")[2].rstrip("）") not in covered]


def inherited(card: dict) -> str | None:
    """Data and models made from other assets keep the highest level of their sources (DAT-11). A summary or redaction may lower it when
    the business owner of such a source signs off with a reason; a model also needs an extraction test, because redaction does not stop a
    model from repeating rare strings. Returns the inherited level, or None when the card has no sources."""
    src = card.get("derived_from") or []
    if not src:
        return None
    found = {}
    with db(SCHEMA) as c:
        for r in rows(c.execute("SELECT id, name, card FROM assets")):
            found[r["id"]] = found[r["name"]] = json.loads(r["card"])
    if missing := [x for x in src if x not in found]:
        raise AssetError(f"来源未登记：{'、'.join(map(str, missing))}（DAT-11）")
    top = max(found[x].get("max_data_level", "L4") for x in src)
    if card.get("max_data_level", "L4") >= top:
        return top
    g = card.get("regraded") if isinstance(card.get("regraded"), dict) else {}
    owners = {(found[x].get("owners") or {}).get("business") for x in src if found[x].get("max_data_level", "L4") == top}
    need = [t for ok, t in ((str(g.get("reason", "")).strip(), "reason：怎样汇总或脱敏"),
                            (g.get("approved_by") in owners, f"approved_by：{top} 来源的业务责任人（{'、'.join(sorted(map(str, owners)))}）"),
                            (card.get("type") != "model" or str(g.get("extraction_test", "")).strip(), "extraction_test：训练数据提取测试的结果")) if not ok]
    if need:
        raise AssetError(f"来源中最高是 {top}，派生资产写的是 {card.get('max_data_level')}。降级需要在 regraded 写明 {'；'.join(need)}（DAT-11）")
    return top


def lineage(aid: str) -> dict:
    """Upstream sources and downstream users of an asset, from the cards."""
    a = get(aid)
    down = [r["name"] for r in listing() if a["name"] in (r["card"].get("derived_from") or []) or a["id"] in (r["card"].get("derived_from") or [])]
    return {"asset": a["name"], "level": a["card"].get("max_data_level"), "from": a["card"].get("derived_from") or [],
            "regraded": a["card"].get("regraded"), "used_by": down}


def add(card: dict) -> str:
    if card.get("type") not in TYPES or not card.get("name"):
        raise AssetError(f"需要 name 和 type（{'、'.join(TYPES)}）")
    owners = card.get("owners") or {}
    if not owners.get("business") or not owners.get("technical"):
        raise AssetError("需要业务责任人和技术责任人（GOV-02）")
    inherited(card)
    level, why = grade(card)
    with db(SCHEMA) as c:
        n = c.execute("SELECT count(*) FROM assets WHERE type=?", (card["type"],)).fetchone()[0] + 1
        aid = f"AI-{TYPES[card['type']]}-{n:04d}"
        c.execute("INSERT INTO assets VALUES(?,?,?,?,?,'review',NULL,NULL)", (aid, card["type"], card["name"], canonical(card), level))
    emit("asset_added", "assets", asset=aid, level=level, reasons=why)
    return aid


def get(aid: str) -> dict:
    with db(SCHEMA) as c:
        r = c.execute("SELECT * FROM assets WHERE id=? OR name=?", (aid, aid)).fetchone()
        if not r:
            raise AssetError(f"资产未登记：{aid}")
        r = dict(r)
        r["approvals"] = rows(c.execute("SELECT person, role FROM asset_approvals WHERE asset=?", (r["id"],)))
        r["risks"] = rows(c.execute("SELECT * FROM risks WHERE asset=?", (r["id"],)))
        for x in r["risks"]:
            x["signatures"] = rows(c.execute("SELECT person, role FROM risk_signatures WHERE risk=? ORDER BY at", (x["id"],)))
    r["card"] = json.loads(r["card"])
    for x in r["risks"]:
        # Worked out at every read: when the asset moves to a higher level, the signatures of the lower level are not enough any more.
        x["missing"] = [name for role, name in SIGNERS[r["level"]].items() if not any(_signs_as(role, r, s) for s in x["signatures"])]
        x["in_force"] = x["state"] == "open" and not x["missing"] and x["expires"] >= date.today().isoformat()
    return r


def _signs_as(role: str, asset: dict, who: dict) -> bool:
    return who["person"] == asset["card"]["owners"]["business"] if role == "owner" else who["role"] == role


def change(aid: str, **fields) -> str:
    """Any change of model, tools, data or exposure sends the asset back to review (GOV-12)."""
    a = get(aid)
    card = {**a["card"], **fields}
    inherited(card)
    level, _ = grade(card)
    with db(SCHEMA) as c:
        c.execute("UPDATE assets SET card=?, level=?, state='review' WHERE id=?", (canonical(card), level, a["id"]))
        c.execute("DELETE FROM asset_approvals WHERE asset=?", (a["id"],))
    emit("asset_changed", "assets", asset=a["id"], fields=sorted(fields), level_before=a["level"], level=level)
    return level


def approve(aid: str, person: str) -> str:
    """Returns the new state. The caller has authenticated `person`."""
    who, a = people.get(person), get(aid)
    if a["state"] == "retired":
        raise AssetError("资产已退役")
    if person in a["card"]["owners"].values() and a["level"] != "S1":
        raise AssetError("责任人不能批准自己的 S2–S3 资产")
    if open_gaps := gaps(a):
        raise AssetError("不能批准：" + "；".join(open_gaps))
    with db(SCHEMA) as c:
        c.execute("INSERT OR REPLACE INTO asset_approvals VALUES(?,?,?,?)", (a["id"], person, who["role"], time.time()))
        have = [r[0] for r in c.execute("SELECT role FROM asset_approvals WHERE asset=?", (a["id"],))]
        done = all(len(have) >= n if role == "any" else have.count(role) >= n for role, n in APPROVALS[a["level"]].items())
        if done:
            c.execute("UPDATE assets SET state='approved', reviewed=?, next_review=? WHERE id=?",
                      (date.today().isoformat(), (date.today() + timedelta(REVIEW_DAYS[a["level"]])).isoformat(), a["id"]))
            c.execute("DELETE FROM asset_approvals WHERE asset=?", (a["id"],))  # the next review needs every approver again; the audit log keeps the names
    people.record_approval("asset", a["id"], person, "assets", complete=done)
    return "approved" if done else "review"


def set_state(aid: str, state: str, by: str) -> None:
    if state not in ("rejected", "retired", "suspended"):
        raise AssetError("状态无效")
    a = get(aid)
    with db(SCHEMA) as c:
        c.execute("UPDATE assets SET state=? WHERE id=?", (state, a["id"]))
        c.execute("DELETE FROM asset_approvals WHERE asset=?", (a["id"],))
    emit("asset_state", "assets", asset=a["id"], state=state, user=by)


def accept_risk(aid: str, control: str, text: str, compensating: str, person: str, days: int) -> str:
    """Write a risk acceptance with its first signature. It covers a gap only after everybody in SIGNERS has signed (sign_risk)."""
    a = get(aid)
    if not text.strip() or not compensating.strip():
        raise AssetError("风险接受必须写明理由和补偿控制（GOV-07）")
    if days < 1:
        raise AssetError(f"{a['level']} 的有效期是 1 至 {ACCEPT_DAYS[a['level']]} 天（GOV-07）")
    expires = (date.today() + timedelta(days)).isoformat()
    with db(SCHEMA) as c:
        rid = f"RA-{date.today().year}-{c.execute('SELECT count(*) FROM risks').fetchone()[0] + 1:03d}"
        _sign(c, a, {"id": rid, "control": control, "expires": expires, "signatures": []}, person)
        c.execute("INSERT INTO risks VALUES(?,?,'acceptance',?,?,?,?,?,'open')", (rid, a["id"], control, text, compensating, person, expires))
    _record_signature(a["id"], rid, person)
    return rid


def risk(rid: str) -> dict:
    with db(SCHEMA) as c:
        r = c.execute("SELECT asset FROM risks WHERE id=?", (rid,)).fetchone()
    if not r:
        raise AssetError(f"没有这条风险接受：{rid}")
    return next(x for x in get(r["asset"])["risks"] if x["id"] == rid)


def sign_risk(rid: str, person: str) -> list[str]:
    """Add one signature. Returns who still has to sign. The caller has authenticated `person`."""
    with db(SCHEMA) as c:
        r = risk(rid)
        if r["expires"] < date.today().isoformat():
            raise AssetError(f"{rid} 已经到期，请重新写一条")
        _sign(c, get(r["asset"]), r, person)
        c.execute("UPDATE risks SET accepted_by=accepted_by||'、'||? WHERE id=?", (person, rid))
    return _record_signature(r["asset"], rid, person)


def _sign(c, a: dict, r: dict, person: str) -> None:
    """Every signature passes the rules of the level that the asset has now, also when the acceptance was written at a lower level."""
    level, who = a["level"], people.get(person)
    if r["expires"] > (date.today() + timedelta(ACCEPT_DAYS[level])).isoformat():
        raise AssetError(f"{level} 的有效期最长 {ACCEPT_DAYS[level]} 天（GOV-07）")
    if level == "S3" and r["control"] == "AGT-08":
        raise AssetError("不能对 S3 场景的 R3 人工确认要求批准例外（GOV-08）")
    if not any(_signs_as(role, a, {"person": person, "role": who["role"]}) for role in SIGNERS[level]):
        raise AssetError(f"{level} 的风险接受由{'和'.join(SIGNERS[level].values())}签署，{person} 不能签（GOV-06）")
    if any(s["person"] == person for s in r["signatures"]):
        raise AssetError(f"{person} 已经签过 {r['id']}")
    c.execute("INSERT INTO risk_signatures VALUES(?,?,?,?)", (r["id"], person, who["role"], time.time()))


def _record_signature(aid: str, rid: str, person: str) -> list[str]:
    r = risk(rid)
    people.record_approval("risk", aid, person, "assets", id=rid, control=r["control"], expires=r["expires"], complete=not r["missing"])
    return r["missing"]


def due(today: str | None = None, window: int = 14) -> list[dict]:
    """Reviews and risk acceptances that are late or end within `window` days."""
    limit = (date.fromisoformat(today) if today else date.today()) + timedelta(window)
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
    if (a["next_review"] or "") < date.today().isoformat():
        return Validity(False, "review_due", f"{a['id']} 的复审已到期（{a['next_review']}）")
    if open_gaps := gaps(a):
        return Validity(False, "exception_ended", f"{a['id']} 依赖的例外已失效：{'；'.join(open_gaps)}")
    return Validity(True, "valid", "有效")


def approved(name_or_id: str, kind: str | None = None) -> bool:
    return validity(name_or_id, kind).ok


def register(sub) -> None:
    p = sub.add_parser("asset", help="K01 资产清单与准入")
    s = p.add_subparsers(dest="action", required=True)
    s.add_parser("add", help="从 YAML 资产卡片登记").add_argument("card", type=Path)
    s.add_parser("show").add_argument("id")
    for n in ("approve", "reject", "retire"):
        x = s.add_parser(n)
        x.add_argument("id")
        x.add_argument("--by", required=True)
    x = s.add_parser("accept-risk", help="写一条风险接受，并签第一个名字")
    x.add_argument("id")
    for f in ("control", "text", "compensating", "by"):
        x.add_argument(f"--{f}", required=True)
    x.add_argument("--days", type=int, default=90)
    x = s.add_parser("sign-risk", help="在风险接受上签字；签齐才生效（GOV-06）")
    x.add_argument("id")
    x.add_argument("--by", required=True)
    s.add_parser("list")
    s.add_parser("due")
    s.add_parser("lineage", help="来源和下游使用者（DAT-11）").add_argument("id")

    def lapsed(r: dict) -> str:
        v = validity(r["id"])
        return "" if v.ok or r["state"] != "approved" else f"  ⛔ {v.text}"

    def signed(missing: list[str]) -> str:
        return f"还没有生效，等待签署：{'、'.join(missing)}" if missing else "已签齐，生效"

    def run(a) -> int:
        if a.action == "add":
            card = yaml.safe_load(a.card.read_text("utf-8"))
            aid = add(card)
            r = get(aid)
            print(f"{aid}  {r['level']}：{'；'.join(grade(card)[1])}")
            for x in problems(card):
                print("  ⛔", x)
        elif a.action == "show":
            print(yaml.safe_dump({**get(a.id), "validity": validity(a.id).text}, allow_unicode=True, sort_keys=False))
        elif a.action == "approve":
            people.login(a.by)
            print(approve(a.id, a.by))
        elif a.action in ("reject", "retire"):
            people.login(a.by)
            set_state(a.id, {"reject": "rejected", "retire": "retired"}[a.action], a.by)
        elif a.action == "accept-risk":
            people.login(a.by)
            rid = accept_risk(a.id, a.control, a.text, a.compensating, a.by, a.days)
            print(rid, signed(risk(rid)["missing"]))
        elif a.action == "sign-risk":
            r = risk(a.id)
            for name, v in (("资产", r["asset"]), ("控制", r["control"]), ("理由", r["text"]), ("补偿控制", r["compensating"]), ("有效期至", r["expires"]), ("已签", r["accepted_by"])):
                print(f"{name}：{printable(v, 400)}")
            people.login(a.by)
            print(a.id, signed(sign_risk(a.id, a.by)))
        elif a.action == "lineage":
            print(yaml.safe_dump(lineage(a.id), allow_unicode=True, sort_keys=False))
        elif a.action == "due":
            for r in due():
                print(f"{r['date']}  {r['what']}  {r['id']}  {r['name']}")
        else:
            for r in listing():
                print(f"{r['id']:<14}{r['level']:<4}{r['state']:<10}{r['next_review'] or '-':<12}{r['name']}{lapsed(r)}")
        return 0
    p.set_defaults(fn=run)

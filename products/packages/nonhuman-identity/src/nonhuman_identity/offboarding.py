"""K12 offboarding: what one person owns, what still rests on their yes, and what became of each of them.

After a person leaves, each identity, secret and task needs one of three results: handed over, switched off, or accepted for a limited time (USE-16, IAM-23).
Until then its identity gets no token and its task may not run. What the person approved for a time, and is not used up, stops to count the same day:
the component that owns the record sees to that. Here it is listed until somebody else confirms it or it is ended.
"""
from __future__ import annotations

import time

from human_approval import reviewers
from inspection_runtime.data_types import printable
from inspection_runtime.state_store import db, emit, rows, today
from inspection_runtime.tool_links import MissingTool
from . import agent_identities
from .other_tools import assets, decisions, incidents, vault, verification

SCHEMA = """CREATE TABLE IF NOT EXISTS scheduled_tasks(id TEXT PRIMARY KEY, agent TEXT, owner TEXT, schedule TEXT, state TEXT);
CREATE TABLE IF NOT EXISTS handovers(kind TEXT, item TEXT, from_person TEXT, to_person TEXT, by TEXT, at REAL);"""
KINDS = {"identity": "身份", "secret": "密钥", "task": "定时任务"}
# What rests on the yes of a person: how somebody else confirms it. None of them can be handed over: another person has to look and decide.
GRANTS = {"exception": ("批准的例外", "nonhuman-identity offboarding exempt …，由另一名安全人员重新批准"), "risk": ("签署的风险接受", "ai-asset-registry sign-risk <编号> --by <签署人>，由同一角色的在职人员签署"),
          "review": ("进行中的复核", "decision-review review <编号> --by <复核人>，由另一人从证据开始"), "request": ("进行中的带外核验", "action-verification，由另一人重做回拨或批准"),
          "triage": ("自动关闭告警的授权", "incident-response triage level …，由另一名安全人员批准")}
OPEN = "未核销"


class OffboardingError(ValueError):
    pass


def add_task(task: str, agent: str, owner: str, schedule: str) -> None:
    """Register a scheduled task. The scheduler asks may_run() before each run."""
    who = reviewers.here("登记定时任务")
    reviewers.get(owner)
    if agent not in {x["id"] for x in agent_identities.listing()}:
        raise OffboardingError(f"任务要绑定一个已登记的身份：{agent}")
    with db(SCHEMA) as c:
        if c.execute("SELECT 1 FROM scheduled_tasks WHERE id=?", (task,)).fetchone():
            raise OffboardingError(f"任务已登记：{task}")
        c.execute("INSERT INTO scheduled_tasks VALUES(?,?,?,?,'active')", (task, agent, owner, schedule))
    emit("task_registered", "offboarding", task=task, agent=agent, owner=owner, schedule=schedule, user=who)


def may_run(task: str) -> dict:
    """Raises when the task, its owner or its identity is not valid any more."""
    with db(SCHEMA) as c:
        t = c.execute("SELECT * FROM scheduled_tasks WHERE id=?", (task,)).fetchone()
        if not t or t["state"] != "active":
            emit("task_denied", "offboarding", task=task, reason="state")
            raise OffboardingError(f"任务没有登记或已停用：{task}")
        if not reviewers.accountable("task", task, t["owner"]):
            emit("task_denied", "offboarding", task=task, agent=t["agent"], owner=t["owner"], reason="owner_left")
            raise OffboardingError(f"任务的负责人已离开，先移交、停用或批准例外：{task}（USE-16）")
        agent_identities.usable(t["agent"])
    emit("task_run", "offboarding", task=task, agent=t["agent"], owner=t["owner"])
    return dict(t)


def _found(read) -> list:
    """What another tool knows. A tool that is not installed knows nothing here; unseen() says so."""
    try:
        return read()
    except MissingTool:
        return []


def unseen() -> list[str]:
    """What nobody looked at, because the tool that keeps it is not installed."""
    out = []
    for what, tool in ((KINDS["secret"], vault), (GRANTS["review"][0], decisions), (GRANTS["request"][0], verification), (GRANTS["triage"][0], incidents)):
        try:
            tool()
        except MissingTool as e:
            out.append(f"{what}（没有安装 {e.tool}）")
    return out


def _all() -> list[dict]:
    """Every item with its owner."""
    with db(SCHEMA) as c:
        tasks = rows(c.execute("SELECT id, owner, state FROM scheduled_tasks ORDER BY id"))
    return [{"kind": k, "id": r.get("id") or r["name"], "owner": r.get("owner") or "", "on": r["state"] == "active"}
            for k, rs in (("identity", agent_identities.listing()), ("secret", _found(lambda: vault().listing())), ("task", tasks)) for r in rs]


def _item(kind: str, item: str) -> dict:
    if found := next((x for x in _all() if (x["kind"], x["id"]) == (kind, item)), None):
        return found
    raise OffboardingError(f"没有这一项：{kind} {item}")


def _grants(person: str) -> list[dict]:
    """What still rests on this person. The entry goes when somebody else confirmed it, or when it ended. `counts`: the person is here, in a role that
    may give this approval."""
    exceptions = reviewers.holds(person, *reviewers.EXCEPTION_ROLES)
    signed = lambda found: [(r["id"], person not in r["lapsed"]) for r in found if r["missing"] or person not in r["lapsed"]]
    return [{"kind": k, "id": i, "counts": counts} for k, found in (
        ("exception", [(f"{x['kind']}:{x['item']}", exceptions) for x in reviewers.exceptions_by(person)]), ("risk", signed(assets().signed_by(person))),
        ("review", [(i, reviewers.active(person)) for i in _found(lambda: decisions().in_review(person))]), ("request", signed(_found(lambda: verification().in_progress(person)))),
        ("triage", _found(lambda: [(i, reviewers.holds(person, *incidents().ALLOWING_ROLES)) for i in incidents().allowed_by(person)]))) for i, counts in found]


def items(person: str) -> list[dict]:
    """What this person owns, what was handed over from them, and what rests on their yes."""
    here = {p["id"] for p in reviewers.listing() if p["active"]}
    out, now = [], _all()
    for x in now:
        if x["owner"] == person:
            until = reviewers.exception_until(x["kind"], x["id"], person)
            out.append({**x, "state": "已停用" if not x["on"] else "在用" if person in here else "例外" if until else OPEN, "until": until})
    with db(SCHEMA) as c:
        moved = {(r["kind"], r["item"]) for r in c.execute("SELECT kind, item FROM handovers WHERE from_person=?", (person,))}
    out += [{**x, "state": "已移交", "until": None} for x in now if (x["kind"], x["id"]) in moved and x["owner"] != person]
    out += [{**x, "owner": person, "on": True, "state": "在用" if x["counts"] else OPEN, "until": None} for x in _grants(person)]
    return sorted(out, key=lambda x: (x["kind"], x["id"]))


def unsettled(person: str) -> list[dict]:
    return [x for x in items(person) if x["state"] == OPEN]


def deactivate(person: str, by: str) -> list[dict]:
    """The person leaves. Returns the items that still need a result."""
    return reviewers.deactivate(person, by, unsettled)


def change_role(person: str, role: str, by: str) -> list[dict]:
    """The person gets another job. Returns what they approved and may not approve any more: somebody else confirms or ends each of them."""
    return reviewers.change_role(person, role, by, unsettled)


def transfer(kind: str, item: str, to: str, by: str) -> str:
    """Hand an item over. An identity in use gets a new client secret, which is returned: the old owner may know the old one."""
    who = reviewers.require(by, "移交")
    x = _item(kind, item)
    reviewers.get(to)
    if who["role"] not in ("security", "admin") and by != x["owner"]:
        raise OffboardingError("只有当前负责人或安全角色可以移交")
    if to == x["owner"]:
        raise OffboardingError(f"{to} 已经是负责人")
    if to == by:
        raise OffboardingError("不能移交给自己，需要另一人办理（IAM-08）")
    secret = ""
    with db(SCHEMA) as c:
        if kind == "identity":
            secret = agent_identities.change_owner(item, to)
        elif kind == "secret":
            vault().change_owner(item, to)
        else:
            c.execute("UPDATE scheduled_tasks SET owner=? WHERE id=?", (to, item))
        c.execute("INSERT INTO handovers VALUES(?,?,?,?,?,?)", (kind, item, x["owner"], to, by, time.time()))
    reviewers.record_approval("handover", f"{kind}:{item}", by, "offboarding", owner=x["owner"], to=to)
    return secret


def stop(kind: str, item: str, by: str, reason: str) -> None:
    reviewers.require(by, "停用")
    if kind == "exception":
        return reviewers.withdraw_exception(*item.partition(":")[::2], by, reason)
    if kind in ("risk", "review", "triage"):
        end = {"risk": lambda: assets().close_risk, "review": lambda: decisions().drop_reviews, "triage": lambda: incidents().lower}[kind]
        end()(item, reason)
        return None
    _item(kind, item)
    if kind == "identity":
        agent_identities.revoke_agent(item, reason)
    elif kind == "secret":
        vault().disable(item, reason)
    else:
        with db(SCHEMA) as c:
            c.execute("UPDATE scheduled_tasks SET state='stopped' WHERE id=?", (item,))
        emit("task_stopped", "offboarding", task=item, reason=reason, user=by)


def exempt(kind: str, item: str, by: str, days: int, reason: str, change: str = "") -> None:
    reviewers.accept_absent_owner(kind, item, _item(kind, item)["owner"], by, days, reason, change)


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    s.add_parser("list", help="列出某人名下的每一项和状态；有未核销的项时返回 1").add_argument("person")
    x = s.add_parser("add-task", help="登记定时任务")
    x.add_argument("task"), x.add_argument("--agent", required=True), x.add_argument("--owner", required=True), x.add_argument("--schedule", required=True)
    reviewers.by_option(x)
    s.add_parser("may-run", help="调度器在每次运行前调用；不能运行时返回 2").add_argument("task")
    for n, h in (("transfer", "移交"), ("stop", "停用"), ("exempt", "批准限时的例外")):
        x = s.add_parser(n, help=h)
        x.add_argument("kind", choices=sorted({*KINDS, *GRANTS} - {"request"} if n == "stop" else KINDS)), x.add_argument("item"), x.add_argument("--by", required=True)
        if n == "transfer":
            x.add_argument("--to", required=True)
        else:
            x.add_argument("--reason", required=True)
        if n == "exempt":
            x.add_argument("--days", type=int, required=True, help=f"最多 {reviewers.EXCEPTION_DAYS} 天"), reviewers.change_option(x)

    def go(a) -> int:
        if a.action == "list":
            found = items(a.person)
            for x in found:
                until = f"（到 {today(x['until'])}）" if x["state"] == "例外" else ""
                print(f"{x['state']}{until}  {KINDS.get(x['kind']) or GRANTS[x['kind']][0]}  {printable(x['id'])}"
                      + (f"（{GRANTS[x['kind']][1]}）" if x["state"] == OPEN and x["kind"] in GRANTS else ""))
            left = sum(x["state"] == OPEN for x in found)
            print(f"共 {len(found)} 项，未核销 {left} 项")
            gaps = unseen()
            if gaps:
                print(f"没有核对：{'；'.join(gaps)}。在 products/ 目录运行 uv sync 装齐后再查一次")
            return 1 if left or gaps else 0
        if a.action == "add-task":
            reviewers.login_as(a.by)
            add_task(a.task, a.agent, a.owner, a.schedule)
        elif a.action == "may-run":
            try:
                may_run(a.task)
            except (OffboardingError, agent_identities.IdentityError) as e:
                print(f"⛔ {e}")
                return 2
        else:
            reviewers.login(a.by)
            if a.action == "transfer":
                if secret := transfer(a.kind, a.item, a.to, a.by):
                    print("新的客户端凭证（只显示一次）：", secret)
                elif a.kind == "secret":
                    print("已移交。原负责人可能知道这个值，请在提供方更换，再用 credential-management put <名称> --agent <Agent> 存入新值")
            elif a.action == "stop":
                stop(a.kind, a.item, a.by, a.reason)
            else:
                exempt(a.kind, a.item, a.by, a.days, a.reason, a.change)
        return 0
    p.set_defaults(fn=go)

"""K17 containment: show the plan first, run it as a named person, record each step and how to undo it.

Every automatic step can be undone. Steps that cannot be undone are `manual` on purpose.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

import yaml

from . import people, siem
from .models import home, printable
from .store import Audit, canonical, db, emit, new_id, now_iso, rows

SCHEMA = """CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, playbook TEXT, alert TEXT, params TEXT, by_ TEXT, opened REAL, contained REAL, state TEXT);
CREATE TABLE IF NOT EXISTS case_steps(case_id TEXT, n INTEGER, step TEXT, status TEXT, result TEXT, undo TEXT, at TEXT, PRIMARY KEY(case_id, n));"""
ROLES = ("security", "admin")


def load() -> dict:
    return yaml.safe_load((Path(__file__).parent / "playbooks.yaml").read_text("utf-8"))


# ---------- actions: each returns (result, undo). undo is [action, args] or None ----------

def _kill_agent(case: str, agent: str):
    from .gate import State
    State().kill(agent, case)
    return f"已停止 {agent}：工具网关、模型网关和出站代理都会拒绝它", ["resume_agent", {"agent": agent}]


def _resume_agent(case: str, agent: str):
    from .gate import State
    State().resume(agent)
    return f"已恢复 {agent}", None


def _revoke_identity(case: str, agent: str):
    from . import identity
    identity.revoke_agent(agent, case)
    return "已停用身份，已签发的令牌立即失效", None  # restore issues a new secret, so it is a step of its own (adss id restore …)


def _secrets_of(case: str, agent: str):
    from . import secretstore
    names = [s["name"] for s in secretstore.listing() if agent in s["allow"] and s["state"] == "active"]
    for n in names:
        secretstore.disable(n, case)
    return f"已停用密钥：{'、'.join(names) or '无'}", ["enable_secrets", {"names": names}] if names else None


def _disable_secret(case: str, name: str):
    from . import secretstore
    users = secretstore.disable(name, case)
    return f"已停用密钥 {name}。24 小时内的使用者：{'、'.join(users) or '无'}", ["enable_secrets", {"names": [name]}]


def _enable_secrets(case: str, names: list):
    from . import secretstore
    for n in names:
        secretstore.enable(n)
    return f"已恢复密钥：{'、'.join(names)}", None


def _disable_model(case: str, model: str):
    from . import modelgw
    modelgw.disable_model(model, case)
    return f"已停用模型 {model}", ["enable_model", {"model": model}]


def _enable_model(case: str, model: str):
    from . import modelgw
    modelgw.enable_model(model)
    return f"已恢复模型 {model}", None


def _take_down(case: str, target: str):
    from . import rag
    return f"已下线 {rag.take_down(target, case)} 篇文档", None  # each document needs a review before release (adss rag release …)


def _revoke_component(case: str, name: str):
    from . import registry
    return f"已撤销 {name}，需要清理 {len(registry.revoke(name, None, case))} 处安装", None


def _snapshot(case: str, **_):
    """Copy the evidence before anything changes."""
    with db(SCHEMA) as c:
        r = c.execute("SELECT alert, params FROM cases WHERE id=?", (case,)).fetchone()
    keys = {v for v in json.loads(r["params"]).values() if v}
    ev = [e for e in Audit().read() if keys & {str(e.get(k)) for k in ("agent", "session", "user", "model", "host", "name", "source", "key") if e.get(k)}]
    p = home() / "cases"
    p.mkdir(exist_ok=True, mode=0o700)
    (p / f"{case}.jsonl").write_text("\n".join(map(canonical, ev)), "utf-8")
    return f"已保存 {len(ev)} 条相关记录", None


ACTIONS = {"snapshot": _snapshot, "kill_agent": _kill_agent, "resume_agent": _resume_agent, "revoke_identity": _revoke_identity,
           "disable_secrets_of": _secrets_of, "disable_secret": _disable_secret, "enable_secrets": _enable_secrets,
           "disable_model": _disable_model, "enable_model": _enable_model, "take_down": _take_down, "revoke_component": _revoke_component}


def params_of(alert: dict) -> dict:
    ev = [e for e in alert["evidence"] if isinstance(e, dict)]
    pick = lambda k: next((str(e[k]) for e in reversed(ev) if e.get(k)), "")
    comp = next((x for e in ev for x in (e.get("changed") or []) + (e.get("unregistered") or [])), "")
    return {"agent": pick("agent"), "session": pick("session"), "user": pick("user"), "model": pick("model"), "component": pick("name") or comp,
            "target": pick("source"), "key": pick("key")}


def plan(name: str, params: dict) -> list[dict]:
    """The steps with their values. A step whose value is unknown becomes a manual step."""
    book = load().get(name)
    if not book:
        raise ValueError(f"没有这个剧本：{name}")
    out = []
    for s in book["steps"]:
        if "manual" in s:
            out.append({"manual": s["manual"]})
            continue
        args = {k: re.sub(r"\{(\w+)\}", lambda m: params.get(m[1], ""), v) for k, v in (s.get("with") or {}).items()}
        if missing := [k for k, v in args.items() if not v]:
            out.append({"manual": f"告警中没有 {'、'.join(missing)}，请人工确认后执行 {s['do']}", "instead_of": s["do"]})
        else:
            out.append({"do": s["do"], "with": args})
    return out


def run(name: str, params: dict, by: str, alert: str = "") -> str:
    """The caller has authenticated `by`. A step that fails does not stop the others: containment goes on."""
    if people.get(by)["role"] not in ROLES:
        raise ValueError("只有安全人员可以执行处置")
    if alert:
        siem.get(alert)  # an unknown alert stops here, before anything is switched off
    steps, case = plan(name, params), new_id("CASE")
    with db(SCHEMA) as c:
        c.execute("INSERT INTO cases VALUES(?,?,?,?,?,?,NULL,'open')", (case, name, alert, canonical(params), by, time.time()))
    for n, s in enumerate(steps, 1):
        undo = None
        if "manual" in s:
            status, result = "todo", s["manual"]
        else:
            try:
                (result, undo), status = ACTIONS[s["do"]](case, **s["with"]), "done"
            except Exception as e:  # noqa: BLE001 - any failure is a result that the operator must see
                status, result = "failed", f"{type(e).__name__}: {printable(str(e))}"
        with db(SCHEMA) as c:
            c.execute("INSERT INTO case_steps VALUES(?,?,?,?,?,?,?)", (case, n, canonical(s), status, result, canonical(undo) if undo else "", now_iso()))
        emit("playbook_step", "playbook", case=case, step=s.get("do", "manual"), status=status, user=by)
    _settle(case, by, first=True)
    return case


def _settle(case: str, by: str, first: bool) -> None:
    """The state of the case and of its alert follow from the steps. A case is contained when no step that stops something is missing: none
    failed, and none was left to a person because the alert did not name the object. Other manual steps keep only the alert open."""
    c = show(case)
    failed = sum(s["status"] == "failed" for s in c["steps"])
    todo = [json.loads(s["step"]) for s in c["steps"] if s["status"] == "todo"]
    state = "partial" if failed or any("instead_of" in s for s in todo) else "contained"
    if state != c["state"]:
        with db(SCHEMA) as x:
            x.execute("UPDATE cases SET contained=?, state=? WHERE id=?", (time.time(), state, case))
    if c["alert"]:
        siem.responded(c["alert"], case, by, failed, len(todo), first)


def finish(case: str, n: int, by: str, note: str) -> dict:
    """A person did step `n` by hand: a manual step, or one that failed. The caller has authenticated `by`."""
    if people.get(by)["role"] not in ROLES:
        raise ValueError("只有安全人员可以完成处置步骤")
    if not note.strip():
        raise ValueError("必须写明做了什么，以及怎样确认已经生效")
    c = show(case)
    if c["state"] == "undone":
        raise ValueError("这次处置已经复原。用 adss siem close <告警编号> --by <人员> --note <结论> 写结论")
    s = next((x for x in c["steps"] if x["n"] == n), None)
    if not s or s["status"] not in ("todo", "failed"):
        raise ValueError(f"{case} 的第 {n} 步不存在，或者已经完成")
    with db(SCHEMA) as x:
        x.execute("UPDATE case_steps SET status='done', result=?, at=? WHERE case_id=? AND n=?", (f"{s['result']} → {by}：{printable(note, 400)}", now_iso(), case, n))
    emit("playbook_step", "playbook", case=case, step=json.loads(s["step"]).get("do", "manual"), status="done", by_hand=True, user=by, note=note)
    _settle(case, by, first=False)
    return show(case)


def respond(alert_id: str, by: str) -> str:
    a = siem.get(alert_id)
    if not a["playbook"]:
        raise ValueError("这类告警没有剧本，需要人工处理")
    return run(a["playbook"], params_of(a), by, alert_id)


def undo(case: str, by: str) -> list[str]:
    """Undo the steps in reverse order, after the investigation."""
    if people.get(by)["role"] not in ROLES:
        raise ValueError("只有安全人员可以恢复")
    out = []
    for s in reversed(show(case)["steps"]):
        if s["status"] == "done" and s["undo"]:
            action, args = json.loads(s["undo"])
            out.append(ACTIONS[action](case, **args)[0])
            with db(SCHEMA) as c:
                c.execute("UPDATE case_steps SET status='undone' WHERE case_id=? AND n=?", (case, s["n"]))
            emit("playbook_undo", "playbook", case=case, step=action, user=by)
    if out:
        with db(SCHEMA) as c:
            c.execute("UPDATE cases SET state='undone' WHERE id=?", (case,))
    return out


def show(case: str) -> dict:
    with db(SCHEMA) as c:
        r = c.execute("SELECT * FROM cases WHERE id=?", (case,)).fetchone()
        if not r:
            raise ValueError(f"没有这个事件：{case}")
        return {**dict(r), "steps": rows(c.execute("SELECT * FROM case_steps WHERE case_id=? ORDER BY n", (case,)))}


def listing() -> list[dict]:
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT * FROM cases ORDER BY opened"))


def register(sub) -> None:
    p = sub.add_parser("respond", help="K17 止损剧本")
    s = p.add_subparsers(dest="action", required=True)
    s.add_parser("plan", help="只显示将要执行的步骤").add_argument("alert")
    x = s.add_parser("run")
    x.add_argument("alert"), x.add_argument("--by", required=True)
    x = s.add_parser("start", help="没有告警时，由安全人员直接启动剧本")
    x.add_argument("playbook", choices=list(load()))
    x.add_argument("params", nargs="+", metavar="名称=值", help="例如 target=wiki")
    x.add_argument("--by", required=True)
    x = s.add_parser("done", help="人工步骤已经做完，或失败的步骤已由人补做")
    x.add_argument("case"), x.add_argument("step", type=int), x.add_argument("--by", required=True)
    x.add_argument("--note", required=True, help="做了什么，怎样确认已经生效")
    x = s.add_parser("undo")
    x.add_argument("case"), x.add_argument("--by", required=True)
    s.add_parser("show").add_argument("case")
    s.add_parser("list")

    def steps(case: str) -> int:
        """Exit code: 0 contained, 1 needs a person because a step failed or had no object."""
        c = show(case)
        print(f"{case}  {c['state']}  用时 {(c['contained'] or time.time()) - c['opened']:.1f} 秒")
        for x in c["steps"]:
            print(f"  {x['n']}. {'✅' if x['status'] == 'done' else '✋' if x['status'] == 'todo' else '↩️' if x['status'] == 'undone' else '⛔'} {x['result']}")
        if c["alert"]:
            print(f"告警 {c['alert']}：{siem.get(c['alert'])['state']}")
        return 1 if c["state"] == "partial" else 0

    def go(a) -> int:
        if a.action == "plan":
            al = siem.get(a.alert)
            for i, x in enumerate(plan(al["playbook"], params_of(al)), 1):
                print(f"  {i}. " + (f"自动：{x['do']} {x['with']}" if "do" in x else f"人工：{x['manual']}"))
        elif a.action == "run":
            people.login(a.by)
            return steps(respond(a.alert, a.by))
        elif a.action == "start":
            if bad := [x for x in a.params if "=" not in x]:
                raise ValueError(f"参数要写成 名称=值：{'、'.join(bad)}")
            people.login(a.by)
            return steps(run(a.playbook, dict(x.split("=", 1) for x in a.params), a.by))
        elif a.action == "done":
            people.login(a.by)
            finish(a.case, a.step, a.by, a.note)
            return steps(a.case)
        elif a.action == "undo":
            people.login(a.by)
            print("\n".join(undo(a.case, a.by)))
        elif a.action == "show":
            steps(a.case)
        else:
            for c in listing():
                print(f"{c['id']}  {c['state']:<10}{c['playbook']:<16}{c['alert']}")
        return 0
    p.set_defaults(fn=go)

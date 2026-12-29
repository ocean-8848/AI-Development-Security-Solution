"""K17 containment: show the plan first, run it as a named person, record each step and how to undo it.

Every automatic step can be undone. Steps that cannot be undone are `manual` on purpose.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

import yaml

from human_approval import reviewers
from execution_control.agent_stop import StopControl
from inspection_runtime import state_files
from inspection_runtime.data_types import printable
from inspection_runtime.state_store import Audit, canonical, db, emit, new_id, now_iso, rows
from inspection_runtime.tool_links import MissingTool
from . import event_detection
from .other_tools import components, identities, model_gateway, protection, vault

SCHEMA = """CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, playbook TEXT, alert TEXT, params TEXT, by_ TEXT, opened REAL, contained REAL, state TEXT);
CREATE TABLE IF NOT EXISTS case_steps(case_id TEXT, n INTEGER, step TEXT, status TEXT, result TEXT, undo TEXT, at TEXT, PRIMARY KEY(case_id, n));
CREATE TABLE IF NOT EXISTS case_effects(case_id TEXT, n INTEGER, issued REAL, verified REAL, PRIMARY KEY(case_id, n));
CREATE TABLE IF NOT EXISTS case_receipts(case_id TEXT, n INTEGER, person TEXT, at REAL, PRIMARY KEY(case_id, n));"""
ROLES = ("security", "admin")


def load(path: Path | None = None) -> dict:
    """A playbook without a step that stops something would report a containment that never happened, so it is refused. A review (`kind: review`) stops nothing
    and never has a case: it says what to look at, how to judge it, and when the alert can be closed."""
    books = yaml.safe_load((path or Path(__file__).parent / "resources/containment_playbooks.yaml").read_text("utf-8"))
    for name, book in books.items():
        if book.get("kind") == "review":
            if "steps" in book or not book.get("look") or not isinstance(book["look"], list) or not book.get("normal") or not book.get("close_when") or book.get("attack", "contain-agent") not in books:
                raise ValueError(f"复核剧本 {name} 无效：要有 look、normal 和 close_when，不能有 steps；attack 是另一个剧本的名称")
            continue
        for s in book["steps"]:
            if ("manual" in s) == ("do" in s) or s.get("do", "snapshot") not in ACTIONS or not isinstance(s.get("containment", False), bool):
                raise ValueError(f"剧本 {name} 的步骤无效：{s}")
        if not any(s.get("containment") and s.get("do") != "snapshot" for s in book["steps"]):
            raise ValueError(f"剧本 {name} 没有必要止损动作（containment: true）")
    return books


# ---------- actions: each returns (result, undo). undo is [action, args] or None ----------

def _kill_agent(case: str, agent: str):
    StopControl().kill(agent, case, case)
    return f"已对 {agent} 下达停止命令：工具网关、模型网关和出站代理都会拒绝它", ["resume_agent", {"agent": agent}]


def _resume_agent(case: str, agent: str, by: str):
    return _again(f"{agent} 的停止命令", StopControl().resume(agent, by, case)), None


def _again(what: str, left: list[str]) -> str:
    """Another case, or a person, may still have a reason to stop the same thing."""
    return f"{what}：本次处置的原因已撤销，但它仍因其他原因停止：{'、'.join(printable(x) for x in left)}" if left else f"{what}：已解除"


def _revoke_identity(case: str, agent: str):
    identities().revoke_agent(agent, case, case)
    return "已停用身份，已签发的令牌立即失效", ["restore_identity", {"agent": agent}]


def _restore_identity(case: str, agent: str, by: str):
    left, secret = identities().end_revocation(agent, case, by)
    if left:
        return _again(f"身份 {agent}", left), None
    if not secret and identities().workload_only(agent):
        return f"身份 {agent}：可以使用。它没有客户端凭证，要由安全人员重新绑定工作负载：nonhuman-identity agent bind-workload …", None
    if not secret:
        return f"身份 {agent}：已经由人恢复，没有改动", None
    return f"身份 {agent}：已恢复，旧的令牌和凭证仍然无效。新的客户端凭证（只显示一次）：{secret}", None


def _secrets_of(case: str, agent: str):
    names = [s["name"] for s in vault().listing() if agent in s["allow"]]  # also one that is off already: it must stay off until this case ends too
    for n in names:
        vault().disable(n, case, case)
    return f"已停用密钥：{'、'.join(names) or '无'}", ["enable_secrets", {"names": names}] if names else None


def _disable_secret(case: str, name: str):
    users = vault().disable(name, case, case)
    return f"已停用密钥 {name}。24 小时内的使用者：{'、'.join(users) or '无'}", ["enable_secrets", {"names": [name]}]


def _enable_secrets(case: str, names: list, by: str):
    left = {n: vault().enable(n, by, case) for n in names}
    done = [n for n in names if not left[n]]
    return "；".join([f"密钥 {'、'.join(done)}：已恢复"] * bool(done) + [_again(f"密钥 {n}", why) for n, why in left.items() if why]), None


def _disable_model(case: str, model: str):
    model_gateway().disable_model(model, case, case)
    return f"已停用模型 {model}", ["enable_model", {"model": model}]


def _enable_model(case: str, model: str, by: str):
    return _again(f"模型 {model}", model_gateway().enable_model(model, by, case)), None


def _take_down(case: str, target: str):
    return f"已下线 {protection().take_down(target, case)} 篇文档", None  # each document needs a review before release (content-protection retrieval release …)


def _revoke_component(case: str, name: str):
    return f"已撤销 {name}，需要清理 {len(components().revoke(name, None, case, case))} 处安装", None


def _snapshot(case: str, **_):
    """Copy the evidence before anything changes."""
    with db(SCHEMA) as c:
        r = c.execute("SELECT alert, params FROM cases WHERE id=?", (case,)).fetchone()
    keys = {v for v in json.loads(r["params"]).values() if v}
    ev = [e for e in Audit().read() if keys & {str(e.get(k)) for k in ("agent", "session", "user", "model", "host", "name", "source", "key", "task", "server", "decoy", "credential") if e.get(k)}
          or keys & {printable(str(x)) for k in ("changed", "unregistered") for x in e.get(k) or []}]
    state_files.write("\n".join(map(canonical, ev)), "cases", f"{case}.jsonl")
    return f"已保存 {len(ev)} 条相关记录", None


def _block_keys(case: str, user: str):
    g = model_gateway()
    left = g.block_keys(user, _by(case), case, case, g.key_backend())
    return "已停用这个人的全部网关密钥" + (f"，还没有完成：{'；'.join(left)}" if left else ""), ["unblock_keys", {"user": user}]


def _unblock_keys(case: str, user: str, by: str):
    g = model_gateway()
    return _again("这个人的网关密钥", g.unblock_keys(user, by, case, g.key_backend())), None


def _by(case: str) -> str:
    with db(SCHEMA) as c:
        return c.execute("SELECT * FROM cases WHERE id=?", (case,)).fetchone()["by_"]


ACTIONS = {"block_keys": _block_keys, "unblock_keys": _unblock_keys, "snapshot": _snapshot, "kill_agent": _kill_agent, "resume_agent": _resume_agent, "revoke_identity": _revoke_identity, "restore_identity": _restore_identity,
           "disable_secrets_of": _secrets_of, "disable_secret": _disable_secret, "enable_secrets": _enable_secrets,
           "disable_model": _disable_model, "enable_model": _enable_model, "take_down": _take_down, "revoke_component": _revoke_component}


# ---------- checks: did the action take effect? Each reads the state that the gateways and services use, and returns what is still open ----------
# An action that ran is "issued". Only after its check found nothing open is it "done" (AGT-23, DET-16). snapshot stops nothing and has no check.

class Unseen(str):
    """Something open that no program here can look at. Only about this the word of a person counts."""


def _agent_stopped(agent: str, wait: float | None = None) -> list[str]:
    s = StopControl()
    return s.confirm_stop(agent, wait)["left"] if s.killed(agent) else [f"{agent} 没有处在停止状态：停止命令已经解除，或者没有下达"]


def _identity_ended(agent: str) -> list[str]:
    try:
        identities().usable(agent)  # the same test that every token passes at a resource
    except identities().IdentityError:
        return []
    return [f"{agent} 的令牌仍然可用"]


def _secrets_ended(agent: str) -> list[str]:
    return [f"密钥 {s['name']} 仍然可以取用" for s in vault().listing() if agent in s["allow"] and s["state"] == "active"] + \
           [Unseen(f"{agent} 在 24 小时内取走过 {n} 的值，停用条目不会让它失效。在提供方吊销后确认") for n in vault().delivered(agent)]


def _secret_ended(name: str) -> list[str]:
    return [f"密钥 {name} 仍然可以取用" for s in vault().listing() if s["name"] == name and s["state"] == "active"]


def _model_off(model: str) -> list[str]:
    return [] if model in model_gateway().disabled_models() else [f"模型 {model} 仍然可以调用"]


def _offline(target: str) -> list[str]:
    return [f"文档 {d} 仍然可以检索" for d in protection().online(target)]


def _component_revoked(name: str) -> list[str]:
    return [f"{name} {r['version']} 仍然可以安装" for r in components().listing() if r["name"] == name and r["state"] == "published"]


def _keys_dead(user: str) -> list[str]:
    g = model_gateway()
    return g.open_keys(user, g.key_backend())


CHECKS = {"block_keys": _keys_dead, "kill_agent": _agent_stopped, "revoke_identity": _identity_ended, "disable_secrets_of": _secrets_ended, "disable_secret": _secret_ended,
          "disable_model": _model_off, "take_down": _offline, "revoke_component": _component_revoked}


def params_of(alert: dict) -> dict:
    ev = [e for e in alert["evidence"] if isinstance(e, dict)]
    pick = lambda k: next((str(e[k]) for e in reversed(ev) if e.get(k)), "")
    return {**{k: pick(k) for k in ("project", "mr", "device", "source", "case", "subject", "decoy", "credential")}, "bait": "、".join(filter(None, (pick("decoy"), pick("credential")))), "alert": alert.get("id", ""), "agent": pick("agent"), "session": pick("session"), "user": pick("user") or pick("subject"), "model": pick("model"), "component": pick("object"),
            "target": pick("source") or pick("doc"), "key": pick("key"), "task": pick("task")}


def _in_registry(name: str) -> bool:
    try:
        return any(r["name"] == name for r in components().listing())
    except MissingTool:  # no registry here: every device has to be looked at by hand
        return False


def book_of(alert: dict) -> str:
    """The playbook of an alert, never none: an alert of an older version or of a rule file of the company can name one that is not here."""
    books, rule = load(), next((r for r in event_detection.load() if r["id"] == alert["rule"]), {})
    return next((x for x in (alert["playbook"], rule.get("playbook")) if x in books), event_detection.GENERAL)


def is_review(name: str) -> bool:
    return load().get(name, {}).get("kind") == "review"


def _review(book: dict) -> list[str]:
    return [*(f"看：{x}" for x in book["look"]), f"判断标准：{book['normal']}",
            f"结论是正常：incident-response detection close {{alert}} --by <自己的编号> --verdict benign --note <原因>",
            f"结论是需要改进：incident-response detection improve {{alert}} --by <自己的编号> --owner <负责人> --action <要改什么>",
            *([f"发现攻击或正在造成损失：incident-response containment start {book['attack']} --alert {{alert}} --by <自己的编号>"] if book.get("attack") else []),
            f"关闭条件：{book['close_when']}"]


def plan(name: str, params: dict) -> list[dict]:
    """The steps with their values. A step whose value is unknown, or that cannot work on this object, becomes a manual step."""
    book = load().get(name)
    if not book:
        raise ValueError(f"没有这个剧本：{name}")
    if book.get("kind") == "review":
        book = {"steps": [{"manual": x} for x in _review(book)]}
    out = []
    for s in book["steps"]:
        must = {"containment": True} if s.get("containment") else {}
        if "manual" in s:
            out.append({"manual": re.sub(r"\{(\w+)\}", lambda m: params.get(m[1]) or f"（告警中没有 {m[1]}，请先查明）", s["manual"]), **must})
            continue
        args = {k: re.sub(r"\{(\w+)\}", lambda m: params.get(m[1], ""), v) for k, v in (s.get("with") or {}).items()}
        if missing := [k for k, v in args.items() if not v]:
            out.append({"manual": f"告警中没有 {'、'.join(missing)}，请人工确认后执行 {s['do']}", "instead_of": s["do"], **must})
        elif s["do"] == "revoke_component" and not _in_registry(args["name"]):
            out.append({"manual": f"内部仓库中没有 {args['name']}，不能撤销。在装有它的每台设备上停用或移除，确认不再加载", "instead_of": s["do"], **must})
        else:
            out.append({"do": s["do"], "with": args, **must})
    return out


def run(name: str, params: dict, by: str, alert: str = "") -> str:
    """The caller has authenticated `by`. A step that fails does not stop the others: containment goes on."""
    if reviewers.require(by, "处置")["role"] not in ROLES:
        raise ValueError("只有安全人员可以执行处置")
    if is_review(name):
        raise ValueError(f"{name} 是复核，没有要停用的对象" + (f"。运行 incident-response containment plan {alert}，照它的步骤写结论" if alert else ""))
    if alert:
        event_detection.get(alert)  # an unknown alert stops here, before anything is switched off
    steps, case = plan(name, params), new_id("CASE")
    with db(SCHEMA) as c:
        c.execute("INSERT INTO cases VALUES(?,?,?,?,?,?,NULL,'open')", (case, name, alert, canonical(params), by, time.time()))
    for n, s in enumerate(steps, 1):
        undo = None
        if "manual" in s:
            status, result = "todo", s["manual"]
        else:
            try:
                (result, undo), status = ACTIONS[s["do"]](case, **s["with"]), "issued" if s["do"] in CHECKS else "done"
            except Exception as e:  # noqa: BLE001 - any failure is a result that the operator must see
                status, result = "failed", f"{type(e).__name__}: {printable(str(e))}"
        with db(SCHEMA) as c:
            c.execute("INSERT INTO case_steps VALUES(?,?,?,?,?,?,?)", (case, n, canonical(s), status, result, canonical(undo) if undo else "", now_iso()))
            if status == "issued":
                c.execute("INSERT INTO case_effects VALUES(?,?,?,NULL)", (case, n, time.time()))
        emit("playbook_step", "playbook", case=case, step=s.get("do", "manual"), status=status, user=by)
    _check_effects(case, by)  # after all commands are out: waiting for one confirmation must not delay the next command
    _settle(case, by, first=True)
    return case


def _left(step: dict, wait: float | None = None) -> list[str]:
    """What is still open for an automatic step, read now. A check that fails confirms nothing."""
    try:
        return CHECKS[step["do"]](**step["with"], **({"wait": wait} if step["do"] == "kill_agent" else {}))
    except Exception as e:  # noqa: BLE001 - not able to look is not the same as nothing left
        return [Unseen(f"无法核实：{type(e).__name__}: {printable(str(e))}")]


def _seen(left: list[str]) -> list[str]:
    """What the program itself sees as not stopped. No note of a person outweighs it."""
    return [x for x in left if not isinstance(x, Unseen)]


def _check_effects(case: str, by: str) -> None:
    """Look at every step that was issued, also when it was confirmed before, by the program or by a person: somebody may have switched the thing on
    again since. Then the step is open again. The word of a person stands only for what the program cannot see."""
    for s in show(case)["steps"]:
        step = json.loads(s["step"])
        if step.get("do") not in CHECKS or s["status"] != "issued" and not (s["status"] == "done" and s["issued"]):
            continue
        left = _left(step)
        if s["by_hand"]:
            left = _seen(left)
        if s["status"] == "done" and not left:
            continue
        with db(SCHEMA) as c:
            c.execute("DELETE FROM case_receipts WHERE case_id=? AND n=?", (case, s["n"]))  # what it said turned out to be wrong
            c.execute("UPDATE case_steps SET status=?, at=? WHERE case_id=? AND n=?", ("issued" if left else "done", now_iso(), case, s["n"]))
            c.execute("UPDATE case_effects SET verified=? WHERE case_id=? AND n=?", (None if left else time.time(), case, s["n"]))
        emit("playbook_effect", "playbook", case=case, step=step["do"], confirmed=not left, left=left, user=by)


def verify(case: str, by: str) -> dict:
    """Check again whether the commands of this case have taken effect. The caller has authenticated `by`."""
    if reviewers.require(by, "处置")["role"] not in ROLES:
        raise ValueError("只有安全人员可以核实处置")
    if show(case)["state"] == "undone":
        raise ValueError("这次处置已经复原")
    _check_effects(case, by)
    _settle(case, by, first=False)
    return show(case)


def open_effects(s: dict) -> list[str]:
    """For people: what is still open for an issued step, read now."""
    return _left(json.loads(s["step"]), 0) or ["核实已经通过，运行 incident-response containment verify <案件> --by <核对人> 记录"]


def _settle(case: str, by: str, first: bool) -> None:
    """The state of the case and of its alert follow from the steps. A case is contained, and gets its time, only when every step
    marked `containment` is done: the program confirmed its effect, or a person wrote how it was verified. A command that was only issued
    does not count. The other steps keep only the alert open."""
    c = show(case)
    failed = sum(s["status"] == "failed" for s in c["steps"])
    todo = sum(s["status"] in ("todo", "issued") for s in c["steps"])
    must = [s["status"] == "done" for s in c["steps"] if json.loads(s["step"]).get("containment")]
    state = c["state"] if not must else "contained" if all(must) else "partial"  # a case written before the mark existed keeps its state
    if state != c["state"]:
        with db(SCHEMA) as x:
            x.execute("UPDATE cases SET contained=?, state=? WHERE id=?", (time.time() if state == "contained" else None, state, case))
    if c["alert"]:
        event_detection.responded(c["alert"], case, by, failed, todo, first)


def finish(case: str, n: int, by: str, note: str) -> dict:
    """A person did step `n` by hand: a manual step, one that failed, or one whose effect no program can see. The caller has authenticated `by`.
    While the program sees that the thing still runs, the note is kept and the step stays open."""
    if reviewers.require(by, "处置")["role"] not in ROLES:
        raise ValueError("只有安全人员可以完成处置步骤")
    if not note.strip():
        raise ValueError("必须写明做了什么，以及怎样确认已经生效")
    c = show(case)
    if c["state"] == "undone":
        raise ValueError("这次处置已经复原。用 incident-response detection close <告警编号> --by <人员> --note <结论> 写结论")
    s = next((x for x in c["steps"] if x["n"] == n), None)
    if not s or s["status"] not in ("todo", "failed", "issued"):
        raise ValueError(f"{case} 的第 {n} 步不存在，或者已经完成")
    step, now = json.loads(s["step"]), time.time()
    against = _seen(_left(step, 0)) if step.get("do") in CHECKS else []
    status = s["status"] if against else "done"
    with db(SCHEMA) as x:
        x.execute("UPDATE case_steps SET status=?, result=?, at=? WHERE case_id=? AND n=?", (status, f"{s['result']} → {by}：{printable(note, 400)}", now_iso(), case, n))
        if not against:
            if step.get("do") in CHECKS:  # a step that failed has no entry yet; with one, it is looked at again like the others
                x.execute("INSERT OR IGNORE INTO case_effects VALUES(?,?,?,NULL)", (case, n, now))
            x.execute("UPDATE case_effects SET verified=? WHERE case_id=? AND n=?", (now, case, n))
            x.execute("INSERT OR REPLACE INTO case_receipts VALUES(?,?,?,?)", (case, n, by, now))
    emit("playbook_step", "playbook", case=case, step=step.get("do", "manual"), status=status, by_hand=True, user=by, approver=by, note=note, against=against)
    _settle(case, by, first=False)
    return show(case)


def respond(alert_id: str, by: str) -> str:
    reviewers.require(by, "执行处置", *ROLES)
    a = event_detection.get(alert_id)
    return run(book_of(a), params_of(a), by, alert_id)


def undo(case: str, by: str) -> list[str]:
    """Undo the steps in reverse order, after the investigation. One that fails stays as it is, and this can be called again. The lines are for the
    person at the terminal: one may hold a new client secret, so they go into no record."""
    if reviewers.require(by, "处置")["role"] not in ROLES:
        raise ValueError("只有安全人员可以恢复")
    out, open_ = [], 0
    for s in reversed(show(case)["steps"]):
        if s["status"] in ("done", "issued") and s["undo"]:
            action, args = json.loads(s["undo"])
            try:
                out.append(ACTIONS[action](case, **args, by=by)[0])
            except Exception as e:  # noqa: BLE001 - the other steps are undone all the same
                out.append(f"没有撤销第 {s['n']} 步（{action}）：{type(e).__name__}: {printable(str(e))}。处理后再运行一次 undo")
                open_ += 1
                emit("playbook_undo", "playbook", case=case, step=action, user=by, failed=True)
                continue
            with db(SCHEMA) as c:
                c.execute("UPDATE case_steps SET status='undone' WHERE case_id=? AND n=?", (case, s["n"]))
            emit("playbook_undo", "playbook", case=case, step=action, user=by)
    if out and not open_:
        with db(SCHEMA) as c:
            c.execute("UPDATE cases SET state='undone' WHERE id=?", (case,))
    return out


def still_stopped(case: str) -> list[str]:
    """For people, after undo: what this case switched off and what does not work now, whoever stopped it, with the next step. Read now."""
    out = []
    for s in show(case)["steps"]:
        step = json.loads(s["step"])
        do, args = step.get("do"), step.get("with") or {}
        if s["status"] == "failed" or do not in CHECKS:
            continue
        if do == "kill_agent" and (why := StopControl().killed(args["agent"])):
            out.append(f"{args['agent']} 仍被停止命令拒绝：{printable(why)}。下一步：撤销那个处置单，或者由人运行 tool-gateway policy resume {args['agent']}")
        elif do == "revoke_identity":
            try:
                identities().usable(args["agent"])
            except identities().IdentityError as e:
                out.append(f"身份 {args['agent']} 不能使用：{printable(str(e))}。下一步：nonhuman-identity agent restore {args['agent']} --by <人员>")
        elif do in ("disable_secrets_of", "disable_secret"):
            off = [x["name"] for x in vault().listing() if x["state"] != "active" and (args.get("agent") in x["allow"] or x["name"] == args.get("name"))]
            out += [f"密钥 {n} 仍然停用。下一步：撤销另一个处置单，或者用 credential-management put {n} --agent <Agent> 存入新的值" for n in off]
        elif do == "disable_model" and args["model"] in model_gateway().disabled_models():
            out.append(f"模型 {args['model']} 仍然停用。下一步：撤销另一个处置单，或者由人启用")
        elif do == "take_down":
            out.append(f"{args['target']} 的文档不会自动上线。下一步：数据源下线时先运行 content-protection retrieval release {args['target']} --by <人员>，"
                       "重新导入文档，再用 content-protection retrieval release-batch <数据源> --by <人员> 看清单后按批放行")
        elif do == "revoke_component":
            out.append(f"组件 {args['name']} 仍然撤销。下一步：由另一人评审后，用 component-trust registry submit <目录> --version <新版本> --by <提交人> 提交新版本")
    return out


def show(case: str) -> dict:
    with db(SCHEMA) as c:
        r = c.execute("SELECT * FROM cases WHERE id=?", (case,)).fetchone()
        if not r:
            raise ValueError(f"没有这个事件：{case}")
        return {**dict(r), "steps": rows(c.execute(
            "SELECT s.*, e.issued, e.verified, r.person AS by_hand FROM case_steps s LEFT JOIN case_effects e ON e.case_id=s.case_id AND e.n=s.n "
            "LEFT JOIN case_receipts r ON r.case_id=s.case_id AND r.n=s.n WHERE s.case_id=? ORDER BY s.n", (case,)))}


def containment_time(c: dict) -> str:
    """For people: from the start of the case to the last confirmed containment step. Cases of an older version have a time in the state "partial" too, so the state decides."""
    return f"{c['contained'] - c['opened']:.1f} 秒" if c["contained"] and c["state"] in ("contained", "undone") else "止损没有完成"


def listing() -> list[dict]:
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT * FROM cases ORDER BY opened"))


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    s.add_parser("plan", help="只显示将要执行的步骤").add_argument("alert")
    x = s.add_parser("run")
    x.add_argument("alert"), x.add_argument("--by", required=True)
    x = s.add_parser("start", help="没有告警时，由安全人员直接启动剧本")
    x.add_argument("playbook", choices=[k for k, b in load().items() if b.get("kind") != "review"])
    x.add_argument("params", nargs="*", metavar="名称=值", help="例如 target=wiki；写了 --alert 时，没有写的从告警中取")
    x.add_argument("--alert", default="", help="这次处置回应哪一条告警")
    x.add_argument("--by", required=True)
    x = s.add_parser("done", help="人工步骤已经做完，或失败的步骤已由人补做")
    x.add_argument("case"), x.add_argument("step", type=int), x.add_argument("--by", required=True)
    x.add_argument("--note", required=True, help="做了什么，怎样确认已经生效")
    x = s.add_parser("verify", help="再核实一次：已下达的步骤是否已经生效")
    x.add_argument("case"), x.add_argument("--by", required=True)
    x = s.add_parser("undo", help="撤销处置：恢复它停掉的 Agent、身份、密钥和模型，并列出还剩哪些停止原因")
    x.add_argument("case"), x.add_argument("--by", required=True)
    s.add_parser("show").add_argument("case")
    s.add_parser("list")

    def steps(case: str) -> int:
        """Exit code: 0 contained, 1 needs a person because a step failed or a necessary containment step is not done."""
        c = show(case)
        print(f"{case}  {c['state']}  止损用时：{containment_time(c)}")
        mark = {"done": "✅", "issued": "⏳", "todo": "✋", "undone": "↩️"}
        for x in c["steps"]:
            when = "" if not x["issued"] else f"（下达 +{x['issued'] - c['opened']:.1f} 秒，" + (f"确认生效 +{x['verified'] - c['opened']:.1f} 秒）" if x["verified"] else "尚未确认生效）")
            print(f"  {x['n']}. {mark.get(x['status'], '⛔')} {'【必要止损】' if json.loads(x['step']).get('containment') else ''}{x['result']}{when}")
            if x["status"] == "issued":
                print("".join(f"       待验证：{t}\n" for t in open_effects(x)), end="")
        if c["alert"]:
            print(f"告警 {c['alert']}：{event_detection.get(c['alert'])['state']}")
        return 1 if c["state"] in ("open", "partial") or any(x["status"] == "failed" for x in c["steps"]) else 0

    def go(a) -> int:
        if a.action == "plan":
            al = event_detection.get(a.alert)
            name = book_of(al)
            print(f"{event_detection.explain(al).rpartition('下一步：')[0]}\n剧本：{load()[name]['title']}" + ("（复核，不停用任何对象）" if is_review(name) else ""))
            for i, x in enumerate(plan(name, params_of(al)), 1):
                print(f"  {i}. {'【必要止损】' if x.get('containment') else ''}" + (f"自动：{x['do']} {x['with']}" if "do" in x else x["manual"] if is_review(name) else f"人工：{x['manual']}"))
            if not is_review(name):
                print(f"执行：incident-response containment run {a.alert} --by <自己的编号>")
        elif a.action == "run":
            reviewers.login(a.by)
            return steps(respond(a.alert, a.by))
        elif a.action == "start":
            if bad := [x for x in a.params if "=" not in x]:
                raise ValueError(f"参数要写成 名称=值：{'、'.join(bad)}")
            if not a.params and not a.alert:
                raise ValueError("写出参数，或者用 --alert 写告警编号")
            reviewers.login(a.by)
            found = params_of(event_detection.get(a.alert)) if a.alert else {}
            return steps(run(a.playbook, found | dict(x.split("=", 1) for x in a.params), a.by, a.alert))
        elif a.action == "done":
            reviewers.login(a.by)
            c = finish(a.case, a.step, a.by, a.note)
            if next(x for x in c["steps"] if x["n"] == a.step)["status"] != "done":
                print("说明已经记录，但这一步没有算完成：程序核实到它仍未停止。处理后运行 incident-response containment verify <案件> --by <核对人>")
            return steps(a.case)
        elif a.action == "verify":
            reviewers.login(a.by)
            verify(a.case, a.by)
            return steps(a.case)
        elif a.action == "undo":
            reviewers.login(a.by)
            print("\n".join(undo(a.case, a.by) or ["没有可以自动撤销的步骤"]))
            left = still_stopped(a.case)
            print("\n".join(["还不能使用：", *(f"  - {x}" for x in left)] if left else ["程序没有看到剩下的停止原因"]))
            print("停止措施已撤销，不等于业务已经恢复。请业务负责人验证一次真实的操作")
            return 1 if left or show(a.case)["state"] != "undone" else 0
        elif a.action == "show":
            steps(a.case)
        else:
            for c in listing():
                print(f"{c['id']}  {c['state']:<10}{c['playbook']:<16}{c['alert']}")
        return 0
    p.set_defaults(fn=go)

"""K20 an audit that did not finish: whether the change may be merged all the same, and the audit that is made up for later.

The policy is a file of the administrator, see tools/examples/merge-request-policy.yaml. Nothing of the audited repository is read for this question.
Without a file an audit that did not finish stops the merge: nobody has said yet for which projects a rule check is enough."""
from __future__ import annotations

import stat
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote

from inspection_runtime import code_owners, config_files
from inspection_runtime.data_types import printable
from inspection_runtime.state_store import db, emit, rows
from .merge_request_audit import CAUSES, HEAD, accepted, code, headline, unfinished

SCHEMA = """CREATE TABLE IF NOT EXISTS mr_follow_ups(project TEXT, iid INTEGER, sha TEXT, audit TEXT, path TEXT, cause TEXT, allowed INTEGER, state TEXT, tries INTEGER, due REAL, at REAL, ticket TEXT, told INTEGER, note TEXT, PRIMARY KEY(project, iid, sha));"""
BLOCK, MERGE = "block", "merge_after_rules"
WAIT, MAX_TRIES = 300, 3      # seconds between two tries; audits that end unfinished although the models answer
LATE = 3 * 86400              # a change that was merged without an audit waits no longer than this before somebody is told
LAST_WORDS = {"off": "只做了规则检查，没有做模型审计。流水线去掉 --no-ai，或改用审计服务", "setup": "审计服务没有设置模型",
              "model": "模型暂时不可用，恢复后自动重跑，不用重新推送", "change": "模型没有读完这次改动，原因在改动本身，按高风险处理。先拆小改动再推送"}


@dataclass(frozen=True)
class Policy:
    contact: str = "安全团队"
    default: dict = field(default_factory=lambda: {"risk": "high", "when_unfinished": BLOCK})
    projects: dict = field(default_factory=dict)

    def of(self, path: str) -> dict:
        """The entry of a project: its own, else the one of the closest group (`group/*`), else the default."""
        parts = path.split("/")
        for name in [path, *("/".join(parts[:n]) + "/*" for n in range(len(parts) - 1, 0, -1))]:
            if name in self.projects:
                return self.projects[name]
        return self.default


def _entry(name: str, x: object) -> dict:
    x = x if isinstance(x, dict) else {}
    if set(x) - {"risk", "when_unfinished"} or x.get("risk") not in ("high", "normal") or x.get("when_unfinished", BLOCK) not in (BLOCK, MERGE):
        raise ValueError(f"{name}：写 risk: high 或 normal；when_unfinished 写 {BLOCK}（默认）或 {MERGE}")
    out = {"risk": x["risk"], "when_unfinished": x.get("when_unfinished", BLOCK)}
    if out["risk"] == "high" and out["when_unfinished"] == MERGE:
        raise ValueError(f"{name}：高风险项目不能写 {MERGE}。没有完成审计时由 contact 中的人补审")
    return out


@config_files.named
def load(path: Path | None) -> Policy:
    if path is None:
        return Policy()
    if not path.is_absolute():
        raise ValueError("--policy 要写绝对路径。相对路径会指向当前目录中的仓库")
    if (top := code_owners.repository(Path.cwd())) and path.resolve().is_relative_to(top):
        raise ValueError(f"策略在当前目录的仓库 {top.name} 中，能提交代码的人就能改它。把它放到仓库之外，由管理员管理")
    d = config_files.mapping(path)
    if path.stat().st_mode & stat.S_IWOTH:
        raise ValueError("所有用户都能修改这份策略：chmod o-w")
    if set(d) - {"contact", "default", "projects"} or not str(d.get("contact") or "").strip():
        raise ValueError("要有 contact（没有完成审计时找谁），还可以写 default 和 projects")
    projects = d.get("projects") or {}
    if not isinstance(projects, dict):
        raise ValueError("projects 的每一项写成“项目路径: {risk: …, when_unfinished: …}”")
    return Policy(printable(str(d["contact"]), 80), _entry("default", d.get("default") or {"risk": "high"}), {str(k): _entry(str(k), v) for k, v in projects.items()})


@dataclass(frozen=True)
class Standing:
    """What the commit gets. `state`: blocked, done, accepted, waiting (may be merged, the audit follows) or unfinished (may not)."""
    state: str
    status: str
    explain: tuple[str, ...] = ()

    @property
    def merge(self) -> bool:
        return self.state in ("done", "accepted", "waiting")


def standing(r: dict, policy: Policy, project: str = "") -> Standing:
    """`project`: the number of the project, for the command that is shown."""
    if r["conclusion"] == "blocked":
        return Standing("blocked", headline(r), ("**现在不能合并**：先修复“必须修复”中的问题，再推送。不同意某一条时登记异议，写法在它的讨论中。",))
    if not unfinished(r):
        return Standing("done", HEAD[r["conclusion"]])
    if accepted(r["id"]):
        return Standing("accepted", "🟡 安全人员已补审没有完成的部分")
    cause, own = r.get("cause") or "change", policy.of(r["project"])
    if cause != "change" and own["when_unfinished"] == MERGE:
        return Standing("waiting", "🟡 安全审计未完成：规则检查通过，按项目策略可以合并。已登记待补审",
                        (f"**安全审计未完成**（{CAUSES[cause]}）。规则检查没有发现必须修复的问题，按管理员为本项目写的策略，现在可以合并。",
                         "已登记待补审：模型恢复后自动重跑，不用做任何事。补审发现问题时会开工单，那时改动可能已经合并。"))
    words = LAST_WORDS[cause]
    return Standing("unfinished", f"🟡 安全审计未完成，不能合并。{words}。急需合并时联系 {policy.contact}",
                    (f"**安全审计未完成，现在不能合并**。{words}。",
                     f"急需合并时联系 {code(policy.contact)}：安全人员读完没有完成的部分后运行 {code(f'development-review merge-request accept-gaps {r['id']} --project {project or '项目ID'} --by <自己的编号> --note <怎样补审的>', 300)}。"))


# ---------- the audit that follows ----------

def keep(j: dict, r: dict, may_merge: bool) -> None:
    """After every audit of the service. One that did not finish is run again when the models answer; the change itself does not become smaller by waiting."""
    now, open_ = time.time(), unfinished(r) and not accepted(r["id"])
    again = open_ and not any(why.startswith("没有送审") for why in r["files"].values())
    with db(SCHEMA) as c:
        if not again:
            c.execute("UPDATE mr_follow_ups SET state='done', note=? WHERE project=? AND iid=? AND sha=? AND state IN ('waiting', 'stuck')", ("改动没有全部送审，要由人补审" if open_ else "已完成", j["project"], j["iid"], j["sha"]))
            return
        new = c.execute("INSERT INTO mr_follow_ups VALUES(?,?,?,?,?,?,?,'waiting',0,?,?,'',0,'') ON CONFLICT DO UPDATE SET audit=excluded.audit, cause=excluded.cause, allowed=excluded.allowed, state='waiting', tries=0, due=excluded.due WHERE state<>'waiting' OR audit<>excluded.audit",
                        (j["project"], j["iid"], j["sha"], r["id"], r["project"], r.get("cause", ""), may_merge, now + WAIT, now)).rowcount
    if new:
        emit("mr_follow_up", "mraudit", state="waiting", project=r["project"], mr=j["iid"], head=j["sha"], audit=r["id"], cause=r.get("cause", ""), may_merge=may_merge)


def allowed(sha: str) -> bool:
    """This commit was let through without a finished audit, and the audit is still to come."""
    with db(SCHEMA) as c:
        return bool(c.execute("SELECT 1 FROM mr_follow_ups WHERE sha=? AND allowed=1 AND state IN ('waiting', 'stuck')", (sha,)).fetchone())


def listing(open_only: bool = True) -> list[dict]:
    with db(SCHEMA) as c:
        got = rows(c.execute("SELECT * FROM mr_follow_ups ORDER BY at"))
    return [x for x in got if not open_only or x["state"] in ("waiting", "stuck") and not accepted(x["audit"])]


def _end(j: dict, state: str, note: str = "", ticket: str = "", **more) -> None:
    with db(SCHEMA) as c:
        c.execute("UPDATE mr_follow_ups SET state=?, note=?, ticket=? WHERE project=? AND iid=? AND sha=?", (state, printable(note, 300), ticket, j["project"], j["iid"], j["sha"]))
    emit("mr_follow_up", "mraudit", state=state, project=j["path"], mr=j["iid"], head=j["sha"], cause=j["cause"], ticket=ticket, **more)


def _tell_late(now: float) -> None:
    """A change that was merged and that nobody has looked at for days. Said once; the tries go on."""
    with db(SCHEMA) as c:
        late = [x for x in rows(c.execute("SELECT * FROM mr_follow_ups WHERE state='waiting' AND allowed=1 AND told=0 AND at<?", (now - LATE,))) if not accepted(x["audit"])]
        c.executemany("UPDATE mr_follow_ups SET told=1 WHERE project=? AND iid=? AND sha=?", [(x["project"], x["iid"], x["sha"]) for x in late])
    for x in late:
        emit("mr_follow_up", "mraudit", state="late", project=x["path"], mr=x["iid"], head=x["sha"], audit=x["audit"], cause=x["cause"])


def ticket(gl, j: dict, r: dict, found: list[dict]) -> str:
    """A confidential issue in the project: the change is in the main branch, so its holes are not for everybody."""
    body = [f"合并请求 !{int(j['iid'])} 在模型审计没有完成时按项目策略合并。补审发现下面的问题，代码已经在目标分支中。", "",
            *[f"- {code(x['id'][:10])} {code(x['rule'] + ' ' + x['title'])} {code(x['file'] + ':' + str(x['line']))}" for x in found[:50]], "",
            f"审计编号 {code(r['id'])}。先确认问题是否成立；成立时用新的合并请求修复，不成立时写明理由并关闭。"]
    got = gl.call("POST", f"/projects/{quote(j['project'], safe='')}/issues", {"title": f"补审发现安全问题：合并请求 !{int(j['iid'])}", "description": "\n".join(body), "confidential": True})
    return str(got.get("web_url") or got.get("iid") or "")


def step(gl, look: Callable[[dict], tuple[str, dict | None]], ready: Callable[[], bool], now: float | None = None) -> bool:
    """One audit that did not finish. `look` audits and publishes, and gives the state of the merge request and the report. `ready`: the models answer again."""
    now = now or time.time()
    _tell_late(now)
    with db(SCHEMA) as c:
        got = rows(c.execute("SELECT * FROM mr_follow_ups WHERE state='waiting' AND due<=? ORDER BY due, rowid LIMIT 1", (now,)))
        c.execute("UPDATE mr_follow_ups SET due=? WHERE state='waiting' AND due<=?" + (" AND project=? AND iid=? AND sha=?" if got else ""), (now + WAIT, now, *((got[0]["project"], got[0]["iid"], got[0]["sha"]) if got else ())))
    if not got:
        return False
    j = got[0]
    if accepted(j["audit"]):
        _end(j, "done", "安全人员已补审")
        return True
    if not ready():
        with db(SCHEMA) as c:  # one question is enough for all that wait
            c.execute("UPDATE mr_follow_ups SET due=?, note='模型还没有恢复' WHERE state='waiting' AND due<=?", (now + WAIT, now))
        return False
    tries, state, r, why = j["tries"] + 1, "", None, ""
    try:
        state, r = look(j)
    except Exception as e:  # noqa: BLE001 - the service goes on with the next one
        why = printable(f"{type(e).__name__}: {e}", 300)
    with db(SCHEMA) as c:
        c.execute("UPDATE mr_follow_ups SET tries=?, due=?, note=?, audit=? WHERE project=? AND iid=? AND sha=?", (tries, now + WAIT * 2 ** tries, why, r["id"] if r else j["audit"], j["project"], j["iid"], j["sha"]))
    if not why and not r:
        _end(j, "done", state)
    elif why or unfinished(r):
        if tries >= MAX_TRIES:
            _end(j, "stuck", why or "模型能够回答，但审计仍然没有完成，要由人补审", audit=r["id"] if r else j["audit"])
    elif state == "merged" and (found := [x for x in r["findings"] if x["handling"] in ("block", "person") and x["source"] != "rule"]):
        link, note = "", f"{len(found)} 条"
        try:
            link = ticket(gl, j, r, found)
        except Exception as e:  # noqa: BLE001 - the alert must come also when the project has no issues
            note += f"；没有开工单：{e}"
        _end(j, "problem", note, link, audit=r["id"], findings=len(found))
    else:
        _end(j, "done", "补审完成", audit=r["id"])
    return True

"""K20 GitLab side of the merge request audit: webhook, queue, fetch without checkout, and the report in the merge request."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

from human_approval import reviewers
from inspection_runtime import result_outlet
from inspection_runtime.data_types import printable
from inspection_runtime.state_store import db, emit, rows
from .merge_request_audit import HEAD, accepted, code, last_of, markdown, unfinished
from .repository_history import run_git

MARK = "<!-- adss-mr-audit -->"
FINDING = re.compile(r"<!-- adss-finding:([0-9a-f]{20}) -->")
STATUS = "adss/mr-audit"
UNFINISHED = "⚠️ 审计没有完成"
QUEUE = """CREATE TABLE IF NOT EXISTS mr_jobs(project TEXT, iid INTEGER, sha TEXT, state TEXT, tries INTEGER DEFAULT 0, due REAL, note TEXT, PRIMARY KEY(project, iid, sha));"""
MAX_THREADS, MAX_BODY, MAX_TRIES, CLOCK = 20, 2_000_000, 3, 300


class GitLabError(RuntimeError):
    pass


class Unfinished(GitLabError):
    """A batch stopped at one project. The projects before it are done, and their receipts have been said."""

    def __init__(self, done: list[str], failed: str, why: Exception, left: list[str]):
        listed = lambda ps: f"（{len(ps)} 个）：{'、'.join(ps) or '无'}"
        super().__init__(f"失败：{failed}，{printable(str(why), 300)}\n已处理{listed(done)}\n未处理{listed(left)}\n"
                         f"带 --apply 或 --undo 时，{failed} 可能只改了一部分。排除原因后，用同一条命令再运行一次；已处理的项目再运行一次没有影响")


class GitLab:
    """Only the calls that the audit needs. Redirects are not followed, because the token would go with them."""

    def __init__(self, url: str, token: str):
        u = urlsplit(url)
        if u.scheme != "https" and u.hostname not in ("127.0.0.1", "localhost") or not u.hostname or u.username:
            raise ValueError("GitLab 地址必须是 https")
        if not token:
            raise ValueError("没有设置 GitLab 令牌：服务用 ADSS_GITLAB_TOKEN，setup 用 ADSS_GITLAB_ADMIN_TOKEN")
        self.url, self._token = url.rstrip("/"), token

    def call(self, method: str, path: str, body: dict | None = None):
        import httpx2
        try:
            r = httpx2.request(method, f"{self.url}/api/v4{path}", json=body, headers={"PRIVATE-TOKEN": self._token}, timeout=30, follow_redirects=False)
        except httpx2.HTTPError as e:
            raise GitLabError(f"GitLab 请求失败：{type(e).__name__}") from e
        if r.status_code >= 300:
            raise GitLabError(f"GitLab {method} {path.split('?')[0]} 返回 {r.status_code}")
        return r.json() if r.content else None

    def pages(self, path: str, limit: int = 50) -> list:
        out, sep = [], "&" if "?" in path else "?"
        for n in range(1, limit + 1):
            got = self.call("GET", f"{path}{sep}per_page=100&page={n}")
            out += got
            if len(got) < 100:
                return out
        raise GitLabError(f"{path} 的结果超过 {limit} 页")

    def status(self, project: str, sha: str, state: str, text: str) -> None:
        try:
            self.call("POST", f"/projects/{quote(project, safe='')}/statuses/{sha}", {"state": state, "name": STATUS, "description": text[:250]})
        except GitLabError as e:  # the state is already this one, or another update is under way
            if state != "running" or not str(e).endswith(("400", "409")):
                raise

    def fetch(self, project_path: str, iid: int, to: Path) -> None:
        """The merge request into a bare repository. No files are written, so filters, hooks and submodules of the change cannot run.
        The credential goes through the environment: it is not in the arguments and not in a file."""
        auth = base64.b64encode(f"oauth2:{self._token}".encode()).decode()
        env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "ADSS_", "RESULT_OUTLET", "TICKET_"))} | {
            "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_COUNT": "2",
            "GIT_CONFIG_KEY_0": f"http.{self.url}/.extraHeader", "GIT_CONFIG_VALUE_0": f"Authorization: Basic {auth}",
            "GIT_CONFIG_KEY_1": "http.followRedirects", "GIT_CONFIG_VALUE_1": "false"}
        if not re.fullmatch(r"[\w.-]+(/[\w.-]+)+", project_path) or {".", ".."} & set(project_path.split("/")):
            raise GitLabError("项目路径无效")
        for cmd in (["init", "-q", "--bare", str(to)], ["-C", str(to), "fetch", "-q", "--no-tags", f"{self.url}/{project_path}.git", f"+refs/merge-requests/{int(iid)}/head:refs/heads/mr"]):
            r = subprocess.run(["git", *cmd], env=env, capture_output=True, text=True, errors="replace", timeout=600)
            if r.returncode:
                raise GitLabError("git fetch 失败：" + printable(r.stderr.strip().replace(auth, "…").replace(self._token, "…"), 200))


# ---------- write the report ----------

def _thread(x: dict) -> str:
    who = "规则" if x["source"] == "rule" else "待人工验证" if x["source"] != "ai" else "AI 发现，待人工验证"
    return (f"<!-- adss-finding:{x['id']} -->\n**代码安全审计**（{who}）：{code(x['rule'] + ' ' + x['title'])}\n\n{code(x['evidence'])}\n\n{code(x['advice'], 400)}\n\n"
            "由评审人确认。成立时修复；不成立时回复理由，再解决这个讨论。")


def _note(gl: GitLab, mr: str, body: str) -> tuple[dict, list[dict]]:
    """Our one note of the merge request, new or updated, and all notes that we wrote."""
    me = gl.call("GET", "/user")["id"]
    mine = [n for n in gl.pages(f"{mr}/notes?sort=asc") if n["author"]["id"] == me]  # someone else can write our marker too
    old = next((n for n in mine if n["body"].startswith(MARK)), None)
    text = {"body": f"{MARK}\n{body}"}
    return (gl.call("PUT", f"{mr}/notes/{old['id']}", text) if old else gl.call("POST", f"{mr}/notes", text)), mine


def publish(gl: GitLab, project: str, iid: int, r: dict, status: bool = True, gate: bool = True) -> str:
    """One note that is updated, one thread for each serious finding, and the commit status. Running it again adds nothing.

    Without `gate` nothing here can stop a merge: no status, and no threads in a project that wants all threads resolved."""
    p = f"/projects/{quote(str(project), safe='')}"
    mr = f"{p}/merge_requests/{int(iid)}"
    now = gl.call("GET", mr)["sha"]
    if now == r["head"]:  # an old result must not replace the report of a newer commit
        note, mine = _note(gl, mr, markdown(r, gate))
        if not gate and gl.call("GET", p).get("only_allow_merge_if_all_discussions_are_resolved") is not False:
            return f"报告：{gl.url}，讨论 {note['id']}。项目要求解决全部讨论，所以没有打开讨论"
        have = {m[1] for n in mine for m in FINDING.finditer(n["body"])}
        new = [x for x in r["findings"] if x["handling"] in ("block", "person") and x["id"] not in have]
        ver = next((v for v in gl.call("GET", f"{mr}/versions") if v["head_commit_sha"] == r["head"]), None) if new else None
        for x in new[:MAX_THREADS]:
            pos = {"position_type": "text", "base_sha": ver["base_commit_sha"], "head_sha": ver["head_commit_sha"], "start_sha": ver["start_commit_sha"],
                   "old_path": x["file"], "new_path": x["file"], "new_line": x["line"]} if ver else None
            try:
                if not pos:
                    raise GitLabError("400")
                gl.call("POST", f"{mr}/discussions", {"body": _thread(x), "position": pos})
            except GitLabError as e:  # not a line of the diff, for example a finding about the whole change
                if not str(e).endswith(("400", "422")):
                    raise
                gl.call("POST", f"{mr}/discussions", {"body": _thread(x) + f"\n\n位置：{code(x['file'] + ':' + str(x['line']))}"})
        gap = hashlib.sha256(f"incomplete|{r['head']}".encode()).hexdigest()[:20]  # a person decides about an audit that did not finish; it must not look finished
        if unfinished(r) and gap not in have:
            gl.call("POST", f"{mr}/discussions", {"body": f"<!-- adss-finding:{gap} -->\n**代码安全审计没有完成**\n\n" + "\n".join(f"- {code(g, 300)}" for g in r["gaps"]) + "\n\n由评审人补做安全评审，再解决这个讨论。"})
        said = f"报告：{gl.url}，讨论 {note['id']}，新增 {min(len(new), MAX_THREADS)} 个讨论" + (f"，另有 {len(new) - MAX_THREADS} 条只在报告中" if len(new) > MAX_THREADS else "")
    else:
        said = "合并请求已有更新的提交，没有写报告"
    if status and gate:
        tell(gl, str(project), r)
    return said


def tell(gl: GitLab, project: str, r: dict) -> None:
    """The status of the commit. Findings of models open threads; only two things fail it: a rule, because the author can correct that, and an audit that did not finish, because nobody has read the change."""
    if r["conclusion"] == "blocked":
        gl.status(project, r["head"], "failed", HEAD["blocked"])
    elif unfinished(r) and not accepted(r["id"]):
        gl.status(project, r["head"], "failed", f"{UNFINISHED}。重新打开合并请求可以重试，或由安全人员补审后运行 merge-request accept-gaps {r['id']}")
    else:
        gl.status(project, r["head"], "success", "🟡 安全人员已补审没有完成的部分" if unfinished(r) else HEAD[r["conclusion"]])


# ---------- switch it on for many projects ----------

CHECKS = {"only_allow_merge_if_pipeline_succeeds": True, "allow_merge_on_skipped_pipeline": False, "only_allow_merge_if_all_discussions_are_resolved": True}
# before: {"changed": {field: value before we changed it}}. A record of an older version is {field: value} for every field, and does not say which ones we changed
BEFORE = "CREATE TABLE IF NOT EXISTS mr_setup(project TEXT PRIMARY KEY, before TEXT)"
ASK = "需要人工确认"


def in_groups(gl: GitLab, groups: list[str]) -> list[str]:
    return list(dict.fromkeys(str(p["id"]) for g in groups for p in gl.pages(f"/groups/{quote(g, safe='')}/projects?include_subgroups=true&archived=false")))


def alive(hook: str) -> bool:
    """The merge checks wait for the status of the service. Switched on before the service runs, they stop every merge."""
    import httpx2
    try:
        r = httpx2.get(hook.removesuffix("/gitlab/webhook") + "/healthz", timeout=10, follow_redirects=False)
        return r.status_code == 200 and r.json().get("ok") is True
    except (httpx2.HTTPError, ValueError, AttributeError):
        return False


def _record(p: str) -> dict | None:
    with db(BEFORE) as c:
        got = c.execute("SELECT before FROM mr_setup WHERE project=?", (p,)).fetchone()
    return json.loads(got[0]) if got else None


def _remember(p: str, old: dict) -> None:
    """The project is ours to undo, and so are these fields. The first value of a field wins: a second run must not record our own setting as the old one."""
    with db(BEFORE) as c:
        got = c.execute("SELECT before FROM mr_setup WHERE project=?", (p,)).fetchone()
        rec = json.loads(got[0]) if got else {"changed": {}}
        if "changed" in rec:
            c.execute("INSERT INTO mr_setup VALUES(?,?) ON CONFLICT(project) DO UPDATE SET before=excluded.before", (p, json.dumps({"changed": old | rec["changed"]})))


def _batch(projects: list[str], one, say) -> list[str]:
    """Do one project after the other, and say each receipt at once, so that it is not lost when a later project fails or the process is stopped."""
    out = []
    for n, p in enumerate(projects):
        try:
            out.append(one(p))
        except Exception as e:  # noqa: BLE001 - whatever stops the batch, the person must learn which projects are done
            raise Unfinished(projects[:n], p, e, projects[n + 1:]) from e
        say(out[-1])
    return out


ROLES = ("security", "admin")  # who may switch the audit on or off


def setup(gl: GitLab, projects: list[str], hook: str, secret: str, apply: bool, gate: bool = True, say=lambda line: None) -> list[str]:
    """Webhook, and with `gate` the merge checks. Only the old values of the settings that this changes are kept, so that `undo` puts back nothing else."""
    who = reviewers.here("修改代码平台的设置", *ROLES) if apply else ""
    if not hook.startswith("https://") or not hook.endswith("/gitlab/webhook"):
        raise ValueError("Webhook 地址要用 https，并以 /gitlab/webhook 结尾")
    if len(secret) < 16:
        raise ValueError("没有设置 ADSS_GITLAB_WEBHOOK_SECRET，或者少于 16 个字符")
    if apply and not alive(hook):
        raise ValueError("审计服务没有响应 /healthz。先启动服务，否则合并检查会挡住全部合并")
    kind = "signing_token" if secret.startswith("whsec_") else "token"

    def one(p: str) -> str:
        path = f"/projects/{quote(p, safe='')}"
        now = gl.call("GET", path)
        old = {k: now.get(k) for k in CHECKS}
        mine = next((h for h in gl.pages(f"{path}/hooks") if h["url"] == hook), None)
        todo = [k for k, v in CHECKS.items() if gate and old[k] != v]
        said = f"{p} {printable(now['path_with_namespace'])}：Webhook {'更新' if mine else '新建'}；合并检查{'不修改（旁路提醒）' if not gate else '修改 ' + '、'.join(todo) if todo else '已经打开'}"
        if not apply:
            return said
        _remember(p, {})
        body = {"url": hook, "merge_requests_events": True, "push_events": False, "enable_ssl_verification": True, kind: secret}
        got = gl.call("PUT", f"{path}/hooks/{mine['id']}", body) if mine else gl.call("POST", f"{path}/hooks", body)
        if kind == "signing_token" and not got.get("signing_token_present"):  # an older GitLab drops the field without an error
            raise GitLabError("这个 GitLab 不支持签名令牌（需要 19.0）。换成普通的密钥令牌，再运行一次")
        if todo:
            _remember(p, {k: old[k] for k in todo})
            gl.call("PUT", path, {k: CHECKS[k] for k in todo})
        emit("mr_audit_setup", "mraudit", project=p, changed=todo, user=who)
        return said
    return _batch(projects, one, say)


def _show(v) -> str:
    return "开" if v else "关"


def undo(gl: GitLab, projects: list[str], hook: str, keep_checks: bool = False, say=lambda line: None) -> list[str]:
    """Put back the merge checks that we changed, and delete the webhook. A check that someone changed after us stays as it is.

    A record of an older version does not say what we changed. Then a person decides, and `keep_checks` finishes the work without touching the checks."""
    who = reviewers.here("撤销代码平台的设置", *ROLES)

    def one(p: str) -> str:
        path = f"/projects/{quote(p, safe='')}"
        if (rec := _record(p)) is None:
            return f"{p}：没有记录，不修改"
        now = gl.call("GET", path)
        if "changed" not in rec and not keep_checks and (diff := [k for k in CHECKS if bool(rec.get(k)) != bool(now.get(k))]):
            return (f"{p}：{ASK}，没有修改。旧版本的记录没有写明哪些设置由本工具修改。与安装前不同的设置："
                    + "；".join(f"{k} 安装前{_show(rec.get(k))}，现在{_show(now.get(k))}" for k in diff) + "。先在 GitLab 中逐项决定并修改，再加 --keep-checks 运行一次")
        changed = {} if keep_checks else rec.get("changed", {})
        back = {k: bool(v) for k, v in changed.items() if bool(now.get(k)) == CHECKS[k]}  # null: nobody has set it, which is the same as off
        if back:
            gl.call("PUT", path, back)
        for h in gl.pages(f"{path}/hooks"):
            if h["url"] == hook:
                gl.call("DELETE", f"{path}/hooks/{h['id']}")
        with db(BEFORE) as c:
            c.execute("DELETE FROM mr_setup WHERE project=?", (p,))
        left = [k for k in changed if k not in back]
        emit("mr_audit_undo", "mraudit", project=p, restored=list(back), left=left, user=who)
        return f"{p}：{'已恢复 ' + '、'.join(back) if back else '没有修改合并检查'}{'；安装后有人改过 ' + '、'.join(left) + '，保留现在的值' if left else ''}；已删除 Webhook"
    return _batch(projects, one, say)


# ---------- webhook and queue ----------

def genuine(secret: str, headers, body: bytes, now: float | None = None) -> bool:
    """A signing token (whsec_…, GitLab 19.0 and later) covers the body and the time. An older GitLab sends the secret itself."""
    if secret.startswith("whsec_"):
        mid, at = headers.get("webhook-id", ""), headers.get("webhook-timestamp", "")
        if not mid or not at.isascii() or not at.isdigit() or abs((now or time.time()) - int(at)) > CLOCK:
            return False
        want = "v1," + base64.b64encode(hmac.new(base64.b64decode(secret[6:]), f"{mid}.{at}.".encode() + body, hashlib.sha256).digest()).decode()
        return any(hmac.compare_digest(want.encode(), s.encode()) for s in headers.get("webhook-signature", "").split(" "))
    return hmac.compare_digest(secret.encode(), headers.get("x-gitlab-token", "").encode())


def wanted(event: dict) -> tuple[str, int, str] | None:
    """(project, iid, commit) when code is new to the audit."""
    a = event.get("object_attributes") or {}
    if event.get("object_kind") != "merge_request" or a.get("state") != "opened" or not (a.get("action") in ("open", "reopen") or a.get("action") == "update" and a.get("oldrev")):
        return None
    sha = str((a.get("last_commit") or {}).get("id", ""))
    return (str(event["project"]["id"]), int(a["iid"]), sha) if re.fullmatch(r"[0-9a-f]{40,64}", sha) else None


def merged(event: dict) -> tuple[str, int, str] | None:
    """(project, iid, commit) when somebody merged. The commit is the last one of the merge request, the one that was audited."""
    a = event.get("object_attributes") or {}
    if event.get("object_kind") != "merge_request" or a.get("action") != "merge":
        return None
    sha = str((a.get("last_commit") or {}).get("id", ""))
    return (str(event["project"]["id"]), int(a["iid"]), sha) if re.fullmatch(r"[0-9a-f]{40,64}", sha) else None


def note_merge(project: str, iid: int, sha: str) -> None:
    """What the audit had said about the commit when it was merged. Nobody is stopped here: the detection rules read it."""
    r = last_of(sha)
    said = "not_audited" if not r else "incomplete" if r["conclusion"] != "blocked" and unfinished(r) and not accepted(r["id"]) else "accepted" if r["conclusion"] == "incomplete" else r["conclusion"]
    emit("mr_merged", "mraudit", project=r["project"] if r and r["project"] else project, mr=iid, head=sha, conclusion=said, audit=r["id"] if r else "",
         must_fix=sum(x["handling"] == "block" for x in r["findings"]) if r else 0)


def enqueue(project: str, iid: int, sha: str) -> bool:
    """One job for one commit, however often GitLab sends the event. A failed job starts again."""
    with db(QUEUE) as c:
        return bool(c.execute("INSERT INTO mr_jobs VALUES(?,?,?,'queued',0,0,'') ON CONFLICT DO UPDATE SET state='queued', tries=0, due=0 WHERE state='failed'", (project, iid, sha)).rowcount)


def claim(now: float) -> dict | None:
    with db(QUEUE) as c:
        got = rows(c.execute("SELECT * FROM mr_jobs WHERE state='queued' AND due<=? ORDER BY due, rowid LIMIT 1", (now,)))
        if got:
            c.execute("UPDATE mr_jobs SET state='running', tries=tries+1 WHERE project=? AND iid=? AND sha=?", (got[0]["project"], got[0]["iid"], got[0]["sha"]))
        return got[0] if got else None


def _finish(j: dict, state: str, note: str = "", due: float = 0) -> None:
    with db(QUEUE) as c:
        c.execute("UPDATE mr_jobs SET state=?, note=?, due=? WHERE project=? AND iid=? AND sha=?", (state, note, due, j["project"], j["iid"], j["sha"]))


DESIGN = re.compile(r"(?<![\w./-])((?:[\w-]+/)*(?:docs?|design|specs?|requirements?)/[\w./-]+\.(?:md|txt))(?![\w/])", re.I)


def about(gl: GitLab, project: str, mr: dict) -> dict:
    """Who wrote the merge request and what was asked for. All of it is text that somebody chose, so it goes on as data."""
    out = {"mr": mr["iid"], "author": str((mr.get("author") or {}).get("username", "")), "link": str(mr.get("web_url") or ""), "requirement": [], "gaps": []}
    if text := str(mr.get("description") or ""):
        out["requirement"].append({"source": "合并请求的描述", "text": text})
    try:
        for x in gl.call("GET", f"/projects/{quote(project, safe='')}/merge_requests/{int(mr['iid'])}/closes_issues")[:5]:
            out["requirement"].append({"source": f"关联的工单 {x.get('iid') or x.get('id')}", "text": f"{x.get('title', '')}\n{x.get('description') or ''}"})
    except GitLabError as e:
        out["gaps"].append(f"没有取到关联的工单：{e}")
    return out


def design_documents(repo: Path, commit: str, description: str) -> list[dict]:
    """Design documents of the repository that the description names, at most three."""
    out = []
    for name in list(dict.fromkeys(DESIGN.findall(description)))[:3]:
        try:
            out.append({"source": f"设计文档 {name}", "text": run_git(repo, "show", f"{commit}:{name}")})
        except ValueError:  # not in this commit
            continue
    return out


def process(gl: GitLab, j: dict, run, gate: bool = True) -> str:
    p = f"/projects/{quote(j['project'], safe='')}"
    mr = gl.call("GET", f"{p}/merge_requests/{j['iid']}")
    if mr["state"] != "opened":
        return "合并请求已关闭"
    if mr["sha"] != j["sha"]:
        enqueue(j["project"], j["iid"], mr["sha"])
        return "已有更新的提交"
    refs = mr.get("diff_refs") or {}
    if refs.get("head_sha") != j["sha"] or not refs.get("base_sha"):
        raise GitLabError("GitLab 还没有准备好差异")
    if gate:
        gl.status(j["project"], j["sha"], "running", "正在审计")
    path, asked = gl.call("GET", p)["path_with_namespace"], about(gl, j["project"], mr)
    with tempfile.TemporaryDirectory(prefix="adss-mr-") as d:
        repo = Path(d) / "repo.git"
        gl.fetch(path, j["iid"], repo)
        asked["requirement"] += design_documents(repo, j["sha"], str(mr.get("description") or ""))
        r = run(repo, refs["base_sha"], j["sha"], path, asked)
    return publish(gl, j["project"], j["iid"], r, gate=gate)


def step(gl: GitLab, run, now: float | None = None, gate: bool = True) -> bool:
    """One job. After the last try the status is failed, or the note says so: a change that was not checked must not look checked."""
    now = now or time.time()
    if not (j := claim(now)):
        return False
    try:
        said, r = process(gl, j, run, gate), last_of(j["sha"])
        _finish(j, "failed" if r and unfinished(r) else "done", said)  # a failed job runs again when somebody opens the merge request again
    except Exception as e:  # the service goes on with the next job
        why, last = printable(f"{type(e).__name__}: {e}", 300), j["tries"] + 1 >= MAX_TRIES
        _finish(j, "failed" if last else "queued", why, now + 30 * 2 ** j["tries"])
        emit("mr_audit_error", "mraudit", project=j["project"], mr=j["iid"], head=j["sha"], error=why, last=last)
        if last:
            try:
                if gate:
                    gl.status(j["project"], j["sha"], "failed", "审计没有完成，请联系安全团队。重新打开合并请求可以重试")
                else:
                    _note(gl, f"/projects/{quote(j['project'], safe='')}/merge_requests/{j['iid']}", f"## 代码安全审计没有完成\n\n提交 {code(j['sha'][:12])} 没有检查。本报告只作提醒，不影响合并。重新打开合并请求可以重试。")
            except GitLabError:
                pass
    return True


def sweep(gl: GitLab, projects: list[str]) -> int:
    """Open merge requests whose event was lost."""
    n = 0
    for p in projects:
        for mr in gl.pages(f"/projects/{quote(p, safe='')}/merge_requests?state=opened"):
            with db(QUEUE, write=True) as c:
                known = c.execute("SELECT 1 FROM mr_jobs WHERE project=? AND iid=? AND sha=?", (p, mr["iid"], mr["sha"] or "")).fetchone()
            if mr["sha"] and not known:
                n += enqueue(p, mr["iid"], mr["sha"])
    return n


def app(secret: str, projects: list[str], wake: threading.Event | None = None):
    from starlette.applications import Starlette
    from starlette.concurrency import run_in_threadpool
    from starlette.responses import JSONResponse
    from starlette.routing import Route
    if len(secret) < 16:
        raise ValueError("ADSS_GITLAB_WEBHOOK_SECRET 至少 16 个字符；建议用 GitLab 生成的签名令牌（whsec_ 开头）")
    if secret.startswith("whsec_"):
        base64.b64decode(secret[6:], validate=True)

    async def hook(request):
        body = b""
        async for part in request.stream():
            body += part
            if len(body) > MAX_BODY:
                return JSONResponse({"error": "内容过大"}, 413)
        if not genuine(secret, request.headers, body):
            await run_in_threadpool(emit, "mr_webhook_refused", "mraudit", peer=str(request.client.host if request.client else "?"))
            return JSONResponse({"error": "签名无效"}, 401)
        try:
            event = json.loads(body)
            job, done = wanted(event), merged(event)
        except (ValueError, KeyError, TypeError, AttributeError):
            return JSONResponse({"error": "内容无效"}, 400)
        if not job and not done:
            return JSONResponse({"state": "ignored"})
        if (job or done)[0] not in projects:
            return JSONResponse({"error": "项目不在允许列表中"}, 403)
        if done:
            await run_in_threadpool(note_merge, *done)
            return JSONResponse({"state": "merged"})
        new = await run_in_threadpool(enqueue, *job)
        if wake:
            wake.set()
        return JSONResponse({"state": "queued" if new else "known"}, 202)  # answer at once: GitLab disables a webhook that is slow

    return Starlette(routes=[Route("/gitlab/webhook", hook, methods=["POST"]), Route("/healthz", lambda r: JSONResponse({"ok": True}))])


def serve(gl: GitLab, secret: str, projects: list[str], run, host: str, port: int, every: int, groups: list[str] | None = None, gate: bool = False) -> int:
    import uvicorn
    wake, stop = threading.Event(), threading.Event()
    web = app(secret, projects, wake)
    with db(QUEUE) as c:  # jobs that a restart cut off
        c.execute("UPDATE mr_jobs SET state='queued' WHERE state='running'")

    def work() -> None:
        swept = 0.0
        while not stop.is_set():
            try:
                if every and time.time() - swept >= every:
                    swept = time.time()
                    projects += [p for p in in_groups(gl, groups or []) if p not in projects]  # a new project needs no restart
                    sweep(gl, projects)
                result_outlet.catch_up()
                while not stop.is_set() and step(gl, run, gate=gate):
                    pass
            except Exception as e:  # GitLab or the disk is away for a moment
                emit("mr_audit_error", "mraudit", error=printable(f"{type(e).__name__}: {e}", 300))
            wake.wait(10)
            wake.clear()
    t = threading.Thread(target=work, daemon=True)
    t.start()
    print(f"MR 审计服务：http://{host}:{port}/gitlab/webhook，{'门禁' if gate else '旁路提醒，不影响合并'}，项目 {'、'.join(projects)}")
    uvicorn.run(web, host=host, port=port, log_level="warning")
    stop.set(), wake.set()
    return 0

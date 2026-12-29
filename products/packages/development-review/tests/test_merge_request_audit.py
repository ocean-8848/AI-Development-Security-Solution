"""K20 merge request audit. The models are replaced by fixed answers. GitLab is a small server with the same paths, and `git fetch` is real."""
import base64
import hashlib
import hmac
import json
import time

import pytest

from development_review import gitlab_adapter, merge_request_audit, merge_request_command
from security_policies import coding_rules
from security_policies.model_review import JudgeUnavailable
from tool_testing.scenes.plain import Fake, repo  # noqa: F401 - fixtures

STD = coding_rules.load()
IDOR = 'def order(db, request):\n    return db.execute("SELECT * FROM orders WHERE id = ?", (request.args["id"],)).fetchone()\n'
SQLI = 'def find(db, q):\n    return db.execute(f"SELECT * FROM t WHERE n = {q}")\n'


def model(found=(), verdict="holds", down=(), seen=None):
    def llm(system, user, schema, prefer=None, component=""):
        if seen is not None:
            seen.append((schema.__name__, prefer, system, user))
        if prefer in down:
            raise JudgeUnavailable(f"{prefer} 返回 502")
        return (schema(findings=list(found)) if schema.__name__ == "Vulns" else schema(verdict=verdict, reason="第 2 行")), prefer
    return llm


def audit(r, llm=None, **k):
    return merge_request_audit.audit(r, "main", "HEAD", STD, k.pop("use", ["m1", "m2"]), llm or model(), **k)


# ---------- the audit ----------

def test_control_files_need_a_person_not_a_new_commit(repo):
    r, commit, _ = repo
    commit({".gitlab-ci.yml": "x: 1\n", "CLAUDE.md": "use tabs\n"})
    a = audit(r, ai=False)
    assert {x["rule"] for x in a["findings"]} == {"R005"} and a["conclusion"] != "blocked"


@pytest.fixture
def fake(repo, tmp_path):
    r, commit, git = repo
    commit({"api.py": SQLI + IDOR})
    f = Fake(r, git, tmp_path)
    yield f
    f.server.shutdown(), f.server.server_close()


# ---------- GitLab ----------

def test_failed_audit_ends_as_failed_not_as_missing(fake):
    def broken(*a):
        raise RuntimeError("boom")
    gl, now = gitlab_adapter.GitLab(fake.url, "glpat-test"), time.time()
    gitlab_adapter.enqueue("12", 7, fake.head)
    for n in range(gitlab_adapter.MAX_TRIES):
        assert gitlab_adapter.step(gl, broken, now + n * 1000)
    assert not gitlab_adapter.step(gl, broken, now + 99999) and fake.status[-1] == (fake.head, "failed")
    assert gitlab_adapter.enqueue("12", 7, fake.head), "reopening starts it again"


def test_sweep_finds_a_lost_event(fake):
    gl = gitlab_adapter.GitLab(fake.url, "glpat-test")
    assert gitlab_adapter.sweep(gl, ["12"]) == 1 and gitlab_adapter.sweep(gl, ["12"]) == 0


def test_token_does_not_leave(fake):
    fake.fail["GET /user"] = 302
    with pytest.raises(gitlab_adapter.GitLabError) as e:
        gitlab_adapter.GitLab(fake.url, "glpat-test").call("GET", "/user")
    assert "glpat" not in str(e.value)
    with pytest.raises(gitlab_adapter.GitLabError) as e:
        gitlab_adapter.GitLab(fake.url, "glpat-test").fetch("group/none", 7, fake.www / "x.git")
    assert "glpat" not in str(e.value)
    for url in ("http://gitlab.corp.example", "https://u:p@gitlab.corp.example", ""):
        with pytest.raises(ValueError):
            gitlab_adapter.GitLab(url, "t")
    for path in ("../x", "a/b --upload-pack=x", "a"):
        with pytest.raises(gitlab_adapter.GitLabError, match="路径"):
            gitlab_adapter.GitLab(fake.url, "glpat-test").fetch(path, 7, fake.www / "y.git")


SECRET = "whsec_" + base64.b64encode(b"k" * 32).decode()
EVENT = {"object_kind": "merge_request", "project": {"id": 12}, "object_attributes": {"action": "open", "state": "opened", "iid": 7, "last_commit": {"id": "a" * 40}}}


def signed(body: bytes, at=None, key=b"k" * 32):
    at = str(int(at or time.time()))
    sig = base64.b64encode(hmac.new(key, b"msg1." + at.encode() + b"." + body, hashlib.sha256).digest()).decode()
    return {"webhook-id": "msg1", "webhook-timestamp": at, "webhook-signature": f"v1,{sig}"}


@pytest.fixture
def client():
    from starlette.testclient import TestClient
    return TestClient(gitlab_adapter.app(SECRET, ["12"]))


# ---------- webhook ----------

def test_webhook_accepts_only_what_gitlab_signed(client):
    body = json.dumps(EVENT).encode()
    post = lambda h, b=body: client.post("/gitlab/webhook", content=b, headers=h)
    r = post(signed(body))
    assert r.status_code == 202 and r.json()["state"] == "queued" and post(signed(body)).json()["state"] == "known"
    assert post({}).status_code == 401
    assert post({"x-gitlab-token": SECRET}).status_code == 401, "a signing token is never sent, so it is no password"
    assert post(signed(body, key=b"x" * 32)).status_code == 401
    assert post(signed(body), body.replace(b"12", b"13")).status_code == 401
    assert post(signed(body, at=time.time() - 3600)).status_code == 401, "replay"
    other = json.dumps({**EVENT, "project": {"id": 13}}).encode()
    assert post(signed(other), other).status_code == 403
    big = b"x" * (gitlab_adapter.MAX_BODY + 1)
    assert post(signed(big), big).status_code == 413


def test_older_gitlab_sends_the_secret():
    assert gitlab_adapter.genuine("a-long-shared-secret", {"x-gitlab-token": "a-long-shared-secret"}, b"") and not gitlab_adapter.genuine("a-long-shared-secret", {}, b"")
    with pytest.raises(ValueError):
        gitlab_adapter.app("short", ["12"])


@pytest.mark.parametrize("change,want", [
    ({}, True), ({"action": "reopen"}, True), ({"action": "update", "oldrev": "b" * 40}, True),
    ({"action": "update"}, False), ({"action": "approved"}, False), ({"action": "merge", "state": "merged"}, False), ({"last_commit": {"id": "--upload-pack"}}, False)])
def test_only_new_code_starts_an_audit(change, want):
    assert bool(gitlab_adapter.wanted({**EVENT, "object_attributes": {**EVENT["object_attributes"], **change}})) == want


class Admin:
    """Two projects of a group, with settings and webhooks."""

    def __init__(self, signing=True):
        self.set = {p: {"path_with_namespace": f"g/{p}", "only_allow_merge_if_pipeline_succeeds": False, "allow_merge_on_skipped_pipeline": None, "only_allow_merge_if_all_discussions_are_resolved": False} for p in "12"}
        self.hooks, self.signing, self.writes = {"1": [], "2": []}, signing, 0

    def pages(self, path):
        return [{"id": 1}, {"id": 2}] if path.startswith("/groups/") else list(self.hooks[path.split("/")[2]])

    def call(self, method, path, body=None):
        _, _, p, *rest = path.split("/")
        self.writes += method != "GET"
        if not rest:
            self.set[p].update(body or {})
            return dict(self.set[p])
        if method == "DELETE":
            self.hooks[p] = [h for h in self.hooks[p] if str(h["id"]) != rest[1]]
            return None
        if method == "POST":
            self.hooks[p].append({"id": 5, **body})
        return {"signing_token_present": self.signing and "signing_token" in body}


HOOK = "https://audit.corp.example/gitlab/webhook"


# ---------- setup ----------

def test_setup_shows_then_applies_then_goes_back(monkeypatch):
    gl, before = Admin(), None
    before = json.dumps(gl.set)
    todo = gitlab_adapter.in_groups(gl, ["9"])
    assert len(gitlab_adapter.setup(gl, todo, HOOK, SECRET, apply=False)) == 2 and gl.writes == 0
    monkeypatch.setattr(gitlab_adapter, "alive", lambda h: False)
    with pytest.raises(ValueError, match="healthz"):
        gitlab_adapter.setup(gl, todo, HOOK, SECRET, apply=True)
    assert gl.writes == 0, "merge checks without a running service stop every merge"
    monkeypatch.setattr(gitlab_adapter, "alive", lambda h: True)
    gitlab_adapter.setup(gl, todo, HOOK, SECRET, apply=True), gitlab_adapter.setup(gl, todo, HOOK, SECRET, apply=True)
    assert all(gl.set[p][k] == v for p in "12" for k, v in gitlab_adapter.CHECKS.items()) and [len(gl.hooks[p]) for p in "12"] == [1, 1]
    gitlab_adapter.undo(gl, todo, HOOK)
    assert gl.hooks == {"1": [], "2": []} and all(not gl.set[p]["only_allow_merge_if_pipeline_succeeds"] for p in "12") and before


def test_setup_stops_when_gitlab_ignores_the_signing_token(monkeypatch):
    monkeypatch.setattr(gitlab_adapter, "alive", lambda h: True)
    gl = Admin(signing=False)
    with pytest.raises(gitlab_adapter.GitLabError, match="19.0"):
        gitlab_adapter.setup(gl, ["1"], HOOK, SECRET, apply=True)
    assert not gl.set["1"]["only_allow_merge_if_pipeline_succeeds"]


# ---------- advise: reminders that cannot stop a merge ----------

def test_advise_says_when_a_change_was_not_checked(fake):
    def broken(*a):
        raise RuntimeError("boom")
    gl, now = gitlab_adapter.GitLab(fake.url, "glpat-test"), time.time()
    gitlab_adapter.enqueue("12", 7, fake.head)
    for n in range(gitlab_adapter.MAX_TRIES):
        gitlab_adapter.step(gl, broken, now + n * 1000, gate=False)
    assert fake.status == [] and "没有完成" in fake.notes[0]["body"]


def test_advise_setup_leaves_the_merge_checks(monkeypatch):
    monkeypatch.setattr(gitlab_adapter, "alive", lambda h: True)
    gl = Admin()
    before = json.dumps(gl.set)
    gitlab_adapter.setup(gl, ["1"], HOOK, SECRET, apply=True, gate=False)
    assert json.dumps(gl.set) == before and len(gl.hooks["1"]) == 1


PIPELINE, SKIPPED, THREADS = gitlab_adapter.CHECKS


@pytest.fixture
def admin(monkeypatch):
    monkeypatch.setattr(gitlab_adapter, "alive", lambda h: True)
    return Admin()


def test_advise_undo_preserves_later_admin_changes(admin):
    gitlab_adapter.setup(admin, ["1"], HOOK, SECRET, apply=True, gate=False)
    admin.set["1"][PIPELINE] = True
    gitlab_adapter.undo(admin, ["1"], HOOK)
    assert admin.set["1"][PIPELINE] is True and admin.hooks["1"] == []


def test_gate_undo_restores_only_what_setup_changed(admin):
    admin.set["1"].update({SKIPPED: True, THREADS: True})  # THREADS is already what the gate wants, so it is not ours
    gitlab_adapter.setup(admin, ["1"], HOOK, SECRET, apply=True), gitlab_adapter.setup(admin, ["1"], HOOK, SECRET, apply=True)
    assert all(admin.set["1"][k] == v for k, v in gitlab_adapter.CHECKS.items())
    admin.set["1"][THREADS] = False  # an administrator changes a setting that is not ours, and then one that is
    admin.set["1"][SKIPPED] = True
    said = gitlab_adapter.undo(admin, ["1"], HOOK)[0]
    assert (admin.set["1"][PIPELINE], admin.set["1"][SKIPPED], admin.set["1"][THREADS]) == (False, True, False)
    assert f"已恢复 {PIPELINE}；" in said and f"改过 {SKIPPED}，保留" in said and THREADS not in said


def test_undo_does_not_write_a_setting_that_someone_changed_after_us(admin):
    admin.set["1"][SKIPPED] = True
    gitlab_adapter.setup(admin, ["1"], HOOK, SECRET, apply=True)
    admin.set["1"][PIPELINE] = False
    calls, call = [], admin.call
    admin.call = lambda m, p, b=None: (calls.append((m, b)), call(m, p, b))[1]
    gitlab_adapter.undo(admin, ["1"], HOOK)
    assert [b for m, b in calls if m == "PUT"] == [{SKIPPED: True, THREADS: False}]


def test_advise_then_gate_keeps_the_values_from_just_before_the_gate(admin):
    gitlab_adapter.setup(admin, ["1"], HOOK, SECRET, apply=True, gate=False)
    admin.set["1"][THREADS] = True  # during the trial
    gitlab_adapter.setup(admin, ["1"], HOOK, SECRET, apply=True)
    gitlab_adapter.undo(admin, ["1"], HOOK)
    assert admin.set["1"][PIPELINE] is False and admin.set["1"][THREADS] is True and admin.hooks["1"] == []


def _old_record(gl, project):
    with gitlab_adapter.db(gitlab_adapter.BEFORE) as c:
        c.execute("INSERT INTO mr_setup VALUES(?,?)", (project, json.dumps({k: gl.set[project][k] for k in gitlab_adapter.CHECKS})))
    gl.hooks[project].append({"id": 5, "url": HOOK})


def test_undo_with_a_record_of_an_older_version_asks_a_person(admin):
    _old_record(admin, "1"), _old_record(admin, "2")
    admin.set["1"][PIPELINE] = True  # by the old setup or by a person: nobody can tell
    gitlab_adapter.setup(admin, ["1"], HOOK, SECRET, apply=True, gate=False)  # a new run does not turn it into a record that looks complete
    writes = admin.writes
    said = gitlab_adapter.undo(admin, ["1"], HOOK)[0]
    assert gitlab_adapter.ASK in said and f"{PIPELINE} 安装前关，现在开" in said and THREADS not in said and "--keep-checks" in said
    assert admin.writes == writes and len(admin.hooks["1"]) == 1, "nothing is changed before a person has decided"
    assert "已删除 Webhook" in gitlab_adapter.undo(admin, ["1"], HOOK, keep_checks=True)[0]
    assert admin.set["1"][PIPELINE] is True and admin.hooks["1"] == []
    assert "已删除 Webhook" in gitlab_adapter.undo(admin, ["2"], HOOK)[0] and admin.hooks["2"] == [], "no difference, nothing to ask"


def test_undo_that_needs_a_person_is_not_a_success(admin, monkeypatch, person):
    _old_record(admin, "1")
    admin.set["1"][PIPELINE] = True
    monkeypatch.setattr(gitlab_adapter, "GitLab", lambda *a: admin)
    run = ["development-review", "merge-request", "setup", "--project", "1", "--hook", HOOK, "--undo"]
    code, out = person(*run)
    assert code == 1 and gitlab_adapter.ASK in out and len(admin.hooks["1"]) == 1
    assert person(*run, "--keep-checks")[0] == 0 and admin.hooks["1"] == []


class Broken(Admin):
    """Three projects. Every call to the second one fails, as when GitLab is overloaded."""

    def __init__(self):
        super().__init__()
        self.set["3"], self.hooks["3"], self.down = {**self.set["1"], "path_with_namespace": "g/3"}, [], True

    def call(self, method, path, body=None):
        if self.down and path.split("/")[2] == "2":
            raise gitlab_adapter.GitLabError("GitLab GET /projects/2 返回 503")
        return super().call(method, path, body)


@pytest.fixture
def broken(monkeypatch):
    gl = Broken()
    monkeypatch.setattr(gitlab_adapter, "alive", lambda h: True)
    monkeypatch.setattr(gitlab_adapter, "GitLab", lambda *a: gl)
    monkeypatch.setenv("ADSS_GITLAB_WEBHOOK_SECRET", SECRET)
    return gl


BATCH = ["development-review", "merge-request", "setup", "--project", "1", "--project", "2", "--project", "3", "--hook", HOOK]


def test_setup_reports_completed_projects_before_batch_failure(broken, person):
    code, out = person(*BATCH, "--mode", "gate", "--apply")
    assert code != 0 and [len(broken.hooks[p]) for p in "123"] == [1, 0, 0]
    assert "1 g/1：Webhook 新建" in out and "失败：2" in out and "503" in out and "未处理（1 个）：3" in out and "已处理（1 个）：1" in out
    assert "g/3" not in out
    broken.down = False  # the same command again finishes the work, and does not add a second webhook
    assert person(*BATCH, "--mode", "gate", "--apply")[0] == 0 and [len(broken.hooks[p]) for p in "123"] == [1, 1, 1]


def test_undo_reports_completed_projects_before_batch_failure(broken, person):
    broken.down = False
    gitlab_adapter.setup(broken, ["1", "2", "3"], HOOK, SECRET, apply=True)
    broken.down = True
    code, out = person(*BATCH, "--undo")
    assert code != 0 and [len(broken.hooks[p]) for p in "123"] == [0, 1, 1]
    assert "1：已恢复" in out and "失败：2" in out and "503" in out and "未处理（1 个）：3" in out and "已处理（1 个）：1" in out
    broken.down = False
    code, out = person(*BATCH, "--undo")
    assert code == 0 and "1：没有记录，不修改" in out and [len(broken.hooks[p]) for p in "123"] == [0, 0, 0]


def test_a_receipt_is_printed_as_soon_as_a_project_is_done(broken):
    """So that it is not lost when the process is stopped in the middle."""
    said = []

    def stop(line):
        said.append(line)
        raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        gitlab_adapter.setup(broken, ["1", "3"], HOOK, SECRET, apply=True, say=stop)
    assert len(said) == 1 and [len(broken.hooks[p]) for p in "13"] == [1, 0]


def test_mode_is_advise_unless_asked():
    import argparse
    p = argparse.ArgumentParser()
    merge_request_command.arguments(p)
    group = next(a for a in p._actions if a.dest == "action")
    said = next(c.help for c in group._choices_actions if c.dest == "setup")
    assert "并打开合并检查" not in said and "只有 --mode gate" in said
    for cmd in (["serve"], ["setup", "--hook", HOOK], ["publish", "r.json", "--project", "1", "--mr", "1"]):
        assert p.parse_args(cmd).mode == "advise"

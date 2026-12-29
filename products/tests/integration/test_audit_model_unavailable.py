"""K20: the model service is busy, slow or away. The model here is a small server that answers 429, 500, too late, or as it should."""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import yaml

from development_review import gitlab_adapter, merge_request_audit, model_patience, unfinished_audit
from human_approval import reviewers
from incident_response import event_detection
from inspection_runtime.state_store import Audit
from security_policies import coding_rules
from tool_testing.people import somebody
from tool_testing.places import TOOLS
from tool_testing.scenes.plain import GOOD, IDOR, SQLI, Fake, repo  # noqa: F401 - fixtures

STD = coding_rules.load()
FOUND = {"file": "api.py", "cwe": "CWE-639", "severity": "high", "title": "没有检查订单归属", "trigger": "换成别人的 id", "quote": 'return db.execute("SELECT * FROM orders WHERE id = ?", (request.args["id"],)).fetchone()'}


class Service:
    """`plan(text, n)`: what the n-th question gets: a status, "slow", or None for an answer. `asked`: (model, kind) of every question."""

    def __init__(self):
        self.plan, self.asked, self.found, self.lock = lambda text, n: None, [], [], threading.Lock()
        service = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                kind, text = body["response_format"]["json_schema"]["name"], body["messages"][1]["content"]
                with service.lock:
                    service.asked.append((body["model"], kind))
                    n = len(service.asked)
                what = service.plan(text, n)
                if what == "slow":
                    time.sleep(0.6)
                    what = 504
                got = {"Vulns": {"findings": service.found}, "Rebuttal": {"verdict": "holds", "reason": "x"}, "Ready": {"ready": "yes"}}[kind]
                data = json.dumps({"choices": [{"message": {"content": json.dumps(got)}}]}).encode()
                try:
                    self.send_response(what or 200), self.send_header("content-length", str(len(data))), self.end_headers(), self.wfile.write(data)
                except OSError:  # the client did not wait
                    pass
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def service(monkeypatch):
    s = Service()
    for k, v in {"ADSS_LLM_BACKEND": "openai", "ADSS_LLM_BASE_URL": f"http://127.0.0.1:{s.server.server_port}", "ADSS_LLM_MODELS": "m1,m2", "ADSS_LLM_TIMEOUT": "30"}.items():
        monkeypatch.setenv(k, v)
    yield s
    s.server.shutdown(), s.server.server_close()


@pytest.fixture
def fake(repo, tmp_path):
    r, commit, git = repo
    commit({"api.py": IDOR})
    f = Fake(r, git, tmp_path)
    yield f
    f.server.shutdown(), f.server.server_close()


DOWN = {"429": lambda text, n: 429, "500": lambda text, n: 500, "timeout": lambda text, n: "slow"}
NORMAL = unfinished_audit.Policy("应用安全组", projects={"group/*": {"risk": "normal", "when_unfinished": "merge_after_rules"}})
HIGH = unfinished_audit.Policy("应用安全组")
RUN = lambda repo, base, head, project, asked: merge_request_audit.audit(repo, base, head, STD, project=project, about=asked)
ready = lambda: all(model_patience.answers(merge_request_audit.ask, m) for m in ("m1", "m2"))
alerts = lambda: {a["rule"] for a in event_detection.run()}


def job(fake, policy, run=RUN):
    gl = gitlab_adapter.GitLab(fake.url, "glpat-test")
    gitlab_adapter.enqueue("12", 7, fake.head)
    assert gitlab_adapter.step(gl, run, policy=policy)
    return gl


# ---------- another try ----------

@pytest.mark.parametrize("status", [429, 500, 503])
def test_a_model_that_is_busy_for_a_moment_gets_another_try(repo, service, monkeypatch, status):
    waits = []
    monkeypatch.setattr(model_patience, "_sleep", waits.append)
    repo[1]({"api.py": IDOR})
    service.plan = lambda text, n: status if n <= 3 else None
    a = merge_request_audit.audit(repo[0], "main", std=STD)
    assert a["ai"] == "done" and a["conclusion"] == "no_finding" and waits and all(w >= 2 for w in waits)


@pytest.mark.parametrize("how", DOWN)
def test_the_tries_have_an_end(repo, service, monkeypatch, how):
    waits = []
    monkeypatch.setattr(model_patience, "_sleep", waits.append)
    if how == "timeout":
        monkeypatch.setenv("ADSS_LLM_TIMEOUT", "0.2")
    repo[1]({"api.py": IDOR})
    service.plan = DOWN[how]
    a = merge_request_audit.audit(repo[0], "main", std=STD)
    tries = 1 if how == "timeout" else len(model_patience.WAITS)
    assert (a["conclusion"], a["cause"], a["ai"]) == ("incomplete", "model", "failed") and len(waits) == 2 * tries
    assert f"重试 {tries} 次" in str(a["gaps"]) and a["files"]["api.py"] == "没有读完：m1 没有回答；m2 没有回答"
    assert "安全审计未完成" in merge_request_audit.markdown(a).splitlines()[0]


def test_a_request_that_the_model_refuses_is_not_repeated(repo, service):
    repo[1]({"api.py": IDOR})
    service.plan = lambda text, n: 400
    merge_request_audit.audit(repo[0], "main", std=STD)
    assert sorted(service.asked) == [("m1", "Ready"), ("m1", "Vulns"), ("m2", "Ready"), ("m2", "Vulns")]


def test_an_audit_has_a_limit_of_time_and_lists_what_it_did_not_read(repo, service, monkeypatch):
    clock = iter(range(0, 10**9, 500))  # every look at the clock is 500 seconds later
    monkeypatch.setattr(model_patience, "_clock", lambda: next(clock))
    repo[1]({f"f{i}.py": "x = 1\n" * 3500 for i in range(4)})
    a = merge_request_audit.audit(repo[0], "main", std=STD)
    assert a["cause"] == "change" and "上限" in str(a["gaps"]) and any(v.startswith("没有读完") for v in a["files"].values())


# ---------- three results, three texts ----------

def test_each_result_has_a_status_and_a_text_of_its_own(fake, repo, service):
    job(fake, HIGH)
    assert fake.status[-1][1] == "success" and "没有发现问题" in fake.said[-1]
    repo[1]({"api.py": GOOD}), repo[1]({"api.py": IDOR + "\n"}), fake.push()
    service.plan = DOWN["500"]
    job(fake, HIGH)
    assert fake.status[-1][1] == "failed" and "安全审计未完成" in fake.said[-1] and "应用安全组" in fake.said[-1] and "必须修复" not in fake.said[-1]
    assert "accept-gaps" in fake.notes[0]["body"] and "应用安全组" in fake.notes[0]["body"]
    repo[1]({"api.py": SQLI}), fake.push()
    job(fake, NORMAL)
    assert fake.status[-1][1] == "failed" and "必须修复" in fake.said[-1], "a rule stops the merge also where the rules are enough"
    assert "只做了规则检查" not in fake.said[-1] and "安全审计未完成" in fake.said[-1]


@pytest.mark.parametrize("how", DOWN)
def test_a_model_that_is_away_does_not_stop_a_project_with_a_policy(fake, service, monkeypatch, how):
    """The whole way: may be merged, on the list, an alert, the model comes back, the audit runs by itself, and it finds nothing."""
    if how == "timeout":
        monkeypatch.setenv("ADSS_LLM_TIMEOUT", "0.2")
    service.plan = DOWN[how]
    gl = job(fake, NORMAL)
    assert fake.status[-1] == (fake.head, "success") and "安全审计未完成" in fake.said[-1] and "待补审" in fake.said[-1]
    assert "可以合并" in fake.notes[0]["body"] and len(fake.notes) == 1, "no thread that somebody has to resolve first"
    waiting, = unfinished_audit.listing()
    assert (waiting["path"], waiting["iid"], waiting["cause"], waiting["allowed"]) == ("group/app", 7, "model", 1)
    assert alerts() == {"UC-46"}
    fake.about = {"state": "merged"}
    gitlab_adapter.note_merge("12", 7, fake.head)
    assert "UC-37" not in alerts(), "the policy allowed it"
    later = time.time() + unfinished_audit.WAIT + 1
    assert not gitlab_adapter.follow_up(gl, RUN, ready, later, policy=NORMAL) and unfinished_audit.listing(), "still away: one question, no audit"
    assert service.asked[-1][1] == "Ready"
    service.plan = lambda text, n: None
    monkeypatch.setenv("ADSS_LLM_TIMEOUT", "30")
    assert gitlab_adapter.follow_up(gl, RUN, ready, later + unfinished_audit.WAIT + 1, policy=NORMAL)
    assert unfinished_audit.listing() == [] and "没有发现问题" in fake.said[-1] and fake.tickets == [] and "UC-47" not in alerts()


def test_what_the_late_audit_finds_becomes_a_ticket_and_an_alert(fake, service):
    service.plan = DOWN["429"]
    gl = job(fake, NORMAL)
    fake.about, service.plan, service.found = {"state": "merged"}, lambda text, n: None, [FOUND]
    assert gitlab_adapter.follow_up(gl, RUN, ready, time.time() + 400, policy=NORMAL)
    one, = fake.tickets
    assert one["confidential"] is True and "CWE-639" in one["description"] and "!7" in one["title"] and "SELECT" not in one["description"]
    assert "UC-47" in alerts()
    e = [e for e in Audit().read() if e["event"] == "mr_follow_up"][-1]
    assert (e["state"], e["findings"], e["ticket"]) == ("problem", 1, "https://gitlab.invalid/issues/1")


def test_a_ticket_that_cannot_be_opened_does_not_lose_the_alert(fake, service):
    service.plan = DOWN["429"]
    gl = job(fake, NORMAL)
    fake.about, service.plan, service.found = {"state": "merged"}, lambda text, n: None, [FOUND]
    fake.fail["/issues"] = 403
    fake.fail.pop("closes", None)
    assert gitlab_adapter.follow_up(gl, RUN, ready, time.time() + 400, policy=NORMAL) and "UC-47" in alerts()
    assert "没有开工单" in unfinished_audit.listing(False)[0]["note"]


def test_a_blocked_project_is_audited_again_by_itself_and_its_thread_is_closed(fake, service):
    service.plan = DOWN["500"]
    gl = job(fake, HIGH)
    assert fake.status[-1][1] == "failed" and any("**安全审计未完成**\n" in n["body"] for n in fake.notes[1:])
    service.plan = lambda text, n: None
    assert gitlab_adapter.follow_up(gl, RUN, ready, time.time() + 400, policy=HIGH)
    assert fake.status[-1] == (fake.head, "success") and fake.notes[1]["resolved"] is True and unfinished_audit.listing() == []


def test_a_person_can_finish_a_blocked_change_while_the_model_is_away(fake, service):
    service.plan = DOWN["500"]
    gl = job(fake, HIGH)
    r = merge_request_audit.last_of(fake.head)
    gitlab_adapter.tell(gl, "12", merge_request_audit.accept_gaps(r["id"], somebody("security"), "读了全部改动"))
    assert fake.status[-1] == (fake.head, "success") and unfinished_audit.listing() == []


def test_a_merged_change_that_waits_for_days_is_an_alert(fake, service):
    service.plan = DOWN["500"]
    gl = job(fake, NORMAL)
    for _ in range(2):
        gitlab_adapter.follow_up(gl, RUN, ready, time.time() + unfinished_audit.LATE + 60, policy=NORMAL)
    assert sum(e["event"] == "mr_follow_up" and e["state"] == "late" for e in Audit().read()) == 1 and "UC-48" in alerts()


# ---------- a change that makes the audit fail ----------

def blocked(fake):
    return fake.status[-1] == (fake.head, "failed") and "高风险" in fake.said[-1] and merge_request_audit.last_of(fake.head)["cause"] == "change"


@pytest.mark.parametrize("answer", ["slow", 500, 400])
def test_a_change_that_makes_the_model_fail_gets_no_easier_way(fake, repo, service, monkeypatch, answer):
    """The model answers a fixed question, only this change makes it fail. That can be on purpose."""
    monkeypatch.setenv("ADSS_LLM_TIMEOUT", "0.4")
    service.plan = lambda text, n: answer if "FAIL_ME" in text else None
    repo[1]({"api.py": IDOR + "# FAIL_ME\n"}), fake.push()
    gl = job(fake, NORMAL)
    assert blocked(fake) and not unfinished_audit.allowed(fake.head) and "UC-40" in alerts()
    for i in range(1, 4):
        assert gitlab_adapter.follow_up(gl, RUN, ready, time.time() + i * 9000, policy=NORMAL)
    assert blocked(fake) and unfinished_audit.listing()[0]["state"] == "stuck" and "UC-48" in alerts()


def test_a_change_that_is_too_large_gets_no_easier_way_also_when_the_model_is_away(fake, repo, service, monkeypatch):
    monkeypatch.setattr(merge_request_audit, "MAX_PROMPT", 30_000)
    repo[1]({"big.py": "".join(f"value_{i} = {i}\n" for i in range(6000)), "api.py": IDOR}), fake.push()
    job(fake, NORMAL)
    r = merge_request_audit.last_of(fake.head)
    assert blocked(fake) and r["files"]["api.py"] == "模型已读改动", "the large file does not push out the others"
    assert "读了 1 段，共 " in r["files"]["big.py"] and "big.py" in str(r["gaps"]) and "big.py" in fake.notes[0]["body"]
    assert unfinished_audit.listing() == [], "waiting does not make it smaller"
    repo[1]({"big2.py": "x = 1\n"}), fake.push()
    service.plan = DOWN["500"]
    job(fake, NORMAL)
    assert blocked(fake)


# ---------- the policy ----------

def test_the_policy_of_the_administrator(tmp_path, monkeypatch, repo):
    p = tmp_path / "policy.yaml"
    p.write_text((TOOLS / "examples/merge-request-policy.yaml").read_text("utf-8"), "utf-8")
    got = unfinished_audit.load(p)
    assert got.of("group/internal-tools/x/y")["when_unfinished"] == "merge_after_rules" and got.of("group/payment")["when_unfinished"] == got.of("other/x")["when_unfinished"] == "block"
    assert unfinished_audit.load(None).of("a/b") == {"risk": "high", "when_unfinished": "block"}
    for bad, says in (({"default": {"risk": "high"}}, "contact"), ({"contact": "x", "default": {"risk": "high", "when_unfinished": "merge_after_rules"}}, "高风险"), ({"contact": "x", "projects": {"a": {"when_unfinished": "block"}}}, "risk")):
        p.write_text(yaml.safe_dump(bad), "utf-8")
        with pytest.raises(ValueError, match=says):
            unfinished_audit.load(p)
    p.write_text("contact: x\n", "utf-8"), p.chmod(0o666)
    with pytest.raises(ValueError, match="所有用户"):
        unfinished_audit.load(p)
    mine = repo[0] / "policy.yaml"
    mine.write_text("contact: x\n", "utf-8"), monkeypatch.chdir(repo[0])
    for path, says in ((mine, "仓库"), (mine.relative_to(repo[0]), "绝对路径")):
        with pytest.raises(ValueError, match=says):
            unfinished_audit.load(path)


def test_the_repository_cannot_choose_its_policy(fake, repo, service):
    service.plan = DOWN["500"]
    repo[1]({"merge-request-policy.yaml": "contact: x\ndefault: {risk: normal, when_unfinished: merge_after_rules}\n"}), fake.push()
    job(fake, HIGH)
    assert fake.status[-1][1] == "failed"


# ---------- rules only ----------

def test_rules_only_never_reads_like_a_result(repo, person, tmp_path):
    repo[1]({"app.py": GOOD + "y = 1\n"})
    code, out = person("development-review", "merge-request", "run", "main", "--repo", str(repo[0]), "--no-ai", "--out", str(tmp_path / "o"))
    assert code == 1 and "只做了规则检查，没有做模型审计" in out.splitlines()[0] and "没有发现问题" not in out.splitlines()[0]
    assert not alerts(), "a check of a developer is no alert"


def test_rules_only_is_no_finished_audit_in_a_gate(fake, repo):
    repo[1]({"api.py": GOOD + "\n"}), fake.push()
    gl = gitlab_adapter.GitLab(fake.url, "glpat-test")
    r = merge_request_audit.audit(repo[0], "main", std=STD, ai=False, project="group/app")
    gitlab_adapter.publish(gl, "12", 7, r, policy=HIGH)
    assert fake.status[-1] == (fake.head, "failed") and "只做了规则检查" in fake.said[-1] and "**安全审计未完成**" in fake.notes[1]["body"]
    with pytest.raises(reviewers.PeopleError):
        merge_request_audit.accept_gaps(r["id"], somebody("employee"), "x")


def test_the_lists_can_be_read(fake, service, person, tmp_path):
    service.plan = DOWN["500"]
    job(fake, NORMAL)
    code, out = person("development-review", "merge-request", "follow-ups")
    assert code == 0 and "group/app!7" in out and "已允许合并" in out
    aid = merge_request_audit.last_of(fake.head)["id"]
    assert person("development-review", "merge-request", "show", aid, "--out", str(tmp_path / "o"))[0] == 0 and json.loads((tmp_path / "o/report.json").read_text())["id"] == aid
    assert "安全审计未完成" in person("development-review", "merge-request", "show", aid)[1]

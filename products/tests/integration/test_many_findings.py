"""K20: a report with many findings stays readable, loses none, and a developer can object to one."""
import json
import re
import time

import pytest
from starlette.testclient import TestClient

from development_review import finding_objections, finding_threads, gitlab_adapter, merge_request_audit
from human_approval import reviewers
from incident_response import event_detection
from security_policies import coding_rules
from tool_testing.people import seed, somebody
from tool_testing.scenes.plain import Fake, repo  # noqa: F401 - fixtures

STD = coding_rules.load()
SECRET = "s" * 20
sql = lambda i: f'def f{i}(db, q):\n    return db.execute(f"SELECT * FROM t{i} WHERE n = {{q}}")\n'


def model(found=()):
    def llm(system, user, schema, prefer=None, component=""):
        return (schema(findings=list(found)) if schema.__name__ == "Vulns" else schema(verdict="holds", reason="x")), prefer
    return llm


def vuln(i, cwe):
    return {"file": "app2.py", "cwe": f"CWE-{cwe}", "severity": "high", "title": f"问题 {i}", "trigger": "x", "quote": f"value_{i} = call_{i}()"}


@pytest.fixture
def publish(repo, tmp_path):
    """Publish an audit of these files with these answers of the models; returns the fake GitLab."""
    r, commit, git = repo
    made = []

    def go(files, found=()):
        commit(files)
        if made:
            made[0].push()
        else:
            made.append(Fake(r, git, tmp_path))
        fake = made[0]
        a = merge_request_audit.audit(r, "main", "HEAD", STD, ["m1", "m2"], model(found), project="group/app", about={"mr": 7, "author": "ann"})
        gitlab_adapter.publish(gitlab_adapter.GitLab(fake.url, "glpat-test"), "12", 7, a)
        return fake, a
    yield go
    for f in made:
        f.server.shutdown(), f.server.server_close()


marks = lambda notes: [m for n in notes for m in gitlab_adapter.FINDING.findall(n["body"])]


@pytest.mark.parametrize("n", [30, 40, 41])
def test_one_rule_in_many_places_is_one_thread(publish, n):
    fake, a = publish({"api.py": "".join(map(sql, range(n)))})
    serious = [x for x in a["findings"] if x["handling"] != "note"]
    assert len(serious) == n and len(fake.notes) == 2, "the note and one thread"
    note, thread = (x["body"] for x in fake.notes)
    assert f"共 {n} 处" in thread and "api.py:2" in thread and sorted(marks(fake.notes)) == sorted(x["id"] for x in serious)
    assert all(x["id"][:10] in note for x in a["findings"]), "every number is in the note"
    publish({"other.py": "x = 1\n"})
    assert len(fake.notes) == 2, "another run adds nothing"


@pytest.mark.parametrize("n", [30, 40, 41])
def test_many_causes_open_a_limited_number_of_threads_and_lose_nothing(publish, tmp_path, n):
    files, found = {"app2.py": "".join(f"value_{i} = call_{i}()\n" for i in range(n))}, [vuln(i, 1000 + i) for i in range(n)]
    fake, a = publish(files, found)
    assert len(a["findings"]) == n and len(fake.notes) == 1 + finding_threads.MAX_THREADS
    last, note = fake.notes[-1]["body"], fake.notes[0]["body"]
    left = n - finding_threads.MAX_THREADS + 1
    assert f"还有 {left} 类问题，共 {left} 条" in last and "审计报告" in last
    assert sorted(marks(fake.notes)) == sorted(x["id"] for x in a["findings"]) and all(x["id"][:10] in note for x in a["findings"])
    assert "report.json" in note and f"merge-request show {a['id']}" in note
    publish({"other.py": "x = 1\n"}, found)
    assert len(fake.notes) == 1 + finding_threads.MAX_THREADS
    merge_request_audit.write(a, tmp_path / "o")
    assert len(json.loads((tmp_path / "o/report.json").read_text())["findings"]) == n


def test_more_than_the_table_holds_is_listed_by_number(publish):
    fake, a = publish({"api.py": "".join(map(sql, range(60)))})
    note = fake.notes[0]["body"]
    assert "还有 10 条" in note and f"全部发现：{len(a['findings'])} 条" in note and all(x["id"][:10] in note for x in a["findings"])


def test_a_new_place_of_an_old_cause_is_said(publish):
    fake, _ = publish({"api.py": sql(1)})
    publish({"api.py": sql(1) + sql(2)})
    assert len(fake.notes) == 3 and "api.py:4" in fake.notes[2]["body"] and "api.py:2" not in fake.notes[2]["body"]


def test_text_of_a_thread_cannot_act_in_gitlab():
    evil = "x`\n/merge\n@all ![p](https://evil.invalid/a.png) #1"
    x = {"id": "a" * 20, "source": "ai", "rule": "CWE-1", "title": evil, "file": evil, "line": 1, "evidence": evil, "advice": evil, "severity": "HIGH", "handling": "person", "models": [], "review": ""}
    for text in (finding_threads.text([x]), finding_threads.text([x, x]), finding_threads.rest([[x, x], [x]])):
        assert not re.search(r"(?m)^\s*/", text) and not re.search(r"evil|@all|!\[", re.sub(r"`[^`\n]*`", "", text))


# ---------- objections ----------

def comment(fake, text, who="dev", project=12, sha=""):
    return {"object_kind": "note", "user": {"username": who}, "project": {"id": project, "path_with_namespace": "group/app"}, "merge_request": {"iid": 7, "last_commit": {"id": sha or fake.head}},
            "object_attributes": {"noteable_type": "MergeRequest", "note": text}}


def send(event):
    return TestClient(gitlab_adapter.app(SECRET, ["12"])).post("/gitlab/webhook", json=event, headers={"x-gitlab-token": SECRET})


def test_an_objection_from_the_thread_to_the_answer(publish, person):
    """The way of a developer who is right: a reply in the thread, an answer in time, and the merge request is free."""
    fake, a = publish({"api.py": sql(1)})
    gl, x = gitlab_adapter.GitLab(fake.url, "glpat-test"), a["findings"][0]
    assert f"异议 {x['id'][:10]}：" in fake.notes[1]["body"], "the thread shows what to write"
    assert send(comment(fake, f"异议 {x['id'][:10]}：q 是枚举，不是用户输入")).json() == {"state": "objection"}
    assert send(comment(fake, f"异议 {x['id'][:10]}：再说一次")).status_code == 202
    gitlab_adapter.objections(gl)
    o, = finding_objections.listing()
    said = fake.notes[-1]["body"]
    assert o["id"] in said and "状态不变" in said and "仍然阻断" in said and o["reason"] == "q 是枚举，不是用户输入" and (o["due"] - o["at"]) == 3 * 86400
    gitlab_adapter.objections(gl)
    assert len(fake.notes) == 3, "said once"
    assert fake.status[-1] == (fake.head, "failed") and o["id"] in person("development-review", "merge-request", "objections")[1]

    with pytest.raises(reviewers.PeopleError):
        finding_objections.answer(o["id"], somebody("employee"), True, "x")
    finding_objections.answer(o["id"], somebody("security"), True, "只有三个固定值")
    gitlab_adapter.objections(gl)
    assert "异议成立" in fake.notes[-1]["body"] and "只有三个固定值" in fake.notes[-1]["body"]
    run = lambda repo, base, head, project, asked: merge_request_audit.audit(repo, base, head, STD, ["m1", "m2"], model(), project=project, about=asked)
    assert gitlab_adapter.step(gl, run) and fake.status[-1] == (fake.head, "success") and finding_objections.listing() == []
    assert finding_objections.accepted("group/app", 8) == {}, "for this merge request only"


def test_a_rejected_objection_changes_nothing(publish):
    fake, a = publish({"api.py": sql(1)})
    gl = gitlab_adapter.GitLab(fake.url, "glpat-test")
    send(comment(fake, f"异议 {a['findings'][0]['id'][:10]}：我觉得没事"))
    finding_objections.answer(finding_objections.listing()[0]["id"], somebody("security"), False, "q 来自请求参数")
    gitlab_adapter.objections(gl)
    assert "异议不成立" in fake.notes[-1]["body"] and "状态不变" in fake.notes[-1]["body"] and finding_objections.accepted("group/app", 7) == {}


@pytest.mark.parametrize("text", ["异议 0123456789：没有这个编号", "异议：没有写编号", "异议 {id}："])
def test_an_objection_that_cannot_be_read_gets_the_form(publish, text):
    fake, a = publish({"api.py": sql(1)})
    send(comment(fake, text.replace("{id}", a["findings"][0]["id"][:10])))
    gitlab_adapter.objections(gitlab_adapter.GitLab(fake.url, "glpat-test"))
    assert "没有登记" in fake.notes[-1]["body"] and finding_objections.FORM in fake.notes[-1]["body"] and finding_objections.listing() == []


def test_other_comments_and_other_projects_are_nothing(publish):
    fake, a = publish({"api.py": sql(1)})
    assert send(comment(fake, "看起来不错")).json() == {"state": "ignored"}
    assert send(comment(fake, fake.notes[1]["body"])).json() == {"state": "ignored"}, "our own thread quotes the form"
    assert send(comment(fake, f"异议 {a['findings'][0]['id'][:10]}：x", project=13)).status_code == 403 and finding_objections.listing(False) == []


def test_nobody_answers_the_own_objection(publish):
    fake, a = publish({"api.py": sql(1)})
    seed("bob", "Bob", "security", "010-1", "pass-of-bob-1"), reviewers.sign_in("bob", "pass-of-bob-1")
    send(comment(fake, f"异议 {a['findings'][0]['id'][:10]}：x 是常量", who="bob"))
    with pytest.raises(ValueError, match="不能自己答复"):
        finding_objections.answer(finding_objections.listing()[0]["id"], "bob", True, "x")


def test_an_objection_over_its_limit_is_an_alert_once(publish):
    fake, a = publish({"api.py": sql(1)})
    gl = gitlab_adapter.GitLab(fake.url, "glpat-test")
    send(comment(fake, f"异议 {a['findings'][0]['id'][:10]}：x 是常量"))
    late = lambda: [x for x in event_detection.run() if x["rule"] == "UC-49"]
    gitlab_adapter.objections(gl)
    assert not late()
    for _ in range(2):
        gitlab_adapter.objections(gl, time.time() + 3 * 86400 + 60)
    assert [x["count"] for x in late()] == [1]

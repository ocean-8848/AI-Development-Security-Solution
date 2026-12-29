"""K03: the answer about one version of a package. Nothing here uses the network or a real model."""
import pytest

from component_trust import api, component_scan, package_check, package_fetch
from human_approval import reviewers
from inspection_runtime.data_types import Finding, Severity
from inspection_runtime.state_store import db, sha
from security_policies.model_review import JudgeFinding, Judgement, JudgeUnavailable
from tool_testing.people import seed, somebody


@pytest.fixture
def world(monkeypatch):
    """A registry with one package, and a model that counts how often it is asked."""
    class W:
        code, asked, answer, down, downloads = "module.exports = 1\n", 0, "benign", False, 0

    def fetch(eco, name, version, dest):
        W.downloads += 1
        if name == "invented":
            return version, "", [Finding("P002", Severity.HIGH, "公共仓库中不存在这个包", name, 1, name, "SCM-10")]
        (dest / "index.js").write_text(W.code)
        return version, sha(W.code), []

    def judge(kind, files):
        W.asked += 1
        if W.down:
            raise JudgeUnavailable("模拟的模型没有回答")
        found = [] if W.answer == "benign" else [JudgeFinding(category="data_exfiltration", file="index.js", quote="module", reason="模拟的结论")]
        return Judgement(verdict=W.answer, summary="模拟", findings=found), "mock"
    monkeypatch.setattr(package_fetch, "fetch", fetch)
    monkeypatch.setattr(component_scan, "judge", judge)
    return W


def ask(world, name, version="1.0.0", eco="npm"):
    """What a Hook gets that knows the content."""
    return api.package_verdict(eco, name, version, sha(world.code))["state"]


def test_what_nobody_checked_is_not_a_pass(world):
    r = api.package_verdict("npm", "left", "1.0.0")
    assert r["state"] == "unchecked" and world.downloads == 0


def test_a_result_is_kept_and_the_model_is_asked_once(world):
    assert package_check.check("npm", "left", "1.0.0")["state"] == "pass"
    assert package_check.check("npm", "left", "1.0.0")["state"] == "pass" and ask(world, "left") == "pass"
    assert (world.asked, world.downloads) == (1, 2), "only the file says whether the result is about it"
    assert package_check.check("npm", "same-content", "2.0.0")["state"] == "pass" and world.asked == 1, "the same content under another name"
    world.code = "module.exports = 2\n"
    package_check.check("npm", "left", "1.0.1")
    assert world.asked == 2


def test_the_model_can_refuse(world):
    world.answer = "malicious"
    assert package_check.check("npm", "left", "1.0.0")["state"] == "reject" == api.package_verdict("npm", "left", "1.0.0")["state"]


def test_the_same_version_with_other_content_is_not_the_same(world):
    first = package_check.check("npm", "repub", "1.0.0")
    assert first["state"] == "pass" and first["source"] == "https://registry.npmjs.org"
    world.code = "module.exports = 'other'\n"
    r = api.package_verdict("npm", "repub", "1.0.0", sha(world.code))
    assert r["state"] == "unchecked" and "没有检查过这份内容" in r["reasons"][0]
    second = package_check.check("npm", "repub", "1.0.0")
    assert world.asked == 2 and second["digest"] == sha(world.code) != first["digest"] and second["state"] == "review" and "另一份内容" in second["reasons"][-1]
    world.answer, world.code = "malicious", "module.exports = 'worse'\n"
    assert package_check.check("npm", "repub", "1.0.0")["state"] == "reject" == api.package_verdict("npm", "repub", "1.0.0")["state"], "a bad one counts for the name"


def test_without_the_content_or_from_another_source_it_is_not_a_pass(world):
    package_check.check("npm", "left", "1.0.0")
    r = api.package_verdict("npm", "left", "1.0.0")
    assert r["state"] == "unchecked" and "没有给出它的摘要" in r["reasons"][0]
    assert api.package_verdict("npm", "left", "1.0.0", sha(world.code), "https://mirror.example")["state"] == "unchecked"
    assert api.package_verdict("npm", "left", "1.0.0", sha(world.code), "https://registry.npmjs.org")["state"] == "pass"
    with pytest.raises(ValueError, match="SHA-256"):
        api.package_verdict("npm", "left", "1.0.0", "ab")


def test_the_results_of_the_version_before(world):
    """One row for each name and version. Its good result counts for its digest, and an acceptance without an end needs a person again."""
    with db(package_check.SCHEMA) as c:
        for name, verdict, why in (("Good", "PASS", "[]"), ("bad", "REJECT", '["x"]'), ("accepted", "PASS", '["x"]')):
            c.execute("INSERT INTO package_verdicts VALUES(?,?,?,?,?,?,?,1)", (f"npm:{name}", "1.0.0", sha(world.code), verdict, why, "mock", component_scan.revision()))
        c.execute("INSERT INTO package_refusals VALUES('npm:Evil','*','old','sec',1)")
    assert [ask(world, n) for n in ("good", "bad", "accepted", "evil")] == ["pass", "reject", "review", "reject"]
    assert api.package_verdict("npm", "good", "1.0.0")["state"] == "unchecked" and api.package_verdict("npm", "bad", "1.0.0")["state"] == "reject"


@pytest.mark.parametrize("one,other", [("Foo", "foo"), ("@Scope/Name", "@scope/name"), ("@scope/NAME", "@Scope/name")])
def test_capitals_make_no_other_package(world, monkeypatch, one, other):
    sec = somebody()
    monkeypatch.setattr(reviewers, "human_confirms", lambda *a: True)
    for version in ("1.0.0", None):
        package_check.refuse("npm", one, version, "GHSA-x", sec)
        assert api.package_verdict("npm", other, "1.0.0")["state"] == "reject"
        assert package_check.accept("npm", other, version, sec, 1) == "unchecked" == api.package_verdict("npm", one, version or "2.0.0")["state"]


def test_a_model_that_does_not_answer_leaves_no_result(world):
    world.down = True
    assert package_check.check("npm", "left", "1.0.0")["state"] == "review"
    assert ask(world, "left") == "unchecked"
    world.down = False
    assert package_check.check("npm", "left", "1.0.0")["state"] == "pass"


def test_without_the_model_it_is_not_a_pass(world):
    assert package_check.check("npm", "left", "1.0.0", "off")["state"] == "review" and world.asked == 0


def test_new_rules_make_a_good_result_old_but_not_a_bad_one(world, monkeypatch):
    package_check.check("npm", "good", "1.0.0")
    good = sha(world.code)
    world.answer, world.code = "malicious", "module.exports = 3\n"
    package_check.check("npm", "bad", "1.0.0")
    assert api.package_verdict("npm", "good", "1.0.0", good)["state"] == "pass"
    monkeypatch.setattr(package_check, "revision", lambda: "newer")
    assert [api.package_verdict("npm", "good", "1.0.0", good)["state"], ask(world, "bad")] == ["unchecked", "reject"]


def test_a_refusal_of_one_version_and_of_all(world):
    package_check.check("npm", "left", "1.0.0")
    sec = somebody()
    package_check.refuse("npm", "left", "1.0.0", "GHSA-xxxx", sec)
    assert api.package_verdict("npm", "left", "1.0.0")["state"] == "reject" and api.package_verdict("npm", "left", "1.0.1")["state"] == "unchecked"
    package_check.refuse("pypi", "Bad_Name", None, "GHSA-yyyy", sec)
    assert api.package_verdict("pypi", "bad-name", "9.9")["state"] == "reject" == api.package_verdict("pypi", "bad.name", None)["state"]


def test_a_person_can_suspend_a_refusal_for_a_time(world, monkeypatch):
    sec = somebody()
    accept = lambda version=None, days=30, digest="", name="left": package_check.accept("npm", name, version, sec, days, digest)
    package_check.refuse("npm", "left", None, "wrong name", sec)
    with pytest.raises(RuntimeError):
        accept()  # without a terminal
    monkeypatch.setattr(reviewers, "human_confirms", lambda *a: True)
    for days in (0, 91):
        with pytest.raises(ValueError, match="期限"):
            accept(days=days)
    assert accept() == "unchecked"
    now = package_check.time.time()
    monkeypatch.setattr(package_check.time, "time", lambda: now + 31 * 86400)
    assert api.package_verdict("npm", "left", None)["state"] == "reject", "the time is over"
    accept()
    package_check.refuse("npm", "left", None, "again", sec)
    assert api.package_verdict("npm", "left", None)["state"] == "reject", "a new refusal ends the acceptance"


def test_a_person_lets_one_content_through_for_a_time(world, monkeypatch):
    seed("eve", "eve", "security", "1", "correct horse battery")
    monkeypatch.setattr(reviewers, "human_confirms", lambda *a: True)
    world.answer = "suspicious"
    r = package_check.check("npm", "left", "1.0.0")
    with pytest.raises(ValueError, match="--digest"):
        package_check.accept("npm", "left", "1.0.0", "eve", 30)
    assert r["state"] == "review" and package_check.accept("npm", "left", "1.0.0", "eve", 30, r["digest"]) == "pass" == ask(world, "left")
    assert package_check.check("npm", "left", "1.0.0")["state"] == "pass" and api.package_verdict("npm", "left", "1.0.0", "cd" * 32)["state"] == "unchecked"
    reviewers.change_role("eve", "employee", somebody("admin"), lambda _: [])
    assert ask(world, "left") == "review", "who said yes may not say it any more"
    world.answer, world.code = "malicious", "module.exports = 9\n"
    bad = package_check.check("npm", "bad", "1.0.0")
    with pytest.raises(ValueError, match="没有可以由人改变"):
        package_check.accept("npm", "bad", "1.0.0", somebody(), 30, bad["digest"])


def test_an_invented_package(world):
    assert package_check.check("npm", "invented", "1.0.0")["state"] == "reject"


@pytest.mark.parametrize("ref", ["left@1.0.0", "npm:left@latest", "npm:left@^1.0.0", "npm:"])
def test_a_reference_that_is_not_one_version(ref):
    with pytest.raises(ValueError):
        eco, name, version = package_check.reference(ref)
        package_check.check(eco, name, version)

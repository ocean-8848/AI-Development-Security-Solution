"""K03: the answer about one version of a package. Nothing here uses the network or a real model."""
import pytest

from component_trust import api, component_scan, package_check, package_fetch
from inspection_runtime.data_types import Finding, Severity
from security_policies.model_review import JudgeFinding, Judgement, JudgeUnavailable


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
        return version, "ab" * 32, []

    def judge(kind, files):
        W.asked += 1
        if W.down:
            raise JudgeUnavailable("模拟的模型没有回答")
        found = [] if W.answer == "benign" else [JudgeFinding(category="data_exfiltration", file="index.js", quote="module", reason="模拟的结论")]
        return Judgement(verdict=W.answer, summary="模拟", findings=found), "mock"
    monkeypatch.setattr(package_fetch, "fetch", fetch)
    monkeypatch.setattr(component_scan, "judge", judge)
    return W


def test_what_nobody_checked_is_not_a_pass(world):
    r = api.package_verdict("npm", "left", "1.0.0")
    assert r["state"] == "unchecked" and world.downloads == 0


def test_a_result_is_kept_and_the_model_is_asked_once(world):
    assert package_check.check("npm", "left", "1.0.0")["state"] == "pass"
    assert package_check.check("npm", "left", "1.0.0")["state"] == "pass" and api.package_verdict("npm", "left", "1.0.0")["digest"] == "ab" * 32
    assert (world.asked, world.downloads) == (1, 1)
    assert package_check.check("npm", "same-content", "2.0.0")["state"] == "pass" and world.asked == 1, "the same content under another name"
    world.code = "module.exports = 2\n"
    package_check.check("npm", "left", "1.0.1")
    assert world.asked == 2


def test_the_model_can_refuse(world):
    world.answer = "malicious"
    assert package_check.check("npm", "left", "1.0.0")["state"] == "reject" == api.package_verdict("npm", "left", "1.0.0")["state"]


def test_a_model_that_does_not_answer_leaves_no_result(world):
    world.down = True
    assert package_check.check("npm", "left", "1.0.0")["state"] == "review"
    assert api.package_verdict("npm", "left", "1.0.0")["state"] == "unchecked"
    world.down = False
    assert package_check.check("npm", "left", "1.0.0")["state"] == "pass"


def test_without_the_model_it_is_not_a_pass(world):
    assert package_check.check("npm", "left", "1.0.0", "off")["state"] == "review" and world.asked == 0


def test_new_rules_make_a_good_result_old_but_not_a_bad_one(world, monkeypatch):
    package_check.check("npm", "good", "1.0.0")
    world.answer, world.code = "malicious", "module.exports = 3\n"
    package_check.check("npm", "bad", "1.0.0")
    monkeypatch.setattr(package_check, "rules_revision", lambda: "newer")
    assert [api.package_verdict("npm", n, "1.0.0")["state"] for n in ("good", "bad")] == ["unchecked", "reject"]


def test_a_refusal_of_one_version_and_of_all(world):
    package_check.check("npm", "left", "1.0.0")
    package_check.refuse("npm", "left", "1.0.0", "GHSA-xxxx", "sec")
    assert api.package_verdict("npm", "left", "1.0.0")["state"] == "reject" and api.package_verdict("npm", "left", "1.0.1")["state"] == "unchecked"
    package_check.refuse("pypi", "Bad_Name", None, "GHSA-yyyy", "sec")
    assert api.package_verdict("pypi", "bad-name", "9.9")["state"] == "reject" == api.package_verdict("pypi", "bad.name", None)["state"]


def test_a_person_can_take_it_back(world, monkeypatch):
    package_check.refuse("npm", "left", None, "wrong name", "sec")
    with pytest.raises(RuntimeError):
        package_check.accept("npm", "left", None)  # without a terminal
    monkeypatch.setattr(package_check.reviewers, "human_confirms", lambda *a: True)
    assert package_check.accept("npm", "left", None) == "unchecked"
    world.answer = "suspicious"
    assert package_check.check("npm", "left", "1.0.0")["state"] == "review" and package_check.accept("npm", "left", "1.0.0") == "pass"
    world.answer, world.code = "malicious", "module.exports = 9\n"
    package_check.check("npm", "bad", "1.0.0")
    with pytest.raises(ValueError):
        package_check.accept("npm", "bad", "1.0.0")


def test_an_invented_package(world):
    assert package_check.check("npm", "invented", "1.0.0")["state"] == "reject"


@pytest.mark.parametrize("ref", ["left@1.0.0", "npm:left@latest", "npm:left@^1.0.0", "npm:"])
def test_a_reference_that_is_not_one_version(ref):
    with pytest.raises(ValueError):
        eco, name, version = package_check.reference(ref)
        package_check.check(eco, name, version)

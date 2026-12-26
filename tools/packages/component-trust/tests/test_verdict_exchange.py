"""K03: verdicts of one computer on another one. A signed file can refuse something here, and it can never let something in. Nothing here uses the network or a real model."""
import base64
import json
import time

import pytest

from component_trust import api, component_scan, imported_verdicts, package_check, package_fetch, verdict_exchange
from human_approval import reviewers
from inspection_runtime import local_keys
from inspection_runtime.data_types import Verdict
from inspection_runtime.state_store import canonical, sha
from security_policies.model_review import JudgeFinding, Judgement
from tool_testing.commands import start
from tool_testing.people import signed_out, somebody
from tool_testing.places import TOOLS

GOOD, BAD = TOOLS / "samples/benign/changelog", TOOLS / "samples/malicious/env-exfil"
DAY = 86400


@pytest.fixture
def world(monkeypatch, tmp_path):
    """Two computers, each with a state directory of its own, one registry and one model."""
    class W:
        code, answer = "module.exports = 1\n", "benign"

        def on(self, name):
            monkeypatch.setenv("ADSS_HOME", str(tmp_path / name))
            return somebody()

        def package(self, code, answer, name="left", version="1.0.0", llm="on"):
            self.code, self.answer = code, answer
            return package_check.check("npm", name, version, llm)["state"]

        def verdicts(self, name="A"):
            text = verdict_exchange.export(self.on(name))
            return text, verdict_exchange.own_key()
    w = W()

    def fetch(eco, name, version, dest):
        (dest / "index.js").write_text(w.code)
        return version, sha(w.code), []

    def judge(kind, files):
        found = [] if w.answer == "benign" else [JudgeFinding(category="data_exfiltration", file="index.js", quote="module", reason="模拟的结论")]
        return Judgement(verdict=w.answer, summary="模拟", findings=found), "mock"
    monkeypatch.setattr(package_fetch, "fetch", fetch)
    monkeypatch.setattr(component_scan, "judge", judge)
    monkeypatch.setattr(reviewers, "human_confirms", lambda *a: True)
    w.on("A")
    return w


def look(name="left", version="1.0.0", code=""):
    return api.package_verdict("npm", name, version, sha(code) if code else "")


def signed(payload: dict) -> str:
    """A file with a correct signature of this computer, whatever is in it."""
    text = canonical(payload)
    return json.dumps({"format": imported_verdicts.FORMAT, "payload": text, "signature": base64.b64encode(local_keys.signing_key().sign(imported_verdicts.signed_bytes(text))).decode()})


# ---------- what the other computer learns ----------

def test_a_package_refused_on_one_computer_is_refused_on_the_other(world):
    sec = world.on("A")
    assert world.package("bad()\n", "malicious") == "reject"
    package_check.refuse("npm", "Evil", None, "GHSA-x", sec)
    text, key = world.verdicts()
    world.on("B")
    assert look()["state"] == "unchecked"
    imported_verdicts.take(text, key, "安全组")
    for r in (look(), look(code="bad()\n"), look("other-name", "3.0.0", "bad()\n")):
        assert r["state"] == "reject" and "安全组" in r["reasons"][0], "it says whose verdict it is"
    r = look("evil", "9.9.9")
    assert r["state"] == "reject" and "安全组" in r["reasons"][0] and "GHSA-x" in r["reasons"][0]
    assert package_check.check("npm", "evil", "9.9.9")["state"] == "reject"


def test_a_good_verdict_of_somebody_else_is_no_pass_here(world):
    world.package("fine()\n", "benign")
    text, key = world.verdicts()
    world.on("B")
    imported_verdicts.take(text, key, "安全组")
    r = look(code="fine()\n")
    assert r["state"] == "unchecked" and "安全组" in r["reasons"][-1] and "不算通过" in r["reasons"][-1]
    assert world.package("fine()\n", "malicious") == "reject", "the own scan still runs"


def test_a_good_verdict_does_not_lift_a_local_refusal(world):
    world.package("x()\n", "benign")
    text, key = world.verdicts()
    sec = world.on("B")
    world.package("x()\n", "malicious")
    package_check.refuse("npm", "left", "2.0.0", "内部公告", sec)
    imported_verdicts.take(text, key, "安全组")
    assert look(code="x()\n")["state"] == look()["state"] == look(version="2.0.0")["state"] == "reject"


def test_a_review_of_somebody_else_does_not_replace_the_own_scan(world):
    assert world.package("x()\n", "suspicious") == "review"
    text, key = world.verdicts()
    sec = world.on("B")
    assert world.package("x()\n", "benign") == "pass"
    imported_verdicts.take(text, key, "安全组")
    r = look(code="x()\n")
    assert r["state"] == "review" and "安全组" in r["reasons"][0]
    assert package_check.accept("npm", "left", "1.0.0", sec, 5, sha("x()\n")) == "pass", "a person here can answer a question"
    world.on("C")
    imported_verdicts.take(text, key, "安全组")
    assert world.package("x()\n", "malicious") == "reject"


def test_a_skill_refused_on_one_computer_is_refused_on_the_other(world, tmp_path):
    skill = tmp_path / "s"
    skill.mkdir()
    (skill / "SKILL.md").write_text((GOOD / "SKILL.md").read_text("utf-8"), "utf-8")
    world.answer = "malicious"
    assert api.scan_path(skill, "skill").verdict == Verdict.REJECT
    text, key = world.verdicts()
    assert str(tmp_path) not in text, "no path of this computer"
    world.on("B")
    world.answer = "benign"
    assert api.scan_path(skill, "skill").verdict == Verdict.PASS
    imported_verdicts.take(text, key, "安全组")
    r = api.scan_path(skill, "skill")  # from the cache, which was written before
    assert r.verdict == Verdict.REJECT and any("安全组" in f.title for f in r.findings)
    mine, _ = world.verdicts("B")
    assert sha(mine) and "REJECT" not in json.loads(mine)["payload"], "the verdict of somebody else is not signed again as an own one"
    (skill / "SKILL.md").write_text((GOOD / "SKILL.md").read_text("utf-8") + "\nMore.\n", "utf-8")
    assert api.scan_path(skill, "skill").verdict == Verdict.PASS, "other content"


def test_an_imported_package_verdict_does_not_become_an_own_one(world):
    world.package("x()\n", "malicious")
    text, key = world.verdicts()
    sec = world.on("B")
    imported_verdicts.take(text, key, "安全组")
    assert world.package("x()\n", "benign") == "reject"
    assert world.package("x()\n", "benign", "copy") == "reject", "scanned here, because this name is new"
    imported_verdicts.forget("安全组", sec)
    assert look("copy", code="x()\n")["state"] == "pass", "the own scan found nothing"


def test_the_unpacked_content_refused_elsewhere_is_no_pass_in_a_package_check(world, tmp_path):
    """The other computer scanned the folder, so its verdict has the digest of the folder and not of the package file."""
    (tmp_path / "p").mkdir()
    (tmp_path / "p/index.js").write_text("x()\n")
    world.answer = "malicious"
    assert api.scan_path(tmp_path / "p", "package").verdict == Verdict.REJECT
    text, key = world.verdicts()
    world.on("B")
    imported_verdicts.take(text, key, "安全组")
    assert world.package("x()\n", "benign") == "reject"


def test_what_the_file_says(world):
    sec = somebody()
    world.package("x()\n", "malicious")
    package_check.refuse("npm", "evil", "1.0.0", "GHSA-x", sec)
    world.answer = "benign"
    api.scan_path(GOOD, "skill")
    api.scan_path(BAD, "skill", "off")
    world.package("nobody()\n", "benign", "no-model", llm="off")
    payload = json.loads(json.loads(world.verdicts()[0])["payload"])
    by = {(v["kind"], v.get("package", ""), v["verdict"]): v for v in payload["verdicts"]}
    p = by["package", "npm:left", "REJECT"]
    assert p["digest"] == sha("x()\n") and p["model_looked"] is True and p["rules"] == component_scan.revision() and abs(p["at"] - time.time()) < 60 and p["found"] == ["LLM-data_exfiltration"]
    assert by["component", "", "PASS"]["model_looked"] is True and any(v["kind"] == "component" and v["verdict"] == "REJECT" and not v["model_looked"] for v in payload["verdicts"])
    assert by["refusal", "npm:evil", "REJECT"]["reason"] == "GHSA-x" and sec not in canonical(payload["verdicts"])
    assert not any(v.get("package") == "npm:no-model" for v in payload["verdicts"]), "only the model did not look: that is no verdict"


# ---------- which file is refused ----------

def test_a_file_that_is_not_signed_by_the_pinned_key_is_refused(world):
    world.package("x()\n", "malicious")
    text, key = world.verdicts()
    doc = json.loads(text)
    world.on("B")
    other = verdict_exchange.own_key()
    assert other != key
    changed = json.dumps({**doc, "payload": doc["payload"].replace("REJECT", "PASS")})
    for bad, k in ((text, other), (changed, key), (json.dumps({**doc, "signature": ""}), key), (json.dumps({x: y for x, y in doc.items() if x != "signature"}), key),
                   (text[:len(text) // 2], key), ("", key), ("[]", key), (doc["payload"], key), ("[" * 100_000, key), (json.dumps({**doc, "format": "x"}), key)):
        with pytest.raises(ValueError):
            imported_verdicts.take(bad, k, "安全组")
    for k in ("", "zz", key[:-2]):
        with pytest.raises(ValueError, match="公钥"):
            imported_verdicts.take(text, k, "安全组")
    assert look()["state"] == "unchecked" and not imported_verdicts.listing()


def test_a_signature_for_something_else_does_not_count(world):
    """The same key signs the manifests of the registry."""
    text = canonical({"made": time.time(), "verdicts": []})
    doc = {"format": imported_verdicts.FORMAT, "payload": text, "signature": base64.b64encode(local_keys.signing_key().sign(text.encode())).decode()}
    with pytest.raises(ValueError, match="签名"):
        imported_verdicts.take(json.dumps(doc), verdict_exchange.own_key(), "安全组")


def test_an_older_file_is_refused_and_the_same_one_changes_nothing(world):
    world.package("x()\n", "malicious")
    old, key = world.verdicts()
    world.package("y()\n", "malicious", "second")
    new, _ = world.verdicts()
    sec = world.on("B")
    imported_verdicts.take(new, key, "安全组")
    before = imported_verdicts.listing()
    imported_verdicts.take(new, key, "安全组")
    assert imported_verdicts.listing() == before
    with pytest.raises(ValueError, match="更早"):
        imported_verdicts.take(old, key, "安全组")
    imported_verdicts.forget("安全组", sec)
    with pytest.raises(ValueError, match="更早"):  # also after this, the old file does not come back
        imported_verdicts.take(old, key, "安全组")
    imported_verdicts.take(new, key, "安全组")
    assert look("second")["state"] == "reject"


def test_a_file_that_is_too_old_or_from_the_future_is_refused(world, monkeypatch):
    world.package("x()\n", "malicious")
    text, key = world.verdicts()
    world.on("B")
    now = time.time()
    for at in (now + 31 * DAY, now - DAY):
        monkeypatch.setattr(imported_verdicts.time, "time", lambda: at)
        with pytest.raises(ValueError, match="天|将来"):
            imported_verdicts.take(text, key, "安全组")
    assert not imported_verdicts.listing()


@pytest.mark.parametrize("change", [{"kind": "wish"}, {"verdict": "OK"}, {"digest": "x"}, {"digest": 5}, {"at": "now"}, {"at": float("nan")}, {"package": None}, {"found": "x"}, {"model_looked": 1}])
def test_one_wrong_entry_refuses_the_whole_file(world, change):
    good = {"kind": "package", "package": "npm:left", "version": "1.0.0", "digest": sha("x"), "source": "s", "verdict": "REJECT", "model_looked": True, "rules": "r", "at": 1.0, "found": []}
    key = verdict_exchange.own_key()
    for entries in ([good, {**good, **change}], [good, "x"], "x", None):
        with pytest.raises(ValueError):
            imported_verdicts.take(signed({"made": time.time(), "verdicts": entries}), key, "安全组")
    assert not imported_verdicts.listing()
    assert imported_verdicts.take(signed({"made": time.time(), "verdicts": [good]}), key, "安全组")["reject"] == 1


def test_a_newer_file_does_not_soften_what_an_older_one_refused(world):
    """The other computer lost its state, or looked again: only a person here takes the refusal back."""
    entry = {"kind": "package", "package": "npm:left", "version": "1.0.0", "digest": sha("x()\n"), "source": "s", "verdict": "REJECT", "model_looked": True, "rules": "r", "at": 1.0, "found": []}
    sec, key, now = somebody(), verdict_exchange.own_key(), time.time()
    imported_verdicts.take(signed({"made": now - 30, "verdicts": [entry]}), key, "安全组")
    assert imported_verdicts.take(signed({"made": now - 20, "verdicts": []}), key, "安全组")["kept"] == 1
    last = signed({"made": now - 10, "verdicts": [{**entry, "verdict": "PASS"}]})
    assert imported_verdicts.take(last, key, "安全组")["kept"] == 1
    assert look()["state"] == "reject"
    imported_verdicts.forget("安全组", sec)
    imported_verdicts.take(last, key, "安全组")
    assert look()["state"] == "unchecked"


def test_a_step_that_loosens_or_signs_asks_a_person(world, monkeypatch):
    world.package("x()\n", "malicious")
    text, key = world.verdicts()
    imported_verdicts.take(text, key, "安全组")
    signed_out(monkeypatch)
    with pytest.raises(reviewers.PeopleError):
        imported_verdicts.forget("安全组", "some-security")
    with pytest.raises(reviewers.PeopleError):
        verdict_exchange.export("some-security")
    imported_verdicts.take(text, key, "安全组")  # nobody is needed for what only makes it stricter
    somebody()
    reviewers.sign_in("some-security", "correct horse battery")
    monkeypatch.setattr(reviewers, "human_confirms", lambda *a: False)
    with pytest.raises(RuntimeError):
        imported_verdicts.forget("安全组", "some-security")
    assert imported_verdicts.listing()


def test_the_commands(world, monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(reviewers, "login", reviewers.get)
    world.package("x()\n", "malicious")
    capsys.readouterr()
    assert start("component-trust", "verdicts", "export", "--by", "some-security") == 0
    f = tmp_path / "v.json"
    f.write_text(capsys.readouterr().out, "utf-8")
    assert start("component-trust", "verdicts", "public-key") == 0
    key = capsys.readouterr().out.strip()
    world.on("B")
    assert start("component-trust", "verdicts", "import", f, "--public-key", "00" * 32, "--from", "安全组") == 3
    assert start("component-trust", "verdicts", "import", f, "--public-key", key, "--from", "安全组") == 0
    assert start("component-trust", "package", "lookup", "npm:left@1.0.0") == 2 and "安全组" in capsys.readouterr().out
    assert start("component-trust", "verdicts", "list") == 0 and "npm:left@1.0.0" in capsys.readouterr().out
    assert start("component-trust", "verdicts", "forget", "安全组", "--by", "some-security") == 0
    assert start("component-trust", "package", "lookup", "npm:left@1.0.0") == 1

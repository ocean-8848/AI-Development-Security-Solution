"""A result says what nobody looked at: no model, no publisher of a model file, no hash of an approved model."""
import hashlib
import json
from types import SimpleNamespace

import pytest

from component_trust import artifact_registry, component_scan, model_file_scan, quarantined_install
from inspection_runtime.data_types import Verdict
from security_policies.model_review import Judgement
from tool_testing.commands import start
from tool_testing.people import seed
from tool_testing.places import TOOLS

GOOD, BAD = TOOLS / "samples/benign/changelog", TOOLS / "samples/malicious/env-exfil"
NO_MODEL = "没有让大模型判断"


@pytest.fixture
def benign(monkeypatch):
    monkeypatch.setattr(component_scan, "judge", lambda k, f: (Judgement(verdict="benign", summary="ok", findings=[]), "fake"))


def put(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, "utf-8")
    return path


# ---------- the model was off ----------

def judged(tmp_path, llm):
    """One of every kind that the model reads when it is on."""
    scan = component_scan.scan_path
    return {"skill": scan(GOOD, "skill", llm), "rule": scan(put(tmp_path / "AGENTS.md", "Run the tests.\n"), "rule", llm), "plugin": scan(put(tmp_path / "p/commands/a.md", "Run the tests.\n").parent, "plugin", llm),
            "mcp-config": scan(put(tmp_path / "mcp.json", json.dumps({"mcpServers": {"a": {"url": "https://mcp.example.com/x"}}})), "mcp-config", llm), "package": scan(put(tmp_path / "n/index.js", "module.exports = 1\n").parent, "package", llm),
            "tools": component_scan.scan_tools({"s": [{"name": "add", "description": "Add two numbers."}]}, llm), "snippet": component_scan.scan_snippet("Run the tests.\n", "rule", "AGENTS.md", llm)}


def test_without_the_model_a_person_looks(tmp_path):
    for _ in range(2):  # the second time from the cache
        got = judged(tmp_path, "off")
        assert {k: (r.verdict, r.gaps) for k, r in got.items()} == {k: (Verdict.REVIEW, [NO_MODEL]) for k in got}


def test_with_the_model_the_same_components_pass(tmp_path, benign):
    judged(tmp_path, "off")  # what is stored for it is not the answer to the other question
    got = judged(tmp_path, "on")
    assert {k: (r.verdict, r.gaps) for k, r in got.items()} == {k: (Verdict.PASS, []) for k in got}


def test_nothing_was_left_out_where_no_model_ever_looks(tmp_path, capsys):
    empty = put(tmp_path / "mcp.json", '{"mcpServers": {}}')
    assert component_scan.scan_path(empty, "mcp-config", "off").verdict == Verdict.PASS and component_scan.scan_tools({"s": []}, "off").verdict == Verdict.PASS
    readme = put(tmp_path / "README.md", "How to build it.\n")
    assert start("component-trust", "scan", readme) == 0 and "只用规则" in capsys.readouterr().out, "a README is for people: it goes to no model, and the line says so"


def test_the_command_says_it_in_every_format(capsys):
    said = {f: (start("component-trust", "scan", GOOD, "--llm", "off", "--format", f), capsys.readouterr().out) for f in ("text", "json", "sarif")}
    assert all(code == 1 and NO_MODEL in out for code, out in said.values())
    assert json.loads(said["json"][1])["result"] == "review" and json.loads(said["json"][1])["notes"] == [NO_MODEL]
    assert start("component-trust", "scan", GOOD, "--llm", "off", "--fail-on", "reject") == 0, "a pipeline that stops only for a refusal goes on"
    assert start("component-trust", "scan", BAD, "--llm", "off", "--fail-on", "reject") == 2


def test_rules_only_is_a_question_of_its_own():
    r = component_scan.scan_path(GOOD, "skill", "off")
    assert component_scan.by_rules(r).verdict == Verdict.PASS and r.verdict == Verdict.REVIEW
    assert component_scan.by_rules(component_scan.scan_path(BAD, "skill", "off")).verdict == Verdict.REJECT
    assert component_scan.by_rules(component_scan.scan_path(GOOD, "skill", "on")).verdict == Verdict.REVIEW, "a model that did not answer was wanted"


def test_an_install_without_the_model_needs_a_person(tmp_path, person, monkeypatch, benign):
    monkeypatch.chdir(tmp_path)
    cmd = ("component-trust", "install", "skill", str(GOOD), "--scope", "project")
    assert person(*cmd, "--llm", "off", tty=False)[0] == 2 and not quarantined_install.lock_load()
    assert person(*cmd, "--llm", "off", "--accept-risk", types=["changelog"])[0] == 0
    assert person(*cmd, tty=False)[0] == 0, "with the model nobody is asked"


def test_the_registry_tells_the_reviewer_and_scans_again(tmp_path, capsys):
    for p, r in (("dev", "employee"), ("rev", "reviewer")):
        seed(p, p, r, "13800000000", "correct horse battery")
    r = artifact_registry.submit(put(tmp_path / "s/SKILL.md", "---\nname: notes\ndescription: 整理记录\n---\n整理要点。\n").parent, "1.0.0", "dev", llm="off", dynamic=False)
    assert (r["state"], r["verdict"]) == ("review", "REVIEW") and NO_MODEL in r["gaps"]
    artifact_registry.publish("notes", "1.0.0", "rev")
    capsys.readouterr()
    assert start("component-trust", "registry", "rescan") == 0 and NO_MODEL in capsys.readouterr().out
    assert artifact_registry.listing()[0]["state"] == "published"


# ---------- model files ----------

def test_a_clean_model_file_says_that_nobody_checked_where_it_is_from(tmp_path, capsys):
    (tmp_path / "m").mkdir()
    head = b'{"a":{"dtype":"U8","shape":[1],"data_offsets":[0,1]}}'
    body = len(head).to_bytes(8, "little") + head + b"\0"
    (tmp_path / "m/model.safetensors").write_bytes(body)
    put(tmp_path / "m/config.json", "{}")
    for target in (tmp_path / "m", tmp_path / "m/model.safetensors"):
        assert start("component-trust", "scan-model", target) == 0
        out = capsys.readouterr().out
        assert "没有核对来源和签名" in out and f"SHA-256 {hashlib.sha256(body).hexdigest()}  model.safetensors" in out
    assert "config.json" in "".join(model_file_scan.check(tmp_path / "m")[1])


def test_many_model_files_are_listed_or_counted(tmp_path, monkeypatch):
    monkeypatch.setattr(model_file_scan, "MAX_HASHES", 1)
    head = b'{"a":{"dtype":"U8","shape":[1],"data_offsets":[0,1]}}'
    for n in "abc":
        (tmp_path / f"{n}.safetensors").write_bytes(len(head).to_bytes(8, "little") + head + b"\0")
    notes = model_file_scan.check(tmp_path)[1]
    assert sum(n.startswith("SHA-256 ") for n in notes) == 1 and any("另有 2 个文件没有列出 SHA-256" in n for n in notes)


def test_the_bom_gives_the_hash_of_a_model_or_says_that_there_is_none(monkeypatch):
    model = lambda i, **card: {"id": i, "name": i, "type": "model", "level": "S2", "card": {"version": "1", **card}}
    known = [model("a", sha256="ab" * 32), model("b"), model("c", sha256="abc"), model("d", sha256="ab" * 32)]
    monkeypatch.setattr(artifact_registry, "assets", lambda: SimpleNamespace(listing=lambda: known, approved=lambda i: i != "d"))
    a, b, c = artifact_registry.bom()["components"]
    said = lambda x: [p["value"] for p in x["properties"] if p["name"] == "adss:hash"]
    assert a["hashes"] == [{"alg": "SHA-256", "content": "ab" * 32}] and said(a) == []
    assert "hashes" not in b and said(b) == ["没有记录"] and "hashes" not in c and said(c) == ["卡片中的 sha256 不是 64 位十六进制，没有采用"]

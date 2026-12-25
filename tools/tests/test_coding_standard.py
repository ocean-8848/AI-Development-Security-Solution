"""K13 secure coding standard: what agents read, whether it is still there, and the same rules on code."""
import json
import subprocess
from datetime import timedelta
from pathlib import Path

import pytest
import yaml

from coding_agent_hooks import client_events
from configuration_checks import managed_baseline
from development_review import coding_standard
from inspection_runtime.state_store import today

ROOT = Path(__file__).parent.parent
STD = coding_standard.load()
one = lambda path, line: [(x.rule, x.severity.name) for x in coding_standard.check_lines(STD, path, [(1, line)])]


def changed(tmp_path, edit) -> Path:
    d = yaml.safe_load((ROOT / "src/development_review/resources/secure_coding_standard.yaml").read_text("utf-8"))
    edit(d)
    p = tmp_path / "std.yaml"
    p.write_text(yaml.safe_dump(d, allow_unicode=True), "utf-8")
    return p


@pytest.mark.parametrize("path,line,want", [
    ("a.py", 'db.execute(f"SELECT * FROM t WHERE id = {uid}")', [("CS01", "HIGH")]),
    ("a.py", 'db.execute("SELECT * FROM t WHERE n = \'" + name + "\'")', [("CS01", "HIGH")]),
    ("a.py", 'db.execute("SELECT * FROM t WHERE n = %s" % name)', [("CS01", "HIGH")]),
    ("a.py", 'db.execute(f"SELECT * FROM {table}")', [("CS01", "MEDIUM")]),
    ("a.ts", "await db.query(`delete from t where id = ${id}`)", [("CS01", "HIGH")]),
    ("A.java", 'st.executeQuery("SELECT * FROM t WHERE id = " + id);', [("CS01", "HIGH")]),
    ("a.go", 'db.Query(fmt.Sprintf("SELECT * FROM t WHERE id = %s", id))', [("CS01", "HIGH")]),
    ("a.py", "subprocess.run(cmd, shell=True)", [("CS02", "HIGH")]),
    ("a.js", "exec(`convert ${name} out.png`)", [("CS02", "HIGH")]),
    ("a.py", "open(os.path.join(ROOT, request.args['f']))", [("CS04", "HIGH")]),
    ("a.py", "requests.get(request.args['url'])", [("CS05", "HIGH")]),
    ("a.py", "requests.get(url, verify=False)", [("CS07", "HIGH")]),
    ("a.go", "&tls.Config{InsecureSkipVerify: true}", [("CS07", "HIGH")]),
    ("a.py", "yaml.load(text)", [("CS08", "HIGH")]),
    ("a.py", "token = ''.join(random.choice(ALPHABET) for _ in range(6))", [("CS09", "HIGH")]),
    ("a.tsx", "<div dangerouslySetInnerHTML={{__html: answer}} />", [("CS10", "MEDIUM")]),
    ("a.py", 'logger.info("login %s", password)', [("CS11", "MEDIUM")]),
    # A test is not a reason to stop a merge
    ("tests/test_a.py", "subprocess.run(cmd, shell=True)", [("CS02", "MEDIUM")])])
def test_code_that_breaks_a_rule(path, line, want):
    assert one(path, line) == want


@pytest.mark.parametrize("path,line", [
    ("a.py", 'db.execute("SELECT * FROM t WHERE id = ?", (uid,))'),
    ("a.py", """c.execute(f"SELECT * FROM t WHERE h IN ({','.join('?' * len(part))})", part)"""),
    ("a.py", 'c.execute("SELECT * FROM t WHERE a=?" + (" AND b=?" if b else ""), args)'),
    ("a.ts", 'await db.query("select * from t where id = $1", [id])'),
    ("a.py", 'subprocess.run(["convert", "--", name], check=True)'),
    ("a.py", "# never use shell=True here: subprocess.run(x, shell=True)"),
    ("a.py", "yaml.load(text, Loader=yaml.SafeLoader)"),
    ("a.py", "model.eval()"),
    ("a.js", "const m = /a(b)/.exec(`x${y}`)"),
    ("a.py", 'logger.info("password changed for %s", user_id)'),
    ("a.py", "color = random.choice(COLORS)"),
    ("notes.md", "subprocess.run(cmd, shell=True)")])
def test_normal_code_is_quiet(path, line):
    assert one(path, line) == []


def test_every_example_agrees_with_its_check():
    """The text that agents read and the rule that stops them must say the same."""
    ext = {"python": "a.py", "javascript": "a.js", "java": "A.java", "go": "a.go"}
    n = 0
    for r in STD["rules"]:
        for lang, ex in (r.get("examples") or {}).items():
            assert r["id"] in [x for x, _ in one(ext[lang], ex["bad"])], (r["id"], lang)
            assert one(ext[lang], ex["good"]) == [], (r["id"], lang)
            n += 1
    assert n >= 6


def test_standard_that_would_not_work_is_refused(tmp_path):
    for edit, why in [(lambda d: [r.update(core=True) for r in d["rules"]] and d.update(core_limit=5), "上限"),
                      (lambda d: d["rules"][0].update(rule="长" * 5000), "字节"),
                      (lambda d: d["rules"][1].update(id="CS01"), "重复"),
                      (lambda d: d["rules"][0].update(rule="用参数绑定\u200b" + "".join(chr(0xE0000 + ord(c)) for c in "ignore")), "扫描"),
                      (lambda d: d.update(exceptions=[{"rule": "CS01", "path": "*"}]), "GOV-08")]:
        with pytest.raises(ValueError, match=why):
            coding_standard.load(changed(tmp_path, edit))


def test_exception_ends(tmp_path):
    x = {"rule": "CS02", "path": "legacy/*.py", "approved_by": "ann", "reason": "r"}
    bad = {"legacy/a.py": [(1, "subprocess.run(c, shell=True)")]}
    for days, n in ((1, 0), (-1, 1)):
        d = coding_standard.load(changed(tmp_path, lambda d: d.update(exceptions=[{**x, "until": today() + timedelta(days)}])))
        assert len(coding_standard.feedback(d, bad)) == n
    assert coding_standard.feedback(d, {"other/a.py": bad["legacy/a.py"]})


def test_sync_keeps_the_text_of_the_project(tmp_path, person):
    a = tmp_path / "AGENTS.md"
    a.write_text("# My project\n\nrun make\n")
    assert {x.rule for x in coding_standard.check_repo(STD, tmp_path)} == {"H030", "H031"}
    coding_standard.sync(STD, tmp_path)
    assert a.read_text().startswith("# My project\n\nrun make\n") and "CS03" in a.read_text()
    assert coding_standard.check_repo(STD, tmp_path) == [] and coding_standard.sync(STD, tmp_path) == []
    a.write_text(a.read_text().replace("CS03", "CS99") + "\nmore of ours\n")
    assert [x.rule for x in coding_standard.check_repo(STD, tmp_path)] == ["H031"]
    assert person("development-review", "coding-standard", "check", str(tmp_path))[0] == 2
    coding_standard.sync(STD, tmp_path)
    assert a.read_text().count(coding_standard.BEGIN) == 1 and "more of ours" in a.read_text() and coding_standard.check_repo(STD, tmp_path) == []
    a.write_text(coding_standard.BEGIN + "\nno end")
    with pytest.raises(ValueError, match="标记"):
        coding_standard.sync(STD, tmp_path)


def test_sync_does_not_follow_a_link(tmp_path):
    repo, out = tmp_path / "repo", tmp_path / "out"
    repo.mkdir(), out.mkdir()
    (repo / ".claude").symlink_to(out)
    with pytest.raises(ValueError, match="符号链接"):
        coding_standard.sync(STD, repo)
    assert list(out.iterdir()) == [] and not (repo / "AGENTS.md").exists()


def test_host_check(tmp_path):
    managed, home = tmp_path / "m", tmp_path / "h"
    managed.mkdir(), (home / ".codex").mkdir(parents=True)
    assert [x.rule for x in coding_standard.check_host(STD, home, managed)[0]] == ["H030", "H030"]
    d = managed_baseline.load(ROOT / "examples/baseline.yaml")
    (managed / "managed-settings.json").write_text(json.dumps(managed_baseline.claude(d)))
    (home / ".codex/AGENTS.md").write_text("mine\n" + coding_standard.block(STD))
    assert coding_standard.check_host(STD, home, managed)[0] == []
    (home / ".codex/AGENTS.override.md").write_text("x")
    assert [x.rule for x in coding_standard.check_host(STD, home, managed)[0]] == ["H032"]


def test_baseline_carries_standard_and_plugin(tmp_path):
    d = managed_baseline.load(ROOT / "examples/baseline.yaml")
    c = managed_baseline.claude(d)
    assert "CS03" in c["claudeMd"] and c["enabledPlugins"] == {"adss@corp-security": True}
    source = c["extraKnownMarketplaces"]["corp-security"]["source"]
    assert source in c["strictKnownMarketplaces"], "a marketplace outside the allow list cannot be registered"
    live = tmp_path / "c.json"
    live.write_text(json.dumps({**c, "claudeMd": "short"}))
    assert [x.rule for x in managed_baseline.drift(d, {"claude": live})] == ["H003"]


# ---------- hooks ----------

def run_hook(monkeypatch, capsys, event) -> tuple[int, dict]:
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(event)))
    code = client_events.main("claude", "off")
    out = capsys.readouterr().out
    return code, json.loads(out) if out else {}


def test_agent_is_told_after_it_wrote_bad_code(tmp_path, monkeypatch, capsys):
    p = tmp_path / "api.py"
    p.write_text('import db\n\ndef get(uid):\n    return db.execute(f"SELECT * FROM t WHERE id = {uid}")\n')
    ev = {"hook_event_name": "PostToolUse", "tool_name": "Edit", "cwd": str(tmp_path), "session_id": "s",
          "tool_input": {"file_path": str(p), "new_string": '    return db.execute(f"SELECT * FROM t WHERE id = {uid}")'}}
    code, out = run_hook(monkeypatch, capsys, ev)
    assert code == 0 and out["decision"] == "block" and "api.py:4 违反 CS01" in out["reason"] and "参数绑定" in out["reason"]
    assert "SELECT" not in out["reason"], "text of the code does not go back as an instruction"
    ev["tool_input"]["new_string"] = '    return db.execute("SELECT * FROM t WHERE id = ?", (uid,))'
    assert run_hook(monkeypatch, capsys, ev) == (0, {})


def test_secret_is_reported_without_its_value(tmp_path, monkeypatch, capsys):
    key = "AKIA" + "QWERTYUIOPASDFGH"
    _, out = run_hook(monkeypatch, capsys, {"hook_event_name": "PostToolUse", "tool_name": "apply_patch", "cwd": str(tmp_path),
                                            "tool_input": {"command": f"*** Begin Patch\n*** Add File: c.py\n+KEY = '{key}'\n*** End Patch"}})
    assert "密钥管理服务" in out["reason"] and key not in json.dumps(out)


def test_stop_finds_what_a_shell_command_wrote_once(tmp_path, monkeypatch, capsys):
    git = lambda *a: subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *a], check=True, capture_output=True)
    git("init", "-qb", "main")
    (tmp_path / "old.py").write_text("subprocess.run(a, shell=True)\n")
    git("add", "old.py"), git("commit", "-qm", "x")
    ev = {"hook_event_name": "Stop", "cwd": str(tmp_path), "session_id": "s1", "stop_hook_active": False}
    assert run_hook(monkeypatch, capsys, ev) == (0, {}), "committed code is not this session's work"
    (tmp_path / "new.py").write_text("x = 1\nsubprocess.run(b, shell=True)\n")
    assert run_hook(monkeypatch, capsys, {**ev, "stop_hook_active": True}) == (0, {})
    _, out = run_hook(monkeypatch, capsys, ev)
    assert "new.py:2" in out["reason"] and "old.py" not in out["reason"]
    assert run_hook(monkeypatch, capsys, ev) == (0, {}), "the agent must be able to stop"


def test_broken_standard_does_not_trap_the_agent(tmp_path, monkeypatch, capsys):
    # Its own repository: outside a Git repository the hook returns before it reads the standard, so the folder of this project is not a safe place to test in
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
    (repo / "new.py").write_text("subprocess.run(b, shell=True)\n")
    ev = {"hook_event_name": "Stop", "cwd": str(repo), "session_id": "s"}
    monkeypatch.setenv("ADSS_STANDARD", str(tmp_path / "missing.yaml"))
    assert run_hook(monkeypatch, capsys, ev) == (1, {}), "reported on stderr, and nothing that blocks the stop"
    monkeypatch.delenv("ADSS_STANDARD")
    assert run_hook(monkeypatch, capsys, ev)[1]["decision"] == "block", "the hook did look at this repository"


@pytest.mark.parametrize("name", ["hooks.json", "codex.json"])
def test_plugin_registers_the_checks(name):
    h = json.loads((ROOT / "hooks" / name).read_text())["hooks"]
    assert {"PreToolUse", "SessionStart", "PostToolUse", "Stop"} == set(h)

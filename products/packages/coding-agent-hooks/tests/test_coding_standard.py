"""K13 secure coding standard: what agents read, whether it is still there, and the same rules on code."""
import json
import subprocess

from coding_agent_hooks import client_events


def run_hook(monkeypatch, capsys, event) -> tuple[int, dict]:
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(event)))
    code = client_events.main("claude", "off")
    out = capsys.readouterr().out
    return code, json.loads(out) if out else {}


# ---------- hooks ----------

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

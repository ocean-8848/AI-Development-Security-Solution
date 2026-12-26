"""The collector: what it finds in a made-up home directory, what it never sends, and that it runs alone as one file."""
import json
import os
import plistlib
import subprocess
import sys

import pytest

from endpoint_inventory import collector_package, endpoint_collector
from inspection_runtime.tree_fingerprint import tree_digest

KEY = "sk-ant-" + "a1B2" * 10


def put(path, data=""):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data))
    return path


@pytest.fixture
def person(tmp_path):
    h, p = tmp_path / "home/zhangsan", tmp_path / "work/secret-merger"
    plug = h / ".claude/plugins/cache/corp/formatter/1.2.0"
    put(plug / "skills/tidy/SKILL.md", "tidy")
    put(plug / ".mcp.json", {"mcpServers": {"fmt": {"command": "npx", "args": ["fmt-mcp@2.0.0"]}}})
    put(h / ".claude/plugins/installed_plugins.json", {"version": 2, "plugins": {"formatter@corp": [
        {"scope": "user", "installPath": str(plug), "version": "1.2.0", "installedAt": "2026-12-01T08:00:00.000Z"}]}})
    put(h / ".claude/plugins/known_marketplaces.json", {"corp": {"source": {"source": "github", "repo": "corp/plugins"}}})
    put(h / ".claude/skills/report/SKILL.md", "report")
    put(h / ".claude/skills/report/run.py", "print(1)")
    put(h / ".claude.json", {"projects": {str(p): {"mcpServers": {"docs": {"url": "https://mcp.example.com/x?token=abc", "headers": {"Authorization": "Bearer PrivateHeader"}}}}},
                             "mcpServers": {"mail": {"command": "npx", "args": ["-y", "postmark-mcp"], "env": {"TOKEN": "PrivateValue"}}}})
    put(h / ".claude/settings.json", {"env": {"ANTHROPIC_BASE_URL": "https://relay.example.net/v1", "ANTHROPIC_API_KEY": KEY}})
    put(p / ".mcp.json", {"mcpServers": {"db": {"command": "/opt/db", "args": ["--password=PrivateArg"]}}})
    put(h / ".cursor/mcp.json", {"mcpServers": {"m": {"command": "uvx", "args": ["Some_Tool==1.4.0"]}}})
    put(h / ".codex/config.toml", '[mcp_servers.g]\ncommand = "npx"\nargs = ["@scope/tool@3.1.0"]\n')
    put(h / ".codex/AGENTS.md", "mine\n<!-- adss:code-standard begin -->\n# 公司安全编码规范（2026.12，安全团队）\n<!-- adss:code-standard end -->\n")
    put(h / ".config/opencode/opencode.json", {"plugins": ["oc-plugin@0.2.0"], "mcp": {"servers": {"x": {"type": "local", "command": ["bunx", "oc-mcp@1.0.0"]}}}})
    put(h / ".vscode/extensions/pub.ext-0.9.1/package.json", {"publisher": "Pub", "name": "ext", "version": "0.9.1"})
    put(h / ".npm/_npx/ab12/package.json", {"dependencies": {"postmark-mcp": "^1.0.0"}})
    put(h / ".npm/_npx/ab12/node_modules/postmark-mcp/package.json", {"name": "postmark-mcp", "version": "1.0.16"})
    put(h / ".npm/_npx/ab12/node_modules/ms/package.json", {"name": "ms", "version": "2.0.0"})
    put(h / ".zshrc", f"export OPENAI_BASE_URL=https://gw.corp.example/v1\nexport OPENAI_API_KEY={'sk-' + 'c3' * 20}\n")
    return h


def collect(h):
    return endpoint_collector.collect_home(h, h / "no-managed", {})


def found(r):
    return {(x["kind"], x["name"], x["version"]) for x in r["items"] if x["kind"] != "skill" and not (x["kind"] == "mcp" and x["digest"])}


def test_everything_that_is_installed(person):
    r = collect(person)
    assert found(r) - {("client", x["name"], "unknown") for x in r["items"]} == {
        ("plugin", "corp/formatter", "1.2.0"), ("mcp", "npm:fmt-mcp", "2.0.0"), ("mcp", "npm:postmark-mcp", "unpinned"), ("mcp", "pypi:some-tool", "1.4.0"), ("mcp", "npm:@scope/tool", "3.1.0"),
        ("mcp", "npm:oc-mcp", "1.0.0"), ("plugin", "npm:oc-plugin", "0.2.0"), ("extension", "pub.ext", "0.9.1"), ("package", "npm:postmark-mcp", "1.0.16"),
        ("endpoint", "relay.example.net", "https-443"), ("endpoint", "gw.corp.example", "https-443"), ("key", "ANTHROPIC_API_KEY", "unknown"), ("key", "OPENAI_API_KEY", "unknown")}
    plugin = next(x for x in r["items"] if x["kind"] == "plugin" and x["client"] == "Claude Code")
    assert (plugin["installed"], plugin["installed_basis"], plugin["source"]) == ("2026-12-01T08:00:00.000Z", "record", "corp/plugins") and plugin["digest"]
    skill = next(x for x in r["items"] if x["name"] == "report")
    assert skill["digest"] == tree_digest(person / ".claude/skills/report") and skill["installed_basis"] == "file" and skill["place"] == "~/.claude/skills/report"
    at = {x["client"]: (x["state"], x["version"]) for x in r["standard"]["places"]}
    assert at == {"claude": ("missing", ""), "hook": ("missing", ""), "codex": ("changed", "2026.12")} and (r["standard"]["origin"], r["standard"]["version"]) == ("example", "")


def test_a_profile_replaces_the_managed_file(person, tmp_path, monkeypatch):
    """Claude Code does not read managed-settings.json when there is a configuration profile, so a standard that is only in the file does not count."""
    folder, profile = tmp_path / "ClaudeCode", tmp_path / "p.plist"
    put(folder / "managed-settings.json", {"claudeMd": "# 公司安全编码规范（1，安全团队）"})
    monkeypatch.setattr(endpoint_collector.client_settings, "MANAGED_FOLDER", str(folder))
    monkeypatch.setattr(endpoint_collector.client_settings, "PROFILE", str(profile))
    claude = lambda: endpoint_collector.collect_home(person, folder, {})["standard"]["places"][0]
    assert claude()["version"] == "1"
    profile.write_bytes(plistlib.dumps({"permissions": {}}))
    assert claude()["state"] == "missing"
    profile.write_bytes(plistlib.dumps({"claudeMd": "# 公司安全编码规范（2，安全团队）"}))
    assert claude()["version"] == "2"
    profile.write_text("broken")
    assert claude()["state"] == "unreadable"


def test_what_it_never_sends(person):
    text = json.dumps(collect(person), ensure_ascii=False)
    for secret in (KEY, "PrivateHeader", "PrivateValue", "PrivateArg", "token=abc", "secret-merger", "zhangsan", str(person)):
        assert secret not in text


def test_a_place_that_cannot_be_read_is_not_empty(person):
    put(person / ".cursor/mcp.json", "{ broken")
    r = collect(person)
    assert r["sources"]["Cursor:~/.cursor/mcp.json"] == {"state": "failed", "reason": "invalid-format"}
    assert r["sources"]["Gemini CLI:~/.gemini/settings.json"]["state"] == "absent" and r["sources"]["Claude Code:plugins"]["state"] == "read"
    assert [x for x in r["items"] if x["name"] == "npm:@scope/tool"], "the others are still there"


def test_a_pipe_and_a_large_directory_do_not_stop_it(person, monkeypatch):
    os.mkfifo(person / ".claude/skills/report/pipe")
    (person / ".claude/skills/all").symlink_to(person)
    monkeypatch.setattr(endpoint_collector, "MAX_FILES", 5)
    put(person / "SKILL.md", "x")
    by = {x["name"]: x for x in collect(person)["items"] if x["kind"] == "skill"}
    assert by["all"]["problem"] == "too-large" and by["report"]["digest"]


def test_one_file_runs_alone_and_is_the_same_every_time(person, tmp_path):
    a, b = tmp_path / "a.pyz", tmp_path / "b.pyz"
    assert collector_package.build(a) == collector_package.build(b) and a.stat().st_size < 60_000
    before = {p: p.stat().st_mtime_ns for p in person.rglob("*")}
    r = subprocess.run([sys.executable, "-I", "-S", str(a), "--print", "--home", str(person)], capture_output=True, text=True, cwd=tmp_path, env={})
    assert r.returncode == 0, r.stderr
    d = json.loads(r.stdout)
    assert d["device"] == "local" and found(d["accounts"][0]) == found(endpoint_collector.collect_home(person, person / "no", None))
    assert before == {p: p.stat().st_mtime_ns for p in person.rglob("*")}, "it changes nothing"


def test_it_sends_only_over_https():
    with pytest.raises(ValueError, match="https"):
        endpoint_collector.usable("http://inventory.corp.example")
    assert endpoint_collector.usable("http://127.0.0.1:9/") == "http://127.0.0.1:9"

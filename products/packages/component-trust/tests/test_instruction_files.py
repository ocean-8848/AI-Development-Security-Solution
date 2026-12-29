"""One list of the files that an agent reads by itself. The scanner (K03), the hook and the change gate (K23) all use it."""
import json

from component_trust import component_scan
from tool_testing.commands import start


def put(root, path, text="ok\n"):
    p = root / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, "utf-8")


def run(monkeypatch, capsys, *argv):
    return start("component-trust", "scan", *argv, "--llm", "off"), capsys.readouterr().out


def test_the_scan_lists_what_it_read_and_what_it_left_out(tmp_path, monkeypatch, capsys):
    for p in ("AGENTS.md", ".cursor/rules/a.mdc", "README.md", "samples/CLAUDE.md", "node_modules/x/README.md"):
        put(tmp_path, p)
    code, out = run(monkeypatch, capsys, tmp_path)
    assert code == 1 and "没有让大模型判断" in out and "规则文件 2 个：.cursor/rules/a.mdc、AGENTS.md" in out and "说明文件 1 个：README.md" in out and "没有检查的目录：node_modules、samples" in out
    data = json.loads(run(monkeypatch, capsys, tmp_path, "--format", "json")[1])
    cover = [r for r in data["reports"] if r["kind"] == "instruction-files"]
    assert len(cover) == 1 and cover[0]["covered"] == [".cursor/rules/a.mdc", "AGENTS.md", "README.md"]
    run_ = json.loads(run(monkeypatch, capsys, tmp_path, "--format", "sarif")[1])["runs"][0]
    assert run_["properties"]["instructionFiles"] == [".cursor/rules/a.mdc", "AGENTS.md", "README.md"] and len(run_["properties"]["notChecked"]) == 2, "two files with rules, and not the README"


def test_nothing_found_is_not_a_pass(tmp_path, monkeypatch, capsys):
    put(tmp_path, "src/app.py"), put(tmp_path, "samples/CLAUDE.md")
    code, out = run(monkeypatch, capsys, tmp_path)
    assert code == 1 and "没有发现指令文件" in out and "REVIEW" in out
    assert json.loads(run(monkeypatch, capsys, tmp_path, "--format", "sarif")[1])["runs"][0]["results"][0]["ruleId"] == "I001"
    code, out = run(monkeypatch, capsys, tmp_path, "--no-instruction-files")  # somebody confirmed that the repository has none
    assert code == 0 and "没有发现指令文件" in out


def test_a_checkout_below_an_agent_directory_is_not_a_component(tmp_path):
    repo = tmp_path / ".claude/worktrees/x"
    put(repo, "src/app.py"), put(repo, "docs/guide.md")
    assert component_scan.discover(repo) == []

"""K13 which entry points of the coding agents read the managed policy of the computer. The table says only what the documentation of the vendor says."""
from datetime import date

import pytest
import yaml

from configuration_checks.workstation import policy_entry_points
from tool_testing.commands import start
from tool_testing.places import TOOLS

BASELINE = TOOLS / "examples/baseline.yaml"


def test_every_row_has_an_official_page_and_a_day():
    rows = policy_entry_points.table()
    assert {r["client"] for r in rows} == {"Claude Code", "Codex"} and {r["reads"] for r in rows} == {"yes", "no", "unstated"}
    for r in rows:
        assert r["source"].startswith(("https://code.claude.com/docs/", "https://learn.chatgpt.com/docs/")) and date.fromisoformat(str(r["read_on"])) <= date.today()


def test_the_notes_name_the_ones_that_do_not_read_it_and_no_other():
    notes = "\n".join(policy_entry_points.notes())
    for r in policy_entry_points.table():
        assert (r["entry"] in notes) == (r["reads"] != "yes"), r["entry"]
        assert r["reads"] == "yes" or r["source"] in notes and r["instead"] in notes
    for name in ("完整虚拟机", "远程 Cowork", "Claude Tag", "云端会话"):
        assert name in notes
    assert "文档没有写明" in notes


def test_what_each_entry_point_reads_is_written_out_here():
    """A row that is lost, or that says yes by mistake, would make its warning disappear without a failing test."""
    assert {(r["client"], r["entry"].split("（")[0]): r["reads"] for r in policy_entry_points.table()} == {
        ("Claude Code", "本机的终端、VS Code 和 JetBrains 插件、桌面应用的 Code 标签页、Agent SDK"): "yes", ("Claude Code", "本机的 Cowork"): "yes",
        ("Claude Code", "完整虚拟机中的 Cowork"): "no", ("Claude Code", "远程 Cowork"): "no", ("Claude Code", "Claude Tag"): "no", ("Claude Code", "云端会话"): "no", ("Claude Code", "桌面应用的 SSH 会话"): "no",
        ("Codex", "在本机执行的 Codex"): "yes", ("Codex", "Work Cloud 的容器和 dots 的云端电脑"): "no", ("Codex", "Codex Cloud 任务"): "unstated"}


@pytest.mark.parametrize("change", [{"reads": "maybe"}, {"source": ""}, {"read_on": None}, {"entry": ""}, {"instead": ""}])
def test_a_row_that_says_less_is_refused(tmp_path, change):
    rows = [dict(r) for r in policy_entry_points.table()]
    next(r for r in rows if r["reads"] == "no").update(change)
    f = tmp_path / "t.yaml"
    f.write_text(yaml.safe_dump({"entry_points": rows}, allow_unicode=True))
    with pytest.raises(ValueError):
        policy_entry_points.table(f)


def test_the_baseline_says_it_when_it_writes_and_when_it_checks(tmp_path, capsys):
    assert start("configuration-checks", "baseline", "compile", BASELINE, "--out", tmp_path / "out") == 0
    assert "Claude Tag" in capsys.readouterr().err
    files = ("--claude", tmp_path / "out/claude-managed-settings.json", "--codex", tmp_path / "out/codex-requirements.toml")
    start("configuration-checks", "baseline", "check", BASELINE, *files)
    assert "Claude Tag" in capsys.readouterr().out

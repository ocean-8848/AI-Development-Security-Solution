"""Where a person finds the tools: the list, and the last line of each help text."""
import subprocess
import sys

import pytest

from inspection_runtime import cli_support
from inspection_runtime.installed_tools import installed
from tool_testing.commands import PROGRAMS, start
from tool_testing.places import TOOLS


def test_the_list_has_every_tool_with_its_purpose():
    out = subprocess.run([sys.executable, "-m", "inspection_runtime.installed_tools"], capture_output=True, text=True, check=True).stdout
    names = {p.name for p in (TOOLS / "packages").iterdir() if (p / "pyproject.toml").exists()}
    assert set(installed()) == names and len(names) == 20
    assert all(any(line.split()[0] == n and len(line.split(maxsplit=1)[1]) > 5 for line in out.splitlines()) for n in names)


@pytest.mark.parametrize("program", PROGRAMS)
def test_help_says_the_purpose_and_the_next_step(capsys, monkeypatch, program):
    monkeypatch.setenv("COLUMNS", "300")
    assert start(program, "--help") == 0
    out = capsys.readouterr().out
    assert installed()[program] in out, "cli.py and the description in pyproject.toml differ"
    assert out.strip().splitlines()[-1].startswith("下一步：") and "inspection_runtime.installed_tools" in out


def test_without_arguments_the_whole_help_is_shown(capsys):
    assert start("component-trust") == cli_support.NOT_DONE
    err = capsys.readouterr().err
    assert "check-installed-skills" in err and "下一步：" in err

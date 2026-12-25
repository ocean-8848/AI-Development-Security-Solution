"""Every command keeps its arguments, its --help and its exit codes. commands.json is the record; see command_shape.py.

Exit codes: 0 done, 2 wrong arguments, 3 the command could not do its work. What 1 and 2 say about findings is tested with each command."""
import json
import re

import command_shape as shape
import pytest

from tool_commands import PROGRAMS, full_names, start

WANT = json.loads(shape.FILE.read_text("utf-8"))
COMMANDS = list(full_names())


@pytest.fixture(scope="module")
def have():
    with pytest.MonkeyPatch.context() as m:
        for v in shape.READ_FROM:
            m.delenv(v, raising=False)
        yield shape.record()


def test_the_record_is_complete():
    assert len(COMMANDS) == 47 and len(WANT) == 237
    assert shape.text(WANT) == shape.FILE.read_text("utf-8")


def test_the_same_commands_in_the_same_order(have):
    assert list(have) == list(WANT)


@pytest.mark.parametrize("command", COMMANDS)
def test_arguments_and_what_the_code_gets(have, command):
    mine = lambda d: {k: v for k, v in d.items() if f"{k} ".startswith(f"{command} ")}
    assert json.loads(json.dumps(mine(have))) == mine(WANT)


@pytest.mark.parametrize("command", COMMANDS)
def test_help_of_every_action(capsys, command):
    for words in (c.split(" ") for c in WANT if f"{c} ".startswith(f"{command} ")):
        assert start(*words, "--help") == 0
        assert capsys.readouterr().out.startswith(f"usage: {' '.join(words)} ")


@pytest.mark.parametrize("program", PROGRAMS)
def test_help_lists_every_command_with_its_line(capsys, program):
    assert start(program, "--help") == 0
    out = re.sub(r"\s+", "", capsys.readouterr().out)
    assert all(re.sub(r"\s+", "", c.split(" ")[1] + WANT[c]["help"]) in out for c in COMMANDS if c.startswith(f"{program} "))


# `security-dashboard` alone is a complete command: it starts the page
@pytest.mark.parametrize("argv", [*([p] for p in PROGRAMS if p != "security-dashboard"), *([p, "gone"] for p in PROGRAMS), *([p, "--gone"] for p in PROGRAMS), *([*c.split(" "), "--gone"] for c in COMMANDS)], ids=" ".join)
def test_wrong_arguments_end_with_2(argv):
    assert start(*argv) == 2


@pytest.mark.parametrize("error", [OSError, ValueError, KeyError, RuntimeError, PermissionError])
def test_a_command_that_cannot_work_ends_with_3(monkeypatch, capsys, error):
    def fail():
        raise error("nothing there")
    monkeypatch.setattr("reviewer_directory.reviewers.listing", fail)
    assert start("reviewer-directory", "list") == 3
    assert capsys.readouterr().err.startswith("错误：")


def test_words_after_two_dashes_belong_to_another_program(monkeypatch):
    seen = []
    monkeypatch.setattr("execution_isolation.disposable_sandbox.run", lambda cmd, *a, **k: seen.append(cmd) or (_ for _ in ()).throw(ValueError("stop")))
    assert start("execution-isolation", "sandbox", "run", "--", "ls", "--help", "--", "x") == 3 and seen == [["ls", "--help", "--", "x"]]

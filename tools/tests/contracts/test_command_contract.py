"""Every command keeps its arguments, its --help and its exit codes. commands.json is the record; see command_shape.py.

Exit codes: 0 done, 2 wrong arguments, 3 the command could not do its work. What 1 and 2 say about findings is tested with each command."""
import json
import re

import command_shape as shape
import pytest

from adss import cli

WANT = json.loads(shape.FILE.read_text("utf-8"))
COMMANDS = [c for c in WANT if c and " " not in c]


@pytest.fixture(scope="module")
def have():
    with pytest.MonkeyPatch.context() as m:
        for v in shape.READ_FROM:
            m.delenv(v, raising=False)
        yield shape.record(cli.parser(cli.COMMANDS))


def run(monkeypatch, *argv) -> int:
    monkeypatch.setattr("sys.argv", ["adss", *argv])
    with pytest.raises(SystemExit) as e:
        cli.main()
    return e.value.code


def test_the_record_is_complete():
    assert len(COMMANDS) == 47 and len(WANT) == 227
    assert shape.text(WANT) == shape.FILE.read_text("utf-8")


def test_the_same_commands_in_the_same_order(have):
    assert list(have) == list(WANT)


@pytest.mark.parametrize("command", COMMANDS)
def test_arguments_and_what_the_code_gets(have, command):
    mine = lambda d: {k: v for k, v in d.items() if k.split(" ")[0] == command}
    assert json.loads(json.dumps(mine(have))) == mine(WANT)


@pytest.mark.parametrize("command", COMMANDS)
def test_help_of_every_action(monkeypatch, capsys, command):
    for words in (c.split(" ") for c in WANT if c.split(" ")[0] == command):
        assert run(monkeypatch, *words, "--help") == 0
        assert capsys.readouterr().out.startswith(f"usage: adss {' '.join(words)} ")


def test_help_lists_every_command_with_its_line(monkeypatch, capsys):
    assert run(monkeypatch, "--help") == 0
    out = re.sub(r"\s+", "", capsys.readouterr().out)
    assert all(re.sub(r"\s+", "", c + WANT[c]["help"]) in out for c in COMMANDS)


@pytest.mark.parametrize("argv", [[], ["gone"], ["--gone", "people", "list"], *([c, "--gone"] for c in COMMANDS)], ids=" ".join)
def test_wrong_arguments_end_with_2(monkeypatch, argv):
    assert run(monkeypatch, *argv) == 2


@pytest.mark.parametrize("error", [OSError, ValueError, KeyError, RuntimeError, PermissionError])
def test_a_command_that_cannot_work_ends_with_3(monkeypatch, capsys, error):
    def fail():
        raise error("nothing there")
    monkeypatch.setattr("adss.people.listing", fail)
    assert run(monkeypatch, "people", "list") == 3
    assert capsys.readouterr().err.startswith("错误：")


def test_words_after_two_dashes_belong_to_another_program(monkeypatch):
    seen = []
    monkeypatch.setattr("adss.sandbox.run", lambda cmd, *a, **k: seen.append(cmd) or (_ for _ in ()).throw(ValueError("stop")))
    assert run(monkeypatch, "sandbox", "run", "--", "ls", "--help", "--", "x") == 3 and seen == [["ls", "--help", "--", "x"]]

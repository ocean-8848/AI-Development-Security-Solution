"""Every command keeps its arguments, its --help and its exit codes. commands.json is the record; see command_shape.py.

Exit codes, as products/README.md says: 0 done, 1 a person has to look, 2 refused, 3 the command did not do its work: wrong arguments, a file that cannot be read, a missing tool.
What 1 and 2 say about findings is tested with each command."""
import json
import re

import command_shape as shape
import pytest

from tool_testing.commands import PROGRAMS, full_names, start
from tool_testing.people import seed

WANT = json.loads(shape.FILE.read_text("utf-8"))
COMMANDS = list(full_names())


@pytest.fixture(scope="module")
def have():
    with pytest.MonkeyPatch.context() as m:
        for v in shape.READ_FROM:
            m.delenv(v, raising=False)
        yield shape.record()


def test_the_record_is_complete():
    assert len(COMMANDS) == 72 and len(WANT) == 378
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
        assert " ".join(capsys.readouterr().out.split()).startswith(f"usage: {' '.join(words)} ")  # a long name moves the options to the next line


@pytest.mark.parametrize("program", PROGRAMS)
def test_help_lists_every_command_with_its_line(capsys, program):
    assert start(program, "--help") == 0
    out = re.sub(r"\s+", "", capsys.readouterr().out)
    assert all(re.sub(r"\s+", "", c.split(" ")[1] + WANT[c]["help"]) in out for c in COMMANDS if c.startswith(f"{program} "))


# `security-dashboard` alone is a complete command: it starts the page
@pytest.mark.parametrize("argv", [*([p] for p in PROGRAMS if p != "security-dashboard"), *([p, "gone"] for p in PROGRAMS), *([p, "--gone"] for p in PROGRAMS), *([*c.split(" "), "--gone"] for c in COMMANDS)], ids=" ".join)
def test_wrong_arguments_end_with_3_and_say_what_next(capsys, argv):
    # Both clients block a call only at 2, so a hook with a wrong setting has to end with it
    assert start(*argv) == (2 if argv[0] == "coding-agent-hooks" else 3)
    err = capsys.readouterr().err
    assert "usage: " in err and "错误：参数不对：" in err and "下一步：" in err


def paths(p) -> list:
    """The arguments that name a file or a folder to read."""
    return [a for a in p._actions if getattr(a.type, "__name__", "") == "Path" and (a.required or not a.option_strings) and a.dest != "out" and a.nargs in (None, "+")]


READERS = [(" ".join(path), q) for path, q in shape.leaves() if paths(q)]


@pytest.fixture
def signed_in(monkeypatch):
    from human_approval import reviewers
    seed("1", "1", "admin", "010-1", "correct horse battery")
    monkeypatch.setattr(reviewers, "login", reviewers.get)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "x")
    monkeypatch.setenv("ADSS_LLM_MODELS", "a,b")


def with_files(words: str, p, file) -> list[str]:
    named = {o for a in paths(p) for o in a.option_strings}
    argv, small = words.split(" "), iter(shape.smallest(p))
    for a in shape.needed(p):
        flag = [next(small)] if a.option_strings else []
        value = next(small)
        argv += [*flag, str(file) if a in paths(p) else "1.0.0" if a.dest == "version" else value]
    assert named <= set(argv)
    return argv


@pytest.mark.parametrize("words,p", READERS, ids=[w for w, _ in READERS])
def test_a_missing_file_is_named(monkeypatch, tmp_path, capsys, signed_in, words, p):
    monkeypatch.chdir(tmp_path)
    assert start(*with_files(words, p, tmp_path / "gone.yaml")) == 3
    err = capsys.readouterr().err
    assert err.startswith("错误：") and "gone.yaml" in err, err


BAD = {"broken": "name: [\n", "a list": "- 1\n", "empty": "", "other fields": "nothing: 1\n"}


@pytest.mark.parametrize("bad", BAD)
@pytest.mark.parametrize("words,p", READERS, ids=[w for w, _ in READERS])
def test_a_bad_file_never_ends_in_a_traceback(monkeypatch, tmp_path, capsys, signed_in, words, p, bad):
    """start() lets every exception through that the command line does not turn into a message."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "bad.yaml").write_text(BAD[bad], "utf-8")
    code, err = start(*with_files(words, p, tmp_path / "bad.yaml")), capsys.readouterr().err
    assert code in (0, 1, 2, 3) and (code != 3 or err.startswith("错误：")), err


CONFIG = ["model-gateway check", "model-gateway serve", "configuration-checks baseline compile", "tool-gateway mcp serve", "tool-gateway policy pin", "tool-gateway shared-mcp check", "tool-gateway shared-mcp serve",
          "ai-asset-registry add", "agent-assessment admission", "agent-assessment acceptance", "decision-review define", "execution-isolation egress serve", "credential-proxy serve", "credential-proxy check",
          "content-protection retrieval load", "content-protection intent serve",
          "incident-response violation-cases run", "phishing-response drill", "intrusion-decoys bundle", "intrusion-decoys probe", "intrusion-decoys collect"]


@pytest.mark.parametrize("words", CONFIG)
def test_a_configuration_that_cannot_be_read_is_named_with_its_line(monkeypatch, tmp_path, capsys, signed_in, words):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "bad.yaml").write_text("a: 1\nname: [\n", "utf-8")
    assert start(*with_files(words, dict(READERS)[words], tmp_path / "bad.yaml")) == 3
    assert re.search(r"bad\.yaml:3:1：不是合法的 YAML", capsys.readouterr().err)


@pytest.mark.parametrize("error", [OSError, ValueError, KeyError, RuntimeError, PermissionError])
def test_a_command_that_cannot_work_ends_with_3(monkeypatch, capsys, error):
    def fail():
        raise error("nothing there")
    monkeypatch.setattr("human_approval.reviewers.listing", fail)
    assert start("reviewer-directory", "list") == 3
    assert capsys.readouterr().err.startswith("错误：")


def test_words_after_two_dashes_belong_to_another_program(monkeypatch):
    seen = []
    monkeypatch.setattr("execution_isolation.disposable_sandbox.run", lambda cmd, *a, **k: seen.append(cmd) or (_ for _ in ()).throw(ValueError("stop")))
    assert start("execution-isolation", "sandbox", "run", "--", "ls", "--help", "--", "x") == 3 and seen == [["ls", "--help", "--", "x"]]

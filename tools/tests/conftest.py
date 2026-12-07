import sys

import pytest

from adss import cli
from adss.store import Audit


def approvals():
    return [(e["kind"], e["subject"], e["approver"]) for e in Audit().read() if e["event"] == "human_approval"]


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """Every test gets its own state and home directory, and no network judge."""
    monkeypatch.setenv("ADSS_HOME", str(tmp_path / "adss"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("ADSS_LLM_BACKEND", "disabled-in-tests")
    (tmp_path / "home").mkdir()


@pytest.fixture
def person(monkeypatch, capsys):
    """Run `adss <args>` as a person at a terminal who types these answers."""
    def run(*argv, types=(), tty=True):
        answers = iter(types)

        def typed(prompt=""):
            print(prompt)
            v = next(answers)
            if isinstance(v, type):
                raise v
            return v
        monkeypatch.setattr(sys, "argv", ["adss", *argv])
        monkeypatch.setattr("builtins.input", typed)
        for s in (sys.stdin, sys.stdout):
            monkeypatch.setattr(s, "isatty", lambda: tty, raising=False)
        try:
            code = cli.main()
        except SystemExit as e:
            code = e.code
        assert next(answers, None) is None, "not every answer was asked for"
        return code or 0, capsys.readouterr().out
    return run

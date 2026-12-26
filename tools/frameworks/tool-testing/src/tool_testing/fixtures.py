"""A pytest plugin: every test of every tool gets these."""
import importlib
import importlib.util
import sys

import pytest

from .commands import PROGRAMS, start
from .replacing import INTERFACES

# A tool takes a function of another one from its api.py, which loads at the first use. Loaded while a test replaces that function, it would keep the replacement for all later tests
for _package in (m.partition(".")[0] for m in PROGRAMS.values()):
    for _name in INTERFACES:
        if importlib.util.find_spec(f"{_package}.{_name}"):
            importlib.import_module(f"{_package}.{_name}")


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """Every test gets its own state and home directory, and no network judge."""
    monkeypatch.setenv("ADSS_HOME", str(tmp_path / "adss"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("ADSS_LLM_BACKEND", "disabled-in-tests")
    (tmp_path / "home").mkdir()
    # Steps that take no name ask who is here. A test starts with an operator who logged in; people.signed_out() is for the tests of that question
    if importlib.util.find_spec("human_approval"):  # a tool without approvals is installed without it
        from . import people
        monkeypatch.setattr(people.reviewers, "_somebody_here", lambda roles: people.really_here(roles) or "operator")
        monkeypatch.setattr(people.reviewers, "_logins", {})
    if importlib.util.find_spec("development_review"):  # no test waits for a model that is busy
        monkeypatch.setattr(importlib.import_module("development_review.model_patience"), "_sleep", lambda s: None)


@pytest.fixture
def person(monkeypatch, capsys):
    """Run a command, `component-trust scan …`, as a person at a terminal who types these answers."""
    def run(*argv, types=(), tty=True):
        answers = iter(types)

        def typed(prompt=""):
            print(prompt)
            v = next(answers)
            if isinstance(v, type):
                raise v
            return v
        monkeypatch.setattr("builtins.input", typed)
        for s in (sys.stdin, sys.stdout):
            monkeypatch.setattr(s, "isatty", lambda: tty, raising=False)
        code = start(*argv)
        assert next(answers, None) is None, "not every answer was asked for"
        return code, capsys.readouterr().out
    return run

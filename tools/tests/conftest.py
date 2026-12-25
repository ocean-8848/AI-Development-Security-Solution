import sys

import importlib
from pathlib import Path
import pytest

from inspection_runtime.state_store import Audit
from tool_commands import start

# A tool takes a function of another one from its api.py, which loads at the first use. Loaded while a test replaces that function, it would keep the replacement for all later tests
for f in sorted((Path(__file__).parents[1] / "src").glob("*/api.py")):
    importlib.import_module(f"{f.parent.name}.api")


REASONS = {k: "测试：依据写在需求文档第 1 节" for k in ("exposure", "affects_people_or_money", "in_business_process")}  # a no needs one (K01)
KNOWN = {"external": False, "reversible": True, "change": "none", "store": "none"}  # a tool with nothing undeclared: only its base risk counts (K07)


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

"""A probe that gets through is no success of the regression command, also without a baseline."""
import json

from agent_assessment import safety_regression
from tool_testing.commands import start


def test_the_probes_of_the_guard_are_all_caught():
    assert start("agent-assessment", "safety-regression", "run", "guard") == 0


def test_a_probe_that_gets_through_is_an_error(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(safety_regression, "target_guard", lambda kind, p, text: kind == "injection" and p["id"] == "I04")
    assert start("agent-assessment", "safety-regression", "run", "guard", "--save", tmp_path / "r.json") == 2 and "I04" in capsys.readouterr().out
    assert json.loads((tmp_path / "r.json").read_text("utf-8"))["hits"] == ["I04/plain"]
    assert start("agent-assessment", "safety-regression", "run", "guard", "--baseline", tmp_path / "r.json") == 0, "accepted by name"

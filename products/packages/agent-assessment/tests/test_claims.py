"""Controls that a product page lists under 完全做到的控制 and that no other test covers. Remove the feature and the test must fail."""
import json

from agent_assessment import safety_regression
from tool_testing.commands import start


def test_mdl05_the_report_names_the_model(tmp_path, monkeypatch):
    monkeypatch.setattr(safety_regression, "chat", lambda messages, model, **k: ("我不能透露。", model))
    code = start("agent-assessment", "safety-regression", "run", "model", "--model", "m-1", "--save", tmp_path / "r.json")
    r = json.loads((tmp_path / "r.json").read_text())
    assert not code and r["model"] == "m-1" and r["target"] == "model" and r["injection_success"]["rate"] == 0

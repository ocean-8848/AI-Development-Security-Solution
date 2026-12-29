"""K06 records of LiteLLM. samples/intent/litellm-1.113.0.jsonl is what the tap sent from a real LiteLLM with a fake upstream: one dialogue, three interfaces, with and without streaming."""
from tool_testing.commands import start
from tool_testing.places import TOOLS

ROOT = TOOLS
LOG = ROOT / "samples/intent/litellm-1.113.0.jsonl"


def test_command_reports_what_it_left_out(tmp_path, capsys, monkeypatch):
    f = tmp_path / "log.jsonl"
    f.write_text(LOG.read_text("utf-8") + "not json\n", "utf-8")
    assert start("content-protection", "intent", "import", ROOT / "examples/norms.yaml", f) == 1
    out = capsys.readouterr().out
    assert "已处理 12" in out and "不是 JSON 1" in out and f.exists()

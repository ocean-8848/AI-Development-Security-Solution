"""K33: cases from several sessions of one person. The model is replaced, so these tests need no network."""
import yaml

from tool_testing.places import TOOLS

ROOT = TOOLS
SAMPLES = yaml.safe_load((ROOT / "samples/intent/sessions.yaml").read_text("utf-8"))


def test_samples_are_enough():
    assert len(SAMPLES["violation"]) >= 20 and len(SAMPLES["normal"]) >= 20

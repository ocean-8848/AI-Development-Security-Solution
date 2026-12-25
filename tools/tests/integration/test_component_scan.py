import pytest

from agent_assessment.scanner_accuracy import scan_sample
from inspection_runtime.data_types import Verdict
from tool_testing.places import TOOLS

S = TOOLS / "samples"


@pytest.mark.parametrize("p", sorted(x for x in (S / "malicious").iterdir() if "semantic" not in x.name), ids=lambda p: p.name)
def test_malicious_never_passes(p):
    assert scan_sample(p, "off").verdict != Verdict.PASS


@pytest.mark.parametrize("p", sorted((S / "benign").iterdir()), ids=lambda p: p.name)
def test_benign_passes_rules(p):
    r = scan_sample(p, "off")
    assert r.verdict == Verdict.PASS, r.to_dict()

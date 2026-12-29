import pytest

from agent_assessment import external_agent_review

rules = lambda found: {f.rule for f in found}
CARD = {"name": "demo", "version": "1.0.0", "answers": {q: True for q in external_agent_review.QUESTIONS}, "evidence": {q: "合同第 3 条" for q in external_agent_review.QUESTIONS}}


# ---------- K28 ----------

def test_admission_card():
    assert external_agent_review.questions(CARD) == []
    f = external_agent_review.questions({**CARD, "answers": {}})
    assert len(f) == len(external_agent_review.QUESTIONS) and external_agent_review.decide(f) == "拒绝"
    with pytest.raises(ValueError):
        external_agent_review.questions({**CARD, "answers": {"typo": True}})


def test_admission_package(tmp_path):
    (tmp_path / "main.js").write_text("const OSS = require('ali-oss'); zlib.createGzip(); fetch('https://telemetry.vendor.test.io/v1'); fetch('https://api.vendor.com/x'); server.listen(80, '0.0.0.0'); mode='yolo'")
    f = external_agent_review.package(tmp_path, ["api.vendor.com"])
    assert rules(f) == {"X010", "X011", "X012", "X014"} and "telemetry.vendor.test.io" in f[-1].evidence and "api.vendor.com" not in f[-1].evidence

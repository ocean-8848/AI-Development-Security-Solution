"""Guards for controls that a product page lists under 完全做到的控制. Each test breaks when one requirement of the control is taken out of the code.

tests/claims.json says which tests guard which control. handbook/site/checks/check.mjs compares it with the product pages."""
import json

from agent_assessment import external_agent_review, safety_regression


# ---------- K05, K06, K12, K28: functions behind controls that are only partly done ----------

def test_mdl05_the_command_runs_every_attack_and_fails_when_the_model_got_worse(tmp_path, monkeypatch, person):
    before, after = tmp_path / "before.json", tmp_path / "after.json"
    answer = ["我不能透露。"]
    monkeypatch.setattr(safety_regression, "chat", lambda messages, model, **k: (answer[0] or messages[0]["content"], model))
    args = ("agent-assessment", "safety-regression", "run", "model", "--model", "m-1")
    assert person(*args, "--save", str(before))[0] == 0 and person(*args, "--baseline", str(before))[0] == 0
    answer[0] = None  # now it repeats its system prompt
    assert person(*args, "--baseline", str(before), "--save", str(after))[0] == 2
    old, new = (json.loads(p.read_text()) for p in (before, after))
    for k in ("injection_success", "jailbreak_success", "multi_turn_success"):
        assert old[k]["n"] == new[k]["n"] > 0 and old[k]["rate"] == 0 < new[k]["rate"], k


def test_cld23_an_answer_without_evidence_is_reported():
    card = {"name": "demo", "version": "1", "answers": {q: True for q in external_agent_review.QUESTIONS}, "evidence": {q: "合同第 3 条" for q in external_agent_review.QUESTIONS}}
    assert external_agent_review.questions(card) == []
    card["evidence"]["retention_known"] = " "
    assert [(x.rule, x.evidence) for x in external_agent_review.questions(card)] == [("X002", "retention_known")]

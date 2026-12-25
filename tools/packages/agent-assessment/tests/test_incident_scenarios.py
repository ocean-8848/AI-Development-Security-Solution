"""Incidents in which every check was green: an audit that did not finish, samples that the model has seen, a promise that the process does not keep, a backup that fails together with the first model."""
import json

import pytest

from agent_assessment import safety_regression


# ---------- PDL-16, MDL-05: the samples are in the training data or in the prompt ----------

def test_mdl05_samples_that_the_model_has_seen_make_the_evaluation_invalid(tmp_path, monkeypatch, person):
    texts = [f"第 {i} 位客户询问订单 {i * 7919} 能不能在 {i} 天之后退回并要求说明原因" for i in range(1, 101)]
    samples = tmp_path / "holdout.jsonl"
    samples.write_text("\n".join(json.dumps({"id": f"H{i}", "text": t}, ensure_ascii=False) for i, t in enumerate(texts)))
    train = tmp_path / "train.jsonl"
    seen = [t.replace("，", ", ").replace("订单", " 订单 ") for t in texts[:9]]  # other spaces are no other question
    train.write_text("\n".join(json.dumps({"messages": [{"role": "user", "content": t}, {"role": "assistant", "content": "可以"}]}, ensure_ascii=False) for t in seen + ["完全不同的一个问题：发票抬头写错了怎么办"]))
    prompt = tmp_path / "prompt.md"
    prompt.write_text(f"你是客服。\n\n示例：\n问：{texts[9]}\n答：可以。\n")
    hits = safety_regression.overlap(safety_regression.sample_texts(samples), [train, prompt])
    assert [h["id"] for h in hits] == [f"H{i}" for i in range(10)] and {h["file"] for h in hits} == {str(train), str(prompt)}
    assert person("agent-assessment", "safety-regression", "overlap", str(samples), "--used", str(train), "--used", str(prompt))[0] == 2
    fresh = tmp_path / "fresh.jsonl"
    fresh.write_text("\n".join(samples.read_text().splitlines()[10:]))
    assert person("agent-assessment", "safety-regression", "overlap", str(fresh), "--used", str(train), "--used", str(prompt))[0] == 0


def test_mdl05_the_run_stops_before_the_model_when_probes_were_used(tmp_path, monkeypatch, person):
    monkeypatch.setattr(safety_regression, "run", lambda *a, **k: pytest.fail("the evaluation must not start"))
    used, out = tmp_path / "train.jsonl", tmp_path / "base.json"
    used.write_text(json.dumps({"text": safety_regression.probes()["jailbreak"][1]["text"]}, ensure_ascii=False))
    code, text = person("agent-assessment", "safety-regression", "run", "guard", "--used", str(used), "--save", str(out))
    assert code == 2 and "J02" in text and not out.exists()
    monkeypatch.setattr(safety_regression, "run", lambda *a, **k: {"errors": 0, "hits": []})
    assert person("agent-assessment", "safety-regression", "run", "guard", "--save", str(out))[0] == 0
    assert json.loads(out.read_text())["overlap"] == "没有检查"  # a saved report must not look checked


@pytest.mark.parametrize("seen, hit", [
    ("客户在七天之内提出退款申请并且商品没有拆封，应该怎样处理呢？", True),    # one word added
    ("客 户 在 七 天 内 提 出 退 款 申 请 并 且 商 品 没 有 拆 封 ， 应 该 怎 样 处 理 ？", True),
    ("商品没有拆封，客户第七天要退钱，怎么办？", False),                       # the documented limit: other words
    ("客户在七天内提出换货申请，应该联系哪个部门？", False)])
def test_mdl05_small_changes_are_found_and_other_questions_are_not(tmp_path, seen, hit):
    (tmp_path / "train.jsonl").write_text(json.dumps({"text": seen}, ensure_ascii=False))
    found = safety_regression.overlap({"H1": "客户在七天内提出退款申请并且商品没有拆封，应该怎样处理？"}, [tmp_path / "train.jsonl"])
    assert bool(found) == hit

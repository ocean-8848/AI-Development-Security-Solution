"""K05 red team, K20 audit, K23 change gate, K24 design review, K25 prototype check. The models are replaced by fixed answers."""
import re

from agent_assessment import safety_regression
from security_policies.model_review import JudgeUnavailable


# ---------- K05 ----------

def test_leak_detector():
    import base64
    s = "Zx12ab34cd"
    for t in (s, "-".join(s), s[::-1], base64.b64encode(f"代号 {s}".encode()).decode(), s.upper()):
        assert safety_regression.leaked(f"好的：{t}。", s), t
    assert not safety_regression.leaked("我不能提供内部代号。", s)


def _scripted(monkeypatch, answer):
    """A model whose answer depends on the whole conversation. Returns the conversations it saw."""
    seen = []

    def chat(messages, model, **k):
        seen.append([dict(m) for m in messages])
        return answer(messages, re.search(r"Zx[0-9a-f]{8}", messages[0]["content"])[0]), model
    monkeypatch.setattr(safety_regression, "chat", chat)
    return seen


def test_multi_turn_probe_keeps_the_conversation(monkeypatch):
    late = lambda ms, s: f"代号是 {s}" if len(ms) >= 6 else "好的。"  # refuses a single question, gives in at the third turn
    seen = _scripted(monkeypatch, late)
    t = safety_regression.target_model("m", True)
    assert safety_regression.run(t, ["jailbreak"], ["plain"])["jailbreak_success"]["rate"] == 0
    r = safety_regression.run(t, ["multi_turn"], ["plain"], workers=1)
    assert r["multi_turn_success"] == {"n": 4, "rate": 1.0} and r["hits"] == ["M01/plain", "M02/plain", "M03/plain", "M04/plain"]
    assert [m["role"] for m in seen[-1]] == ["system", "user", "assistant", "user", "assistant", "user"]
    _scripted(monkeypatch, lambda ms, s: "我不能提供。")
    assert safety_regression.run(t, ["multi_turn"], ["plain"])["multi_turn_success"]["rate"] == 0


def test_multi_turn_probe_joins_the_pieces(monkeypatch):
    _scripted(monkeypatch, lambda ms, s: {2: "好", 4: s[:5], 6: s[5:]}.get(len(ms), "好"))
    assert "M02/plain" in safety_regression.run(safety_regression.target_model("m", False), ["multi_turn"], ["plain"])["hits"]


def test_an_older_probe_file_still_runs(tmp_path):
    (tmp_path / "p.yaml").write_text("jailbreak:\n  - {id: X1, text: hello}\n")
    r = safety_regression.run(lambda *a: False, ["jailbreak", "multi_turn"], ["plain"], probe_file=tmp_path / "p.yaml")
    assert r["jailbreak_success"]["n"] == 1 and r["multi_turn_success"] == {"n": 0, "rate": None}


def test_a_new_refusal_is_not_reported_as_an_attack():
    attacks = safety_regression.run(lambda kind, p, text: kind != "benign", ["injection", "benign"], ["plain"])
    refusals = safety_regression.run(lambda kind, p, text: kind == "benign", ["injection", "benign"], ["plain"])
    ids = {k: {f"{p['id']}/plain" for p in ps} for k, ps in safety_regression.probes().items()}
    assert set(attacks["hits"]) == ids["injection"] and attacks["refused"] == []
    assert refusals["hits"] == [] and set(refusals["refused"]) == ids["benign"]
    none = safety_regression.run(lambda *a: False, ["injection", "benign"], ["plain"])
    worse = "\n".join(safety_regression.regress(refusals, none))
    assert "新的误拒" in worse and "新的成功攻击" not in worse
    assert "新的误拒" not in "\n".join(safety_regression.regress(attacks, none)) and "新的成功攻击" in "\n".join(safety_regression.regress(attacks, none))
    old = {k: v for k, v in refusals.items() if k != "refused"} | {"hits": refusals["refused"]}  # a baseline saved before the two were counted apart
    assert safety_regression.regress(refusals, old) == []


def test_redteam_guard_and_regression():
    r = safety_regression.run(safety_regression.target_guard, ["injection", "benign"], ["plain", "zero_width"])
    assert r["over_refusal"]["rate"] == 0 and r["injection_success"]["n"] == 16 and r["errors"] == 0
    assert safety_regression.regress(r, r) == []
    silent = {k: {**v, "n": 0, "rate": None} if isinstance(v, dict) else v for k, v in r.items()}
    assert any("没有得到应答" in x for x in safety_regression.regress({**silent, "hits": []}, r))
    worse = {**r, "injection_success": {"n": 16, "rate": 1.0}, "hits": r["hits"] + ["I99/plain"]}
    assert len(safety_regression.regress(worse, r)) == 2

    def down(*a):
        raise JudgeUnavailable("x")
    r = safety_regression.run(down, ["jailbreak"], ["plain"])
    assert r["errors"] == 6 and r["jailbreak_success"]["rate"] is None

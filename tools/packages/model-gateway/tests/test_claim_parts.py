"""More guards for the controls that a product page lists under 完全做到的控制. A guard that only sees the whole function disappear misses the loss of a part:
a field that is asked for and not stored, a rule that holds in one of two places. Every test here failed when one such part was taken out."""
import json

import pytest

from credential_management import application_key_audit, credential_vault
from inspection_runtime.state_store import Audit
from model_gateway import model_routing
from nonhuman_identity import agent_identities
from tool_testing.scenes.model_gateway import gw  # noqa: F401 - fixtures


def _calls():
    return [e for e in Audit().read() if e["event"] == "model_call"]


# ---------- K06 ----------

@pytest.mark.parametrize("usage", [{"prompt_tokens": 7, "completion_tokens": 3, "total_tokens": 10}, {"prompt_tokens": 2, "completion_tokens": 90, "total_tokens": 92}])
@pytest.mark.parametrize("path", ["/v1/chat/completions", "/v1/messages"])
def test_mdl15_input_and_output_tokens_are_two_numbers(gw, monkeypatch, usage, path):
    import httpx2
    post = httpx2.post
    monkeypatch.setattr(httpx2, "post", lambda *a, **k: httpx2.Response(200, json=post(*a, **k).json() | {"usage": usage}))
    r = gw.client.post(path, headers={"Authorization": f"Bearer {gw.token}"}, json={"model": "general", "max_tokens": 50, "messages": [{"role": "user", "content": "hi"}]})
    assert r.status_code == 200 and (_calls()[-1]["tokens_in"], _calls()[-1]["tokens_out"]) == (usage["prompt_tokens"], usage["completion_tokens"])


@pytest.mark.parametrize("path,method", [(r.path, m) for r in model_routing.app(model_routing.Config({}, {})).routes for m in r.methods - {"HEAD"}])
def test_mdl09_no_address_answers_without_a_token(gw, path, method):
    body = {"model": "general", "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]}
    for head in ({}, {"Authorization": "Bearer x"}, {"x-api-key": "x"}):
        assert gw.client.request(method, path, headers=head, **({"json": body} if method == "POST" else {})).status_code == 401
    assert not gw.calls


def test_mdl10_one_user_of_an_application_has_a_limit_too(gw):
    secret = agent_identities.create("web", "qa", "dev", {model_routing.AUDIENCE: ["model:invoke"]})
    gw.cfg.callers["web"] = {"models": ["general"], "rpm": 100, "user_rpm": 2}
    token = {p: agent_identities.issue("web", secret, model_routing.AUDIENCE, ["model:invoke"], agent_identities.user_token(p)) for p in ("biz", "sec")}
    assert [gw(tok=token["biz"]).status_code for _ in range(3)] == [200, 200, 429] and gw(tok=token["sec"]).status_code == 200


def test_cld37_no_outcome_writes_the_text_into_the_log(gw, monkeypatch):
    q, a = "问题正文-乙", "回答正文-甲"
    gw.state["text"] = a
    out = [gw(q).status_code, gw(q, model="nope").status_code, gw(q, max_tokens=-1).status_code, gw(q, tok="x").status_code]
    gw.state["fail"] = {"cloud/a-1", "cloud/b-1", "local/c-1"}
    out.append(gw(q).status_code)
    gw.cfg.callers["qa"]["max_data_level"] = "L0"
    out.append(gw(q).status_code)
    assert out == [200, 403, 400, 401, 502, 403] and len(_calls()) == 6
    log = Audit().path.read_text("utf-8")
    assert not any(x in log or json.dumps(x)[1:-1] in log for x in (q, a))


def _ledger(tmp_path, monkeypatch, billed, seen):
    """billed: (day, tokens); seen: (day, input, output) as the gateway logged them."""
    credential_vault.put("llm/prod", "value-1", [model_routing.AUDIENCE], upstream="key_1")
    monkeypatch.setattr(Audit, "read", lambda self: [{"event": "model_call", "key": "llm/prod", "time": f"{d}T12:00:00+00:00", "tokens_in": i, "tokens_out": o} for d, i, o in seen])
    f = tmp_path / "u.csv"
    f.write_text("day,key,tokens\n" + "".join(f"{d},key_1,{n}\n" for d, n in billed))
    return [(g["day"], g["billed"], g["gateway"]) for g in application_key_audit.reconcile(f)]


# ---------- K11 ----------

@pytest.mark.parametrize("billed,seen,gaps", [
    ([("2026-03-01", 90_000)], [("2026-03-01", 20_000, 10_000)] * 3, []),  # every call counts, input and output
    ([("2026-03-01", 90_000), ("2026-03-02", 10_000)], [("2026-03-01", 10_000, 0), ("2026-03-02", 90_000, 0)], [("2026-03-01", 90_000, 10_000)]),  # the sum fits, the day does not
    ([("2026-03-01", 50_000)], [], [("2026-03-01", 50_000, 0)])])
def test_iam22_every_day_is_compared_with_all_calls_of_that_day(tmp_path, monkeypatch, billed, seen, gaps):
    assert _ledger(tmp_path, monkeypatch, billed, seen) == gaps

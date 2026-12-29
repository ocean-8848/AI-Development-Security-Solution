"""Controls that a product page lists under 完全做到的控制 and that no other test covers. Remove the feature and the test must fail."""
import json

from inspection_runtime.state_store import Audit
from model_gateway import model_routing
from tool_testing.scenes.model_gateway import gw  # noqa: F401 - fixtures


def test_mdl15_cld37_the_log_has_the_model_and_the_usage_but_not_the_text(gw):
    gw.state["text"] = "回答正文-甲"
    gw("问题正文-乙")
    e = Audit().read()[-1]
    assert (e["event"], e["model"], e["agent"], e["tokens_in"], e["tokens_out"]) == ("model_call", "cloud/a-1", "qa", 5, 5)
    log = Audit().path.read_text("utf-8")
    assert not any(x in log or json.dumps(x)[1:-1] in log for x in ("回答正文-甲", "问题正文-乙"))


def test_cld36_a_caller_reaches_only_its_models(gw):
    gw.cfg.models["private"] = [model_routing.Target("local/c-1", "http://up", "L3")]
    assert gw().status_code == 200 and gw(model="private").status_code == 403

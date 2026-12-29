"""K29: does a configured guardrail stop anything, and the traps in Higress plugins."""
import pytest
import yaml

from configuration_checks.gateway import gateway_configuration, guardrail_settings, higress_configuration
from inspection_runtime.finding_output import HIGH, LOW, MED
from tool_testing.places import TOOLS

GATEWAY = TOOLS / "samples/gateway"
rules = lambda f: {x.rule for x in f}


def guard(**params):
    p = {"guardrail": "generic_guardrail_api", "mode": ["pre_call", "post_call"], "api_base": "https://g.example.com", "default_on": True, "streaming_buffer_until_moderated": True, **params}
    return rules(guardrail_settings.guardrails({"guardrails": [{"guardrail_name": "g", "litellm_params": {k: v for k, v in p.items() if v is not None}}]}, "", "f"))


def test_guardrail_samples():
    assert {"G013", "G014", "G015", "G016", "G017"} <= rules(gateway_configuration.check(GATEWAY / "guardrail-bad.yaml", [])[0])
    assert gateway_configuration.check(GATEWAY / "guardrail-good.yaml", [])[0] == []


@pytest.mark.parametrize("params, rule", [
    ({"unreachable_fallback": "fail_open"}, "G013"), ({"fail_on_error": False}, "G013"), ({"guardrail": "grayswan"}, "G013"), ({"guardrail": "grayswan", "fail_open": True}, "G013"),
    ({"guardrail": "cisco_ai_defense", "fallback_on_error": "allow"}, "G013"), ({"guardrail": "noma_v2", "block_failures": False}, "G013"),
    ({"optional_params": {"fail_on_error": False}}, "G013"),
    ({"guardrail": "lakera_v2", "on_flagged": "monitor"}, "G014"), ({"guardrail": "noma_v2", "monitor_mode": True}, "G014"), ({"mode": "logging_only"}, "G014"),
    ({"guardrail": "pillar", "fallback_on_error": "block"}, "G014"),
    ({"streaming_buffer_until_moderated": None}, "G015"), ({"streaming_buffer_until_moderated": False}, "G015"), ({"guardrail": "bedrock", "streaming_buffer_until_moderated": False}, "G015"),
    ({"mode": {"default": "pre_call", "tags": {"x": "post_call"}}, "streaming_buffer_until_moderated": None}, "G015"), ({"mask_response_content": True}, "G015"),
    ({"default_on": None}, "G016"), ({"default_on": False}, "G016"),
    ({"api_base": "http://g.example.com"}, "G017"), ({"api_base": "http://10.0.0.8:9000"}, "G017"), ({"mode": "pre_call"}, "G018")])
def test_a_guardrail_that_does_not_stop(params, rule):
    assert guard(**params) == {rule}


@pytest.mark.parametrize("params", [
    {}, {"unreachable_fallback": "fail_closed", "fail_on_error": True}, {"guardrail": "grayswan", "fail_open": False}, {"guardrail": "pillar", "on_flagged_action": "block", "fallback_on_error": "block"},
    {"guardrail": "bedrock", "streaming_buffer_until_moderated": None},  # bedrock holds the stream by default
    {"guardrail": "lakera_v2", "on_flagged": "block", "streaming_buffer_until_moderated": None}, {"api_base": "http://localhost:9000"}, {"api_base": "http://company-guard:8793/v1"}])
def test_a_guardrail_that_stops(params):
    assert guard(**params) == set()


# ---------- Higress ----------

def higress(*plugins, **spec):
    docs = [({"kind": "WasmPlugin", "metadata": {"name": n}, "spec": {"url": f"oci://r.example.com/plugins/{n}@sha256:00", **({"defaultConfig": c} if c else {}), **spec}}, "f", "") for n, c in plugins]
    return higress_configuration.higress(docs, [])[0]


def test_higress_samples():
    f, notes = gateway_configuration.check(GATEWAY / "higress-bad.yaml", [])
    assert {"G002", "G003", "G006", "G040", "G041", "G042", "G043", "G046", "G047", "G048", "V001"} <= rules(f) and any("放行" in n for n in notes)
    assert gateway_configuration.check(GATEWAY / "higress-good.yaml", [])[0] == []


GUARD = {"action": "MultiModalGuard", "checkRequest": True, "checkResponse": True, "contentModerationLevelBar": "high", "promptAttackLevelBar": "high", "sensitiveDataLevelBar": "S3", "requestContentJsonPath": "messages"}


@pytest.mark.parametrize("change, found", [
    ({}, set()), ({"checkRequest": False}, {("G042", MED)}), ({"checkRequest": False, "checkResponse": None}, {("G042", HIGH)}), ({"promptAttackLevelBar": None}, {("G043", MED)}),
    ({"sensitiveDataLevelBar": "s4"}, {("G043", MED)}), ({"requestContentJsonPath": None}, {("G047", LOW)}),
    ({"action": None, "promptAttackLevelBar": None}, set()),  # TextModerationPlus uses riskLevelBar, default high
    ({"action": None, "riskLevelBar": "max"}, {("G043", MED)}), ({"secretKey": "abc"}, {("G003", HIGH)}), ({"secretKey": "${secret.x}"}, set())])
def test_security_guard(change, found):
    c = {k: v for k, v in {**GUARD, **change}.items() if v is not None}
    assert {(x.rule, x.severity) for x in higress(("ai-security-guard", c))} == found


def test_a_rule_of_the_guard_does_not_inherit():
    f = higress(("ai-security-guard", GUARD), matchRules=[{"ingress": ["chat"], "config": {"checkRequest": True}}, {"ingress": ["x"], "configDisable": True, "config": {}}])
    assert {x.rule for x in f} == {"G042", "G047"} and all("matchRules[0] chat" in x.evidence for x in f)


@pytest.mark.parametrize("plugins, spec, found", [
    ([("ai-proxy", {"provider": {"type": "qwen"}})], {}, {"G046"}),
    ([("ai-proxy", {"provider": {"type": "qwen"}}), ("key-auth", {"global_auth": True})], {}, set()),
    ([("ai-proxy", {"provider": {"type": "qwen"}}), ("key-auth", {"global_auth": False})], {}, {"G045"}),
    ([("jwt-auth", {"global_auth": True})], {"failStrategy": "FAIL_OPEN"}, {"G040"}), ([("cors", {"a": 1})], {"failStrategy": "FAIL_OPEN"}, set()),
    ([("ext-auth", {"failure_mode_allow": True})], {}, {"G044"}), ([("ext-auth", {"failure_mode_allow": False})], {}, set()),
    ([("mcp-server", {"server": {"name": "s"}})], {}, {"G048"}), ([("mcp-server", {"server": {"name": "s"}, "allowTools": []})], {}, set()),
    ([("mcp-server", {"server": {"name": "s"}, "tools": [{"name": "t"}]})], {}, set()),
    ([("ai-statistics", {"attributes": [{"key": "answer", "apply_to_log": True}]})], {}, {"G006"}), ([("ai-statistics", {"attributes": [{"key": "consumer", "value_source": "request_header", "apply_to_log": True}]})], {}, set()),
    ([("ai-statistics", {"use_default_response_attributes": True})], {}, set()),
    ([("cors", {"a": 1})], {"url": "oci://r.example.com/cors:1"}, {"G041"}), ([("cors", {"a": 1})], {"url": "oci://r.example.com/cors:1", "sha256": "00"}, set())])
def test_higress_plugins(plugins, spec, found):
    assert rules(higress(*plugins, **spec)) == found


def test_the_proxy_and_the_authentication_can_be_in_different_files(tmp_path):
    docs = list(yaml.safe_load_all((GATEWAY / "higress-good.yaml").read_text()))
    for i, d in enumerate(docs):
        (tmp_path / f"{i}.yaml").write_text(yaml.safe_dump(d))
    assert gateway_configuration.check(tmp_path, [])[0] == []
    (tmp_path / "1.yaml").unlink()
    assert rules(gateway_configuration.check(tmp_path, [])[0]) == {"G046"}


def test_versions_of_the_other_gateways(tmp_path):
    p = tmp_path / "c.yml"
    for image, rule in (("higress/gateway:2.2.7", "V001"), ("higress/all-in-one:latest", "G022"), ("calciumion/new-api:v0.4.0", "V001")):
        p.write_text(f"services: {{a: {{image: '{image}', environment: {{SESSION_SECRET: '${{S}}'}}}}}}")
        assert rule in rules(gateway_configuration.check(p, [])[0]), image
    p.write_text("services: {a: {image: 'nginx:1'}}")
    with pytest.raises(ValueError, match="Higress"):
        gateway_configuration.check(p, [])


@pytest.mark.parametrize("text, found", [("model_list:\n  - {{ .Values.models }}\n", True), ("services:\n  a:\n    image: ghcr.io/berriai/litellm:{{ tag }}\n   b: [\n", True), ("name: {{ x }}\nitems: [\n", False)])
def test_a_gateway_file_that_cannot_be_read_goes_to_a_person(tmp_path, text, found):
    (tmp_path / "a.yaml").write_text(text)
    (tmp_path / "b.yaml").write_text((GATEWAY / "litellm-good.yaml").read_text())
    assert {(x.rule, x.severity, x.file) for x in gateway_configuration.check(tmp_path, [])[0]} == ({("G036", MED, "a.yaml")} if found else set())


def test_a_second_document_and_a_list_are_read(tmp_path):
    p, bad = tmp_path / "a.yaml", yaml.safe_load((GATEWAY / "litellm-bad.yaml").read_text())
    p.write_text(yaml.safe_dump_all([{"a": 1}, {"kind": "List", "items": [{"b": 1}, bad]}]))
    assert "G005" in rules(gateway_configuration.check(p, [])[0])


@pytest.mark.parametrize("odd", ["model_list: {a: 1}\ngeneral_settings: [1]\n", "services: {a: {image: 'ghcr.io/berriai/litellm:v1.2.3', environment: 7}}\n"])
def test_an_odd_file_does_not_hide_the_others(tmp_path, odd):
    (tmp_path / "a.yaml").write_text(odd)
    (tmp_path / "b.yaml").write_text((GATEWAY / "litellm-bad.yaml").read_text())
    f = gateway_configuration.check(tmp_path, [])[0]
    assert "G005" in rules(f) and [x.severity for x in f if x.file == "a.yaml"][:1] == [MED]

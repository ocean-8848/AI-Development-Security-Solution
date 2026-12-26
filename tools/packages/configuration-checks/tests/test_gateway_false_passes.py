"""K29, K26: a model gateway that must not pass. The versions that its own project calls vulnerable, settings that live in a database, and MCP servers behind LiteLLM."""
import json
from datetime import date, timedelta

import pytest
import yaml

from configuration_checks import component_vulnerabilities, gateway_configuration, vulnerability_records
from inspection_runtime import state_files
from inspection_runtime.finding_output import HIGH, MED
from tool_testing.places import TOOLS

GOOD = yaml.safe_load((TOOLS / "samples/gateway/litellm-good.yaml").read_text("utf-8"))
SAFE = {"LITELLM_SALT_KEY": "from-vault", "NO_DOCS": "true", "NO_OPENAPI": "true"}
rules = lambda f: {x.rule for x in f}


def services(folder, name="compose.yaml", **images):
    p = folder / name
    p.write_text(yaml.safe_dump({"services": {n: {"image": i, "environment": SAFE} for n, i in images.items()}}), "utf-8")
    return p


def check(p):
    return gateway_configuration.check(p, [])[0]


# ---------- versions ----------

@pytest.mark.parametrize("tag", [
    "v1.108.31", "v1.108.33", "v1.111.0", "v1.112.2", "v1.112.8", "v1.113.5", "v1.113.6", "v1.114.0",
    "v1.109.0rc1", "v1.113.0rc1", "v1.113.0.rc.1", "v1.114.0.dev1", "v1.114.0-rc.1", "v1.114.1-rc.1", "v1.114.1-nightly", "v1.112.2-stable", "main-v1.112.2-stable", "v1.112.2-stable.patch1"])
def test_a_litellm_with_a_published_advisory_does_not_pass(tmp_path, tag):
    (f,) = check(services(tmp_path, gw=f"ghcr.io/berriai/litellm:{tag}"))
    assert f.rule == "G021" and f.severity >= HIGH


@pytest.mark.parametrize("tag", ["v1.108.34", "v1.108.40", "v1.112.9", "v1.113.7", "v1.114.1", "v1.115.1", "v1.115.1-stable", "main-v1.114.1-stable"])
def test_a_repaired_litellm_passes(tmp_path, tag):
    assert check(services(tmp_path, gw=f"ghcr.io/berriai/litellm:{tag}")) == []


@pytest.mark.parametrize("tag", [":main-stable", ":latest", ":v1.115", "", "@sha256:" + "0" * 64])
def test_a_litellm_without_a_readable_version_goes_to_a_person(tmp_path, tag):
    assert [(x.rule, x.severity) for x in check(services(tmp_path, gw=f"ghcr.io/berriai/litellm{tag}"))] == [("G022", MED)]


def test_the_version_of_the_env_file_counts_and_not_the_default(tmp_path):
    p = services(tmp_path, gw="ghcr.io/berriai/litellm:${LITELLM_TAG:-v1.115.1}")
    assert check(p) == []
    (tmp_path / ".env").write_text("LITELLM_TAG=v1.112.2\n")
    assert rules(check(p)) == {"G021"}


@pytest.mark.parametrize("version,target", [("1.108.31", "1.108.34"), ("1.112.2", "1.112.9"), ("1.113.5", "1.113.7"), ("1.114.0", "1.114.1"), ("1.90.0", "1.108.34")])
def test_the_advice_is_not_a_version_with_an_advisory(tmp_path, version, target):
    data = vulnerability_records.load()
    assert vulnerability_records.advice("LiteLLM", version, data).startswith(f"升级目标 {target}，在数据中没有匹配的公告")
    assert target in check(services(tmp_path, gw=f"ghcr.io/berriai/litellm:v{version}"))[0].evidence


def test_the_repository_check_gives_the_same_answer(tmp_path, person):
    services(tmp_path, gw="ghcr.io/berriai/litellm:v1.108.31")
    code, out = person("configuration-checks", "repository", str(tmp_path), "--fail-on", "high")
    assert code == 2 and "升级目标 1.108.34" in out and "1.112.2" not in out


@pytest.mark.parametrize("image,rule", [
    ("portkeyai/gateway:1.13.0", "V001"), ("ghcr.io/agentgateway/agentgateway:v1.7.3", "V001"), ("ghcr.io/agentgateway/agentgateway:v1.8.0-rc.1", "V001"), ("ghcr.io/ibm/mcp-context-forge:v1.0.7", "V001"),
    ("ghcr.io/ibm/mcp-context-forge:v1.0.0-RC2", "V001"), ("portkeyai/gateway:latest", "G022"), ("ghcr.io/agentgateway/agentgateway:latest", "G022"), ("mcpgateway/mcpgateway", "G022")])
def test_the_version_of_each_other_gateway_is_compared(tmp_path, image, rule):
    p = services(tmp_path, gw="ghcr.io/berriai/litellm:v1.115.1", other=image)
    assert rule in rules(check(p))


def test_a_vulnerable_gateway_alone_is_a_finding_and_not_an_error(tmp_path):
    assert rules(check(services(tmp_path, gw="ghcr.io/ibm/mcp-context-forge:v1.0.0"))) == {"V001"}


def test_other_gateways_without_an_advisory_pass_and_the_result_says_what_was_looked_at(tmp_path):
    p = services(tmp_path, gw="ghcr.io/berriai/litellm:v1.115.1", a="ghcr.io/agentgateway/agentgateway:v1.8.0", c="ghcr.io/ibm/mcp-context-forge:v1.1.4")
    f, notes = gateway_configuration.check(p, [])
    assert f == [] and any("只比较了版本" in n and "agentgateway" in n and "ContextForge" in n for n in notes)
    p.write_text(yaml.safe_dump({"services": {"p": {"image": "portkeyai/gateway:1.15.2", "environment": {"NODE_ENV": "production", "TRUSTED_CUSTOM_HOSTS": "a.example"}}}}))
    assert check(p) == []


def test_an_unreadable_file_with_one_of_the_other_gateways_goes_to_a_person(tmp_path):
    services(tmp_path, gw="ghcr.io/berriai/litellm:v1.115.1")
    (tmp_path / "b.yaml").write_text("services:\n  a:\n    image: ghcr.io/agentgateway/agentgateway:{{ tag }}\n   b: [\n")
    assert {(x.rule, x.file) for x in check(tmp_path)} == {("G036", "b.yaml")}


# ---------- the advisories of the projects beside the OSV data ----------

def test_an_update_from_osv_does_not_lose_the_advisories_of_the_projects():
    mine = {"source": "x", "date": json.loads(vulnerability_records.SHIPPED.read_text("utf-8"))["date"][:10] + "T23:59:59+00:00", "vulns": [
        {"component": "LiteLLM", "id": "GHSA-6g5v-v6mm-qqfv", "severity": 0, "ranges": [["0", "1.108.33", None]], "summary": "OSV has one branch only"},
        {"component": "LiteLLM", "id": "GHSA-3j2q-w3f4-h3qp", "severity": 3, "ranges": [["0", "1.200.0", None]], "summary": "OSV has a wider range"}]}
    target = state_files.path("ai_vulns.json")
    target.write_text(json.dumps(mine))
    hits = lambda v: {x["id"]: x for x in vulnerability_records.match("LiteLLM", v, vulnerability_records.load())}
    assert hits("1.112.2")["GHSA-6g5v-v6mm-qqfv"]["severity"] == 4
    # The project says 1.115.1 is repaired and a reviewed database says it is not: a person decides
    assert {i: (x["severity"], x["disputed"]) for i, x in hits("1.115.1").items()} == {"GHSA-3j2q-w3f4-h3qp": (2, "GHSA-3j2q-w3f4-h3qp")}


def test_every_advisory_of_the_table_can_be_compared():
    table = vulnerability_records.gateway_table()
    known = [v for vs in vulnerability_records.load()["by"].values() for v in vs]
    assert {v["component"] for v in table["vulns"]} == {"LiteLLM", "Portkey", "agentgateway", "ContextForge"} and len({v["id"] for v in table["vulns"]}) == len(table["vulns"])
    for v in table["vulns"]:
        assert 1 <= v["severity"] <= 4 and v["ranges"] and v["summary"] and sum(x["id"] == v["id"] for x in known) == 1
        for low, fixed, _ in v["ranges"]:  # the version that repairs it is not in it, and the one before is
            c, order = v["component"], vulnerability_records.components()[v["component"]].order
            assert not vulnerability_records.affected(fixed, v, order), (c, v["id"], fixed)
            assert low == "0" or vulnerability_records.affected(low, v, order)


@pytest.mark.parametrize("advisory", [{"affected": []}, {"affected": [["0", "soon"]]}, {"affected": [["2.0.0", "1.0.0"]]}, {"severity": "bad"}, {"id": None}])
def test_an_advisory_that_cannot_be_compared_is_an_error(tmp_path, advisory):
    p = tmp_path / "own.yaml"
    p.write_text(yaml.safe_dump({"as_of": date(2026, 12, 26), "stale_after_days": 30, "advisories": {"LiteLLM": [{"id": "GHSA-x", "severity": "high", "affected": [["0", "2.0.0"]], "summary": "x"} | advisory]}}))
    with pytest.raises(ValueError, match="own.yaml"):
        vulnerability_records.gateway_table(p)


def test_an_own_table_adds_to_the_shipped_one(tmp_path, person):
    own = tmp_path / "own.yaml"
    own.write_text(yaml.safe_dump({"as_of": date(2026, 12, 26), "stale_after_days": 30, "advisories": {"LiteLLM": [{"id": "OURS-1", "severity": "critical", "affected": [["1.115.0", "1.115.9"]], "summary": "x"}]}}))
    see = lambda v, *more: person("configuration-checks", "model-gateway", str(services(tmp_path / "gw", gw=f"ghcr.io/berriai/litellm:{v}")), *more)
    (tmp_path / "gw").mkdir()
    assert see("v1.115.1")[0] == 0
    code, out = see("v1.115.1", "--versions", str(own))
    assert code == 2 and "升级目标 1.115.9" in out and "own.yaml" in out
    assert see("v1.112.2", "--versions", str(own))[0] == 2, "an own table does not switch a published advisory off"


@pytest.mark.parametrize("late", [False, True])
def test_the_checks_say_when_the_advisories_of_the_projects_are_old(tmp_path, monkeypatch, late):
    as_of = vulnerability_records.gateway_table()["as_of"]
    monkeypatch.setattr(vulnerability_records, "today", lambda: as_of + timedelta(31 if late else 30))
    p = services(tmp_path, gw="ghcr.io/berriai/litellm:v1.115.1")
    said = lambda notes: any("项目公告" in n and "没有更新" in n for n in notes)
    assert said(gateway_configuration.check(p, [])[1]) == late
    assert said(component_vulnerabilities.check(p, vulnerability_records.load())[1]) == late
    (tmp_path / "requirements.txt").write_text("vllm==0.6.0\n")
    assert not said(component_vulnerabilities.check(tmp_path / "requirements.txt", vulnerability_records.load())[1]), "it says nothing about other components"


# ---------- settings in the database ----------

@pytest.mark.parametrize("value,hit", [("True", True), ("true", True), (" TRUE ", True), ("${DB_MODELS:-True}", True), ("${DB_MODELS}", True), ("False", False), ("", False), ("${DB_MODELS:-false}", False)])
def test_a_container_that_reads_its_settings_from_the_database_goes_to_a_person(tmp_path, value, hit):
    p = tmp_path / "compose.yaml"
    p.write_text(yaml.safe_dump({"services": {"gw": {"image": "ghcr.io/berriai/litellm:v1.115.1", "environment": {**SAFE, "STORE_MODEL_IN_DB": value}}}}))
    assert [(x.rule, x.severity) for x in check(p)] == [("G019", MED)] * hit


def test_the_same_in_a_list_and_in_kubernetes(tmp_path):
    p = tmp_path / "compose.yaml"
    p.write_text(yaml.safe_dump({"services": {"gw": {"image": "ghcr.io/berriai/litellm:v1.115.1", "environment": ["STORE_MODEL_IN_DB=True", *(f"{k}={v}" for k, v in SAFE.items())]}}}))
    assert rules(check(p)) == {"G019"}
    for e in ({"value": "True"}, {"valueFrom": {"configMapKeyRef": {"name": "a", "key": "b"}}}):
        env = [{"name": k, "value": v} for k, v in SAFE.items()] + [{"name": "STORE_MODEL_IN_DB", **e}]
        p.write_text(yaml.safe_dump({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "gw"}, "spec": {"containers": [{"name": "a", "image": "ghcr.io/berriai/litellm:v1.115.1", "env": env}]}}))
        assert rules(check(p)) == {"G019"}


@pytest.mark.parametrize("value,hit", [(True, True), ("true", True), (1, True), ("os.environ/STORE_MODEL_IN_DB", True), (False, False), (None, False), ("False", False)])
def test_a_configuration_that_moves_to_the_database_goes_to_a_person(value, hit):
    d = GOOD | {"general_settings": GOOD["general_settings"] | {"store_model_in_db": value}}
    assert [(x.rule, x.severity) for x in gateway_configuration.litellm(d, yaml.safe_dump(d), "f", [])] == [("G019", MED)] * hit


# ---------- MCP servers behind LiteLLM ----------

def mcp(*, scanner=True, **servers):
    if scanner:
        pytest.importorskip("component_trust")
    d = GOOD | {"mcp_servers": servers}
    return gateway_configuration.litellm(d, yaml.safe_dump(d), "f", [])


REMOTE = {"url": "https://mcp.example.com/mcp", "transport": "http", "auth_type": "bearer_token", "auth_value": "os.environ/GITHUB_TOKEN", "access_groups": ["dev"]}
LOCAL = {"transport": "stdio", "command": "npx", "args": ["-y", "@acme/notes-mcp@1.2.3"], "env": {"NOTES_TOKEN": "os.environ/NOTES_TOKEN"}}


def test_normal_mcp_servers_pass():
    assert mcp(github=REMOTE, notes=LOCAL, open={"url": "https://mcp.example.com/mcp", "allow_all_keys": False}) == []


@pytest.mark.parametrize("server,found", [
    ({**LOCAL, "args": ["-y", "some-shell-mcp"]}, {("M001", MED)}), ({**REMOTE, "url": "http://mcp.example.com/mcp"}, {("M002", HIGH)}), ({**REMOTE, "auth_value": "a-long-plain-value"}, {("M003", HIGH)}),
    ({**REMOTE, "static_headers": {"X-API-Key": "a-long-plain-value"}}, {("M003", HIGH)}), ({**REMOTE, "allow_all_keys": True}, {("G039", MED)}), ({**REMOTE, "auth_type": "true_passthrough"}, {("G038", MED)}),
    ({**LOCAL, "auth_type": "true_passthrough"}, {("G038", HIGH)}), ({"url": "https://a.example.com", "auth_type": "oauth2", "delegate_auth_to_upstream": True}, {("G038", MED)})])
def test_one_mistake_in_an_mcp_server(server, found):
    assert {(x.rule, x.severity) for x in mcp(one=server)} == found


def test_an_mcp_finding_names_the_server_and_prints_no_secret():
    secret = "Zx9-not-to-be-seen"
    f = mcp(github={**REMOTE, "url": f"http://user:{secret}@mcp.example.com/mcp?key={secret}", "auth_value": secret, "static_headers": {"X-API-Key": secret}},
            notes={"command": "npx", "args": ["some-mcp", "--api-key", secret, f"--token={secret}"], "env": {"NOTES_SECRET": secret, "LD_PRELOAD": "/tmp/x.so"}})
    assert {"M001", "M002", "M003", "M007"} <= rules(f) and secret not in str(f) and all(x.evidence.startswith(("github: ", "notes: ")) and x.line > 1 for x in f)


def test_without_component_trust_the_servers_go_to_a_person(monkeypatch):
    monkeypatch.setitem(__import__("sys").modules, "component_trust", None)
    (f,) = mcp(scanner=False, notes={**LOCAL, "args": ["-y", "some-shell-mcp"]})
    assert (f.rule, f.severity) == ("G037", MED) and "notes" in f.evidence and "component-trust" in f.evidence
    assert rules(mcp(scanner=False, notes={**LOCAL, "allow_all_keys": True})) == {"G037", "G039"}


def test_a_gateway_for_mcp_only_is_read_too(tmp_path):
    pytest.importorskip("component_trust")
    p = tmp_path / "config.yaml"
    p.write_text(yaml.safe_dump({"general_settings": GOOD["general_settings"], "mcp_servers": {"one": {**REMOTE, "allow_all_keys": True}}}))
    assert rules(check(p)) == {"G039"}


def test_the_repository_check_reads_the_servers_too(tmp_path, person):
    pytest.importorskip("component_trust")
    (tmp_path / "config.yaml").write_text(yaml.safe_dump(GOOD | {"mcp_servers": {"one": {**LOCAL, "args": ["-y", "some-shell-mcp"], "auth_type": "true_passthrough"}}}))
    code, out = person("configuration-checks", "repository", str(tmp_path), "--fail-on", "medium")
    assert code == 2 and "M001" in out and "G038" in out


@pytest.mark.parametrize("value,found", [("True", True), ("False", False)])
def test_a_gateway_in_the_second_pod_of_a_manifest_is_read(tmp_path, value, found):
    pod = lambda env: {"spec": {"containers": [{"name": "c", "image": "ghcr.io/berriai/litellm:v1.115.1", "env": env}]}}
    (tmp_path / "ray.yaml").write_text(yaml.safe_dump({"apiVersion": "ray.io/v1", "kind": "RayCluster", "metadata": {"name": "w"}, "spec": {
        "headGroupSpec": {"template": pod([])},
        "workerGroupSpecs": [{"groupName": "g", "template": pod([{"name": "STORE_MODEL_IN_DB", "value": value}])}]}}), "utf-8")
    assert ("G019" in rules(gateway_configuration.check(tmp_path, [])[0])) is found

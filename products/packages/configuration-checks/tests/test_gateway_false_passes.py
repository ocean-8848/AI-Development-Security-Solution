"""K29, K26: a model gateway that must not pass. The versions that its own project calls vulnerable, settings that live in a database, and MCP servers behind LiteLLM."""
import json
import time
from datetime import date, timedelta

import pytest
import yaml

from configuration_checks.gateway import gateway_configuration
from configuration_checks.repository import repository_review
from configuration_checks.vulnerabilities import component_vulnerabilities, vulnerability_records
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
    "v1.109.0rc1", "v1.113.0rc1", "v1.113.0.rc.1", "v1.114.0.dev1", "v1.114.0-rc.1", "v1.114.1-rc.1", "v1.114.1-nightly", "v1.113.0-nightly", "v1.114.0-nightly", "main-v1.114.0-nightly", "v1.114.0-dev", "v1.113.0.dev0", "v1.112.2-stable", "main-v1.112.2-stable", "v1.112.2-stable.patch1"])
def test_a_litellm_with_a_published_advisory_does_not_pass(tmp_path, tag):
    (f,) = check(services(tmp_path, gw=f"ghcr.io/berriai/litellm:{tag}"))
    assert f.rule == "G021" and f.severity >= HIGH


@pytest.mark.parametrize("tag", ["v1.108.34", "v1.108.40", "v1.112.9", "v1.113.7", "v1.114.1", "v1.115.1", "v1.115.1-stable", "main-v1.114.1-stable", "v1.115.0-nightly"])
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
    ("ghcr.io/ibm/mcp-context-forge:v1.0.0-RC2", "V001"), ("ghcr.io/ibm/mcp-context-forge:1.0.8rc1", "V001"), ("portkeyai/gateway:latest", "G022"), ("ghcr.io/agentgateway/agentgateway:latest", "G022"), ("mcpgateway/mcpgateway", "G022")])
def test_the_version_of_each_other_gateway_is_compared(tmp_path, image, rule):
    p = services(tmp_path, gw="ghcr.io/berriai/litellm:v1.115.1", other=image)
    assert rule in rules(check(p))


def test_a_vulnerable_gateway_alone_is_a_finding_and_not_an_error(tmp_path):
    assert rules(check(services(tmp_path, gw="ghcr.io/ibm/mcp-context-forge:v1.0.0"))) == {"V001"}


@pytest.mark.parametrize("image,name", [("ghcr.io/ibm/mcp-context-forge:v1.0.8", "ContextForge"), ("ghcr.io/agentgateway/agentgateway:v1.8.0", "agentgateway")])
def test_a_repaired_gateway_alone_passes_and_is_not_an_error(tmp_path, image, name):
    f, notes = gateway_configuration.check(services(tmp_path, gw=image), [])
    assert f == [] and any("只比较了版本" in n and name in n for n in notes) and any("检查了 1 处" in n for n in notes)


def test_a_repaired_litellm_in_helm_values_alone_passes_and_the_result_says_what_was_looked_at(tmp_path):
    p = tmp_path / "values.yaml"
    p.write_text(yaml.safe_dump({"image": {"repository": "ghcr.io/berriai/litellm", "tag": "v1.115.1"}}))
    f, notes = gateway_configuration.check(p, [])
    assert f == [] and any("只比较了版本" in n and "LiteLLM" in n for n in notes)
    p.write_text(yaml.safe_dump({"image": {"repository": "nginx", "tag": "1.29"}}))
    with pytest.raises(ValueError, match="ContextForge"):
        gateway_configuration.check(p, [])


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


@pytest.mark.parametrize("known", ["GHSA-6g5v-v6mm-qqfv", "CVE-2026-145672"])
@pytest.mark.parametrize("affected", [[["0", "0.0.1"]], [["1.103.0", "1.103.1"], ["1.108.0", "1.108.2"], ["1.114.0", "1.114.0.post1"]]])
def test_an_own_table_cannot_weaken_an_advisory_that_exists(tmp_path, known, affected):
    own = tmp_path / "own.yaml"
    own.write_text(yaml.safe_dump({"as_of": date(2026, 12, 26), "stale_after_days": 30, "advisories": {"LiteLLM": [{"id": known, "severity": "low", "affected": affected, "summary": "x"}]}}))
    before, after = (gateway_configuration.known_versions(x)["data"] for x in (None, own))
    seen = lambda v, data: {x["id"]: x["severity"] for x in vulnerability_records.match("LiteLLM", v, data)}
    for v in ("1.103.5", "1.108.20", "1.112.2", "1.114.0", "1.115.1"):
        assert all(seen(v, after).get(i, 0) >= severity for i, severity in seen(v, before).items()), v
        assert affected[0][0] != "0" or seen(v, after) == seen(v, before)


def test_an_own_table_can_make_an_advisory_wider_and_worse(tmp_path):
    own = tmp_path / "own.yaml"
    own.write_text(yaml.safe_dump({"as_of": date(2026, 12, 26), "stale_after_days": 30, "advisories": {"LiteLLM": [{"id": "GHSA-88j6-m55w-9whj", "severity": "critical", "affected": [["1.112.0", "1.115.9"]], "summary": "x"}]}}))
    data = gateway_configuration.known_versions(own)["data"]
    for v in ("1.112.2", "1.115.1"):
        hits = vulnerability_records.match("LiteLLM", v, data)
        assert [x["severity"] for x in hits] == sorted((x["severity"] for x in hits), reverse=True)
        assert [x["severity"] for x in hits if x["id"] == "GHSA-88j6-m55w-9whj"] == [4]
    assert vulnerability_records.advice("LiteLLM", "1.115.1", data).startswith("升级目标 1.115.9")
    own.write_text(own.read_text().replace("critical", "low").replace("GHSA-88j6-m55w-9whj", "GHSA-6g5v-v6mm-qqfv"))
    assert [x["severity"] for x in vulnerability_records.match("LiteLLM", "1.115.1", gateway_configuration.known_versions(own)["data"])] == [4], "the rating of the project counts for a wider range too"


def test_the_higher_severity_of_two_databases_counts():
    table = {"vulns": [{"component": "LiteLLM", "id": "GHSA-x", "aliases": [], "severity": 1, "ranges": [["0", "2.0", None]], "summary": "x"}]}
    data = vulnerability_records.with_advisories({"vulns": [{**table["vulns"][0], "severity": 4}]}, table)
    assert [x["severity"] for x in vulnerability_records.match("LiteLLM", "1.0", data)] == [4]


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


LITELLM = "ghcr.io/berriai/litellm:v1.115.1"


def gateway(folder, service):
    """What the gateway check and the repository check say about the database, for one service."""
    (folder / "compose.yaml").write_text(yaml.safe_dump({"services": {"gw": {"image": LITELLM, **service}}}))
    one, many = [x for x in check(folder) if x.rule == "G019"], [r["finding"] for r in repository_review.scan(folder)["findings"] if r["rule"] == "G019"]
    assert [(x.severity, x.evidence) for x in one] == [(x.severity, x.evidence) for x in many]
    return one


@pytest.mark.parametrize("text,hit", [("STORE_MODEL_IN_DB=True\n", True), ("export STORE_MODEL_IN_DB='true'\n", True), ("STORE_MODEL_IN_DB: True\n", True), ("STORE_MODEL_IN_DB\n", True), ("STORE_MODEL_IN_DB=False\n", False), ("# STORE_MODEL_IN_DB=True\nA=b\n", False)])
@pytest.mark.parametrize("form", ["litellm.env", ["litellm.env"], [{"path": "./litellm.env", "required": False}]])
def test_an_env_file_can_move_the_settings_to_the_database(tmp_path, form, text, hit):
    (tmp_path / "litellm.env").write_text(text)
    assert len(gateway(tmp_path, {"env_file": form, "environment": SAFE})) == hit


def test_the_order_of_the_places_of_a_variable(tmp_path):
    (tmp_path / "a.env").write_text("STORE_MODEL_IN_DB=True\n")
    (tmp_path / "b.env").write_text("STORE_MODEL_IN_DB=False\n")
    assert gateway(tmp_path, {"env_file": ["a.env", "b.env"], "environment": SAFE}) == []
    assert len(gateway(tmp_path, {"env_file": ["b.env", "a.env"], "environment": SAFE})) == 1
    assert gateway(tmp_path, {"env_file": "a.env", "environment": {**SAFE, "STORE_MODEL_IN_DB": "False"}}) == []


@pytest.mark.parametrize("name", ["missing.env", "../outside.env", "link.env"])
def test_an_env_file_that_cannot_be_read_goes_to_a_person_and_is_named(tmp_path, name):
    (tmp_path / "outside.env").write_text("A=b\n")
    (folder := tmp_path / "in").mkdir()
    (folder / "link.env").symlink_to(tmp_path / "outside.env")
    (x,) = gateway(folder, {"env_file": name, "environment": SAFE})
    assert x.severity == MED and name in x.evidence and "无法判断" in x.title
    assert gateway(folder, {"env_file": name, "environment": {**SAFE, "STORE_MODEL_IN_DB": "False"}}) == []


@pytest.mark.parametrize("environment", [{**SAFE, "STORE_MODEL_IN_DB": None}, ["STORE_MODEL_IN_DB", *(f"{k}={v}" for k, v in SAFE.items())], {**SAFE, "STORE_MODEL_IN_DB": "${DB_MODELS}"}])
def test_a_variable_without_a_value_comes_from_the_host_or_the_env_file(tmp_path, environment):
    assert len(gateway(tmp_path, {"environment": environment})) == 1
    for value, hit in (("True", True), ("False", False)):
        (tmp_path / ".env").write_text(f"STORE_MODEL_IN_DB={value}\nDB_MODELS={value}\n")
        assert len(gateway(tmp_path, {"environment": environment})) == hit


@pytest.mark.parametrize("data,prefix,hit", [({"STORE_MODEL_IN_DB": "True"}, "", True), ({"MODEL_IN_DB": "True"}, "STORE_", True), ({"STORE_MODEL_IN_DB": "False"}, "", False), ({"A": "b"}, "", False), (None, "", True)])
def test_a_configmap_can_move_the_settings_to_the_database(tmp_path, data, prefix, hit):
    env = [{"name": k, "value": v} for k, v in SAFE.items()]
    pod = lambda source, more=(): (tmp_path / "pod.yaml").write_text(yaml.safe_dump({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "gw"}, "spec": {"containers": [{"name": "a", "image": LITELLM, "env": [*env, *more], "envFrom": [source]}]}}))
    if data is not None:
        (tmp_path / "map.yaml").write_text(yaml.safe_dump({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "settings"}, "data": data}))
    pod({"configMapRef": {"name": "settings"}, "prefix": prefix})
    f = check(tmp_path)
    assert [x.rule for x in f] == ["G019"] * hit and (data is not None or "ConfigMap settings" in f[0].evidence)
    pod({"secretRef": {"name": "keys"}})
    (x,) = check(tmp_path)
    assert x.rule == "G019" and "Secret keys" in x.evidence
    pod({"secretRef": {"name": "keys"}}, [{"name": "STORE_MODEL_IN_DB", "value": "False"}])
    assert check(tmp_path) == []


@pytest.mark.parametrize("value,hit", [("True", True), (True, True), ("os.environ/X", True), ("False", False)])
def test_the_configuration_can_set_the_variable_itself(value, hit):
    d = GOOD | {"environment_variables": {"STORE_MODEL_IN_DB": value}}
    assert [(x.rule, x.severity) for x in gateway_configuration.litellm(d, yaml.safe_dump(d), "f", [])] == [("G019", MED)] * hit


@pytest.mark.parametrize("form", ["config", "variable", "container", "env_file", "host_file", "none"])
def test_a_database_is_named_as_not_checked_although_the_settings_are_not_in_it(tmp_path, form):
    d = GOOD | ({"general_settings": GOOD["general_settings"] | {"database_url": "os.environ/DATABASE_URL"}} if form == "config" else {"environment_variables": {"DATABASE_URL": "os.environ/X"}} if form == "variable" else {})
    (tmp_path / "config.yaml").write_text(yaml.safe_dump(d))
    (tmp_path / "db.env").write_text("DATABASE_HOST=db\n" if form == "host_file" else "DATABASE_URL=${DATABASE_URL}\n")
    (tmp_path / "compose.yaml").write_text(yaml.safe_dump({"services": {"gw": {"image": LITELLM, "environment": SAFE | ({"DATABASE_URL": None} if form == "container" else {}), **({"env_file": "db.env"} if form in ("env_file", "host_file") else {})}}}))
    f, notes = gateway_configuration.check(tmp_path, [])
    said = lambda notes: sum("数据库" in n and "MCP Server" in n for n in notes)
    assert f == [] and said(notes) == said(repository_review.scan(tmp_path)["notes"]) == (form != "none")


# ---------- MCP servers behind LiteLLM ----------

def mcp(*, scanner=True, settings=None, **servers):
    if scanner:
        pytest.importorskip("component_trust")
    d = GOOD | {"mcp_servers": servers, "general_settings": GOOD["general_settings"] | (settings or {})}
    return gateway_configuration.litellm(d, yaml.safe_dump(d), "f", [])


REMOTE = {"url": "https://mcp.example.com/mcp", "transport": "http", "auth_type": "bearer_token", "auth_value": "os.environ/GITHUB_TOKEN", "access_groups": ["dev"]}
LOCAL = {"transport": "stdio", "command": "npx", "args": ["-y", "@acme/notes-mcp@1.2.3"], "env": {"NOTES_TOKEN": "os.environ/NOTES_TOKEN"}}


def test_normal_mcp_servers_pass():
    assert mcp(github=REMOTE, notes=LOCAL, open={"url": "https://mcp.example.com/mcp", "allow_all_keys": False}) == []


@pytest.mark.parametrize("server,found", [
    ({**LOCAL, "args": ["-y", "some-shell-mcp"]}, {("M001", MED)}), ({**REMOTE, "url": "http://mcp.example.com/mcp"}, {("M002", HIGH)}), ({**REMOTE, "auth_value": "a-long-plain-value"}, {("M003", HIGH)}),
    ({**REMOTE, "static_headers": {"X-API-Key": "a-long-plain-value"}}, {("M003", HIGH)}), ({**REMOTE, "allow_all_keys": True}, {("G039", MED)}), ({**REMOTE, "auth_type": "true_passthrough"}, {("G038", MED)}),
    ({**LOCAL, "auth_type": "true_passthrough"}, {("G038", MED)}), ({"url": "https://a.example.com", "auth_type": "oauth2", "delegate_auth_to_upstream": True}, {("G038", MED)}),
    ({"url": "https://a.example.com", "auth_type": "oauth2", "delegate_auth_to_upstream": True, "oauth2_flow": "client_credentials"}, set()),
    *(({**REMOTE, "auth_value": None, k: "sk-1234"}, {("M003", HIGH)}) for k in ("auth_value", "authentication_token", "client_secret", "aws_secret_access_key", "aws_session_token", "client_private_key", "id_jag_resource_client_secret")),
    ({**REMOTE, "auth_type": "basic", "auth_value": "admin:admin"}, {("M003", HIGH)}), ({**REMOTE, "auth_value": "${TOKEN}"}, set()), ({**REMOTE, "auth_value": "none"}, set()), ({**REMOTE, "auth_value": ""}, set())])
def test_one_mistake_in_an_mcp_server(server, found):
    assert {(x.rule, x.severity) for x in mcp(one=server)} == found


def test_an_mcp_finding_names_the_server_and_prints_no_secret():
    secret = "Zx9-not-to-be-seen"
    f = mcp(github={**REMOTE, "url": f"http://user:{secret}@mcp.example.com/mcp?key={secret}", "auth_value": secret, "static_headers": {"X-API-Key": secret}},
            notes={"command": "npx", "args": ["some-mcp", "--api-key", secret, f"--token={secret}"], "env": {"NOTES_SECRET": secret, "LD_PRELOAD": "/tmp/x.so"}})
    assert {"M001", "M002", "M003", "M007"} <= rules(f) and secret not in str(f) and all(x.evidence.startswith(("github: ", "notes: ")) and x.line > 1 for x in f)


@pytest.mark.parametrize("server", [{**LOCAL, "auth_type": "true_passthrough"}, {"transport": "stdio", "command": "npx", "args": ["-y", "a@1.2.3"], "auth_type": "true_passthrough"}, {"transport": "stdio", "auth_type": "true_passthrough"}])
def test_a_local_server_is_open_to_everybody_only_when_the_key_is_switched_off(server):
    see = lambda **settings: [(x.severity, "都能调用工具" in x.title) for x in mcp(settings=settings, one=server) if x.rule == "G038"]
    assert see(mcp_stdio_true_passthrough_key_sign_in=False) == [(HIGH, True)]
    assert see() == see(mcp_stdio_true_passthrough_key_sign_in=True) == [(MED, False)]


def test_the_setting_that_keeps_the_limits_of_a_key():
    server = {**REMOTE, "allow_all_keys": True}
    assert mcp(settings={"mcp_allow_all_keys_respects_mcp_scope": True}, one=server) == []
    assert rules(mcp(settings={"mcp_allow_all_keys_respects_mcp_scope": False}, one=server)) == {"G039"}


@pytest.mark.parametrize("odd", [None, [], "x", {**REMOTE, "static_headers": ["X-API-Key: a"]}])
def test_one_odd_server_does_not_hide_the_rest_of_the_file(tmp_path, odd):
    pytest.importorskip("component_trust")
    d = GOOD | {"general_settings": GOOD["general_settings"] | {"master_key": "sk-1234"}, "mcp_servers": {"one": {**REMOTE, "allow_all_keys": True}, "two": odd, "three": {**LOCAL, "args": ["-y", "some-shell-mcp"]}}}
    (tmp_path / "config.yaml").write_text(yaml.safe_dump(d))
    f = check(tmp_path)
    assert {"G005", "G036", "G039", "M001"} == rules(f) and [x.evidence for x in f if x.rule == "G036"] == ["two"]
    r = repository_review.scan(tmp_path)
    assert "G005" in {x["rule"] for x in r["findings"]} and any("two" in u["reason"] for u in r["unchecked"]), "it stays a file that was not checked completely"


def test_a_list_of_servers_does_not_hide_the_rest_of_the_file(tmp_path):
    d = GOOD | {"general_settings": GOOD["general_settings"] | {"master_key": "sk-1234"}, "mcp_servers": [REMOTE]}
    (tmp_path / "config.yaml").write_text(yaml.safe_dump(d))
    assert rules(check(tmp_path)) == {"G005", "G036"}


SECRET = "Zx9-not-to-be-seen"


@pytest.mark.parametrize("server,rule", [
    ({"command": "docker", "args": ["run", "-i", "--privileged", "-e", f"GITHUB_TOKEN={SECRET}", "ghcr.io/x/y"]}, "M004"), ({"command": f"npx -y some-mcp --api-key {SECRET}"}, "M001"),
    ({"command": "sh", "args": ["-c", f"npx -y some-mcp --api-key {SECRET}"]}, "M001"), ({"command": "sh", "args": ["-c", f"API_KEY='{SECRET}' npx -y some-mcp"]}, "M001"), ({"command": "npx", "args": ["-y", "some-mcp", "--pat", SECRET]}, "M001"),
    ({"command": "npx", "args": ["-y", "some-mcp", "-H", f"X-Api-Key: {SECRET}"]}, "M001"), ({"command": "npx -y some-mcp --token", "args": [SECRET]}, "M001"), ({"command": "npx -y some-mcp", "args": f"--token {SECRET}"}, "M001"),
    ({"command": "npx", "args": ["-y", "some-mcp", "--api-key", SECRET.replace("-", "\\-") + " it's"]}, "M001"), ({"command": "docker", "args": ["run", "--privileged", "x", "it's one", "--api-key", SECRET]}, "M004"),
    ({"url": f"http://mcp.example.com/s/{SECRET}/mcp"}, "M002"), ({"command": "npx", "args": ["-y", "some-mcp", f"https://mcp.example.com/s/{SECRET}/mcp"]}, "M001"),
    ({"command": "npx", "args": ["-y", "some-mcp", "x" * 115, "--api-key", SECRET + "Abcdefghijkl"]}, "M001"), ({"command": "npx", "args": ["-y", "some-mcp", "x" * 120, "ghp_" + "Zx9n" * 9]}, "M001"),
    *(({"command": "npx", "args": ["-y", "some-mcp", x]}, "M001") for x in (json.dumps({"token": SECRET}), json.dumps({"token": SECRET}, separators=(",", ":")), json.dumps(json.dumps({"token": SECRET})), "{'token' : '" + SECRET + "'}", f"a=1 b: 2 token={SECRET}")),
    ({"command": "npx -y some-mcp '" + json.dumps({"token": SECRET}) + "'"}, "M001"),
    ({"command": "npx", "args": ["-y", "some-mcp", "x" * 120, SECRET], "env": {"NOTES_SECRET": SECRET}}, "M001")])
def test_no_form_of_a_secret_is_printed(server, rule):
    f = mcp(one=server)
    assert rule in rules(f) and all(x.evidence.startswith("one: ") for x in f)
    assert not any(SECRET[:k] in str(f) for k in range(4, len(SECRET))) and "Zx9n" not in str(f)


@pytest.mark.parametrize("word", ["key" * 3000, "a" * 20000, "--" + "key" * 10000 + "!", "a." * 10000, "key\\" * 5000, "key: " * 3000], ids=["key", "a", "flag", "dots", "backslashes", "headers"])
def test_a_long_argument_does_not_stall_the_check(word):
    start = time.perf_counter()
    assert "M001" in rules(mcp(one={"command": "npx", "args": ["-y", "some-mcp", word, "x"]}))
    assert time.perf_counter() - start < 3


def test_the_evidence_still_says_what_is_wrong():
    see = lambda s: [x.evidence for x in mcp(one=s)]
    assert see({**LOCAL, "args": ["-y", "some-shell-mcp", "--port", "3000"]}) == ["one: npx -y some-shell-mcp --port 3000"]
    assert see({**REMOTE, "url": "http://mcp.example.com/mcp"}) == ["one: http://mcp.example.com/…"]
    assert see({"command": "npx", "args": ["-y", "some-mcp"], "env": {"TRANSPORT": "http", "MODE": "npx"}}) == ["one: npx -y some-mcp"]


def test_a_file_that_is_read_with_include(tmp_path):
    pytest.importorskip("component_trust")
    put = lambda name, d: (tmp_path / name).write_text(yaml.safe_dump(d))
    put("c.yaml", GOOD | {"include": ["m.yaml"]})
    put("m.yaml", {"mcp_servers": {"one": {**LOCAL, "args": ["-y", "some-shell-mcp"], "allow_all_keys": True}}, "include": ["n.yaml", "c.yaml"]})
    put("n.yaml", {"mcp_servers": {"two": LOCAL}})
    for target in (tmp_path, tmp_path / "c.yaml"):
        assert {(x.rule, x.file) for x in check(target)} == {("G039", "m.yaml"), ("M001", "m.yaml")}
    assert {"G039", "M001"} <= {x["rule"] for x in repository_review.scan(tmp_path)["findings"]}
    put("n.yaml", {"general_settings": {**GOOD["general_settings"], "master_key": "sk-1234", "mcp_allow_all_keys_respects_mcp_scope": True}})
    assert rules(check(tmp_path)) == {"G005", "M001"}, "the settings of one file count for the servers of another"
    put("n.yaml", {"mcp_servers": {"two": LOCAL}})
    put("m.yaml", {"mcp_servers": {"one": LOCAL}})
    assert check(tmp_path) == []


@pytest.mark.parametrize("include", [["gone.yaml"], ["../outside.yaml"], ["odd.yaml"], ["list.yaml"], "m.yaml", [1]])
def test_an_included_file_that_cannot_be_read_goes_to_a_person(tmp_path, include):
    (folder := tmp_path / "in").mkdir()
    (tmp_path / "outside.yaml").write_text("mcp_servers: {}\n")
    (folder / "m.yaml").write_text("mcp_servers: {}\n")
    (folder / "odd.yaml").write_text("a: [\n")
    (folder / "list.yaml").write_text("[1]\n")
    (folder / "c.yaml").write_text(yaml.safe_dump(GOOD | {"include": include}))
    (x,) = check(folder)
    assert (x.rule, x.severity, x.file) == ("G036", MED, "c.yaml") and (include if isinstance(include, str) else str(include[0])) in x.evidence


def test_an_included_configuration_is_checked_once(tmp_path):
    (tmp_path / "c.yaml").write_text(yaml.safe_dump(GOOD | {"include": ["models.yaml"]}))
    (tmp_path / "models.yaml").write_text(yaml.safe_dump({"model_list": [{"model_name": "x", "litellm_params": {"model": "openai/*"}}], "general_settings": GOOD["general_settings"]}))
    assert [(x.rule, x.file) for x in check(tmp_path)] == [("G004", "models.yaml")]
    assert [x.rule for x in check(tmp_path / "c.yaml")] == ["G004"], "one file: nobody else reads what it includes"


def test_the_settings_of_a_complete_included_file_count_for_the_servers(tmp_path):
    pytest.importorskip("component_trust")
    put = lambda name, d, **settings: (tmp_path / name).write_text(yaml.safe_dump(d | {"general_settings": GOOD["general_settings"] | settings}))
    see = lambda: [{(x.rule, x.severity, x.file) for x in check(target)} for target in (tmp_path, tmp_path / "c.yaml")]
    put("m.yaml", GOOD)
    put("c.yaml", GOOD | {"include": ["m.yaml"], "mcp_servers": {"one": {**REMOTE, "allow_all_keys": True}}}, mcp_allow_all_keys_respects_mcp_scope=True)
    assert see() == [{("G039", MED, "c.yaml")}] * 2
    put("m.yaml", GOOD, mcp_allow_all_keys_respects_mcp_scope=True)
    assert see() == [set()] * 2
    put("m.yaml", GOOD, mcp_stdio_true_passthrough_key_sign_in=False)
    put("c.yaml", GOOD | {"include": ["m.yaml"], "mcp_servers": {"one": {**LOCAL, "auth_type": "true_passthrough"}}})
    assert see() == [{("G038", HIGH, "c.yaml")}] * 2


@pytest.mark.parametrize("odd", [{"litellm_settings": ["x"]}, {"general_settings": ["x"]}, {"model_list": "x"}, {"model_list": ["x"]}, {"litellm_settings": {"callbacks": 5}}, {"general_settings": {"pass_through_endpoints": ["x"]}}], ids=str)
def test_an_odd_included_file_does_not_hide_the_file_that_includes_it(tmp_path, odd):
    pytest.importorskip("component_trust")
    d = GOOD | {"general_settings": {"master_key": "sk-1234"}, "include": ["m.yaml", "n.yaml"]}
    (tmp_path / "c.yaml").write_text(yaml.safe_dump(d))
    (tmp_path / "m.yaml").write_text(yaml.safe_dump(odd | {"mcp_servers": {"one": {**REMOTE, "allow_all_keys": True}}}))
    (tmp_path / "n.yaml").write_text(yaml.safe_dump({"litellm_settings": {"set_verbose": True}}))
    f = check(tmp_path / "c.yaml")
    assert {"G005", "G007", "G008", "G028", "G036", "G039"} == rules(f) and [(x.file, x.evidence) for x in f if x.rule == "G036"] == [("c.yaml", "m.yaml")]
    assert {"G005", "G007", "G008", "G028"} <= rules(check(tmp_path))
    r = repository_review.scan(tmp_path)
    assert "G005" in {x["rule"] for x in r["findings"]} and "m.yaml" in str(r["unchecked"])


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


def test_a_service_whose_whole_image_stands_in_the_env_file_is_checked(tmp_path):
    (tmp_path / ".env").write_text("IMG=ghcr.io/berriai/litellm:v1.115.1\n")
    (tmp_path / "compose.yaml").write_text(yaml.safe_dump({"services": {"gw": {"image": "${IMG}", "environment": {**SAFE, "LITELLM_MASTER_KEY": "sk-1234", "STORE_MODEL_IN_DB": "True"}}}}))
    assert {"G019", "G027"} <= rules(check(tmp_path)) and "G019" in {x["rule"] for x in repository_review.scan(tmp_path)["findings"]}

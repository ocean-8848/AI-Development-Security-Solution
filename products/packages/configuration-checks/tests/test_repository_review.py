"""`configuration-checks repository`, and the rules that it added to K26 and K29."""
import json
import os
import re
import socket
from datetime import timedelta
from pathlib import Path

import pytest
import yaml

from configuration_checks.deployment import deployment_boundary
from configuration_checks.gateway import agentgateway_configuration, gateway_configuration
from configuration_checks.repository import repair_advice, repository_review
from configuration_checks.vulnerabilities import component_versions
from inspection_runtime.data_types import Severity
from inspection_runtime.state_store import Audit, today
from tool_testing.commands import start
from tool_testing.places import TOOLS

CANARY = "Zq7Kf93LmXw2Tb8RvN4c"
rules = lambda r: {f["rule"] for f in r["findings"]}
soon = lambda days=30: str(today() + timedelta(days=days))


def put(root: Path, files: dict) -> Path:
    for name, text in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text if isinstance(text, str) else yaml.safe_dump(text, sort_keys=False))
    return root


def compose(**svc) -> dict:
    return {"services": {"app": {"image": "x/app:1.2.3", "read_only": True, "cap_drop": ["ALL"], **svc}}}


def pod(c: dict | None = None, **spec) -> dict:
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p", "labels": {"a": "b"}}, "spec": {"containers": [{"name": "c", "image": "x/app:1.2.3", **(c or {})}], **spec}}


def run(*args) -> int:
    return start("configuration-checks", "repository", *map(str, args))


# ---------- find files by content ----------

def test_finds_each_kind_by_content(tmp_path):
    r = repository_review.scan(put(tmp_path, {
        "a/api.Dockerfile": "FROM x:latest\n", "deploy/stack.yml": compose(privileged=True), "ops/all.yaml": pod({"securityContext": {"privileged": True}}),
        "chart/Chart.yaml": "name: c\nversion: 1.0.0\n", "chart/values.yaml": {"image": {"repository": "x/y", "tag": "latest"}}, "chart/templates/d.yaml": "kind: {{ .Values.kind }}\n",
        "gw/settings.yaml": {"model_list": [{"model_name": "m", "litellm_params": {"model": "openai/gpt-4o"}}]}, "ci/build.yml": {"jobs": {"a": 1}}, "locale/en.yml": {"services": "Services"}}))
    assert r["checked"] == {"Dockerfile": 1, "Compose": 1, "Kubernetes 清单": 1, "Helm values": 1, "网关配置": 1}
    assert {"B001", "B010", "G004", "G005"} <= rules(r)
    assert [u for u in r["unchecked"]] == [{"file": "chart/templates", "reason": "1 个 Helm 模板。先运行 helm template，再检查结果", "template": True}]


def test_gateway_config_inside_a_configmap(tmp_path):
    body = yaml.safe_dump({"model_list": [{"model_name": "m", "litellm_params": {"model": "openai/gpt-4o"}}]})
    r = repository_review.scan(put(tmp_path, {"r.yaml": {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c"}, "data": {"config.yaml": body}}}))
    assert "G005" in rules(r)


def test_a_comment_does_not_make_a_template(tmp_path):
    text = "# {{ hidden }}\n" + yaml.safe_dump(pod({"securityContext": {"privileged": True}}))
    assert "B010" in rules(repository_review.scan(put(tmp_path, {"c/Chart.yaml": "name: c\n", "c/templates/p.yaml": text})))


# ---------- hostile input ----------

def test_links_pipes_and_size(tmp_path):
    out = put(tmp_path / "out", {"compose.yml": compose(privileged=True), "d/compose.yml": compose(privileged=True)})
    root = put(tmp_path / "repo", {"ok.yml": compose(), "big.yml": "services:\n" + "#" * 2_100_000, "bin.yml": "services:\0\n"})
    (root / "link.yml").symlink_to(out / "compose.yml")
    (root / "dir").symlink_to(out / "d")
    os.mkfifo(root / "pipe.yml")
    r = repository_review.scan(root)
    assert r["findings"] == [] and r["checked"] == {"Compose": 1}
    assert {u["file"] for u in r["unchecked"]} == {"link.yml", "dir", "pipe.yml", "big.yml", "bin.yml"}


def test_target_that_is_a_link_is_refused(tmp_path):
    put(tmp_path / "a", {"c.yml": compose()})
    (tmp_path / "b").symlink_to(tmp_path / "a")
    assert run(tmp_path / "b") == 3


@pytest.mark.parametrize("text", [
    "services: &a {x: *a}\n",
    "a: &a [x,x,x,x,x,x,x,x,x]\n" + "".join(f"{b}: &{b} [{','.join(['*' + a] * 9)}]\n" for a, b in zip("abcdefgh", "bcdefghi")) + "services: {x: {image: *i}}\n",
    "services: " + "[" * 5000 + "\n",
    "services: {x: {image: y, ports: !!python/object/apply:os.system ['true']}}\n: : :",
])
def test_broken_yaml_is_listed_and_the_rest_is_checked(tmp_path, text):
    r = repository_review.scan(put(tmp_path, {"bad.yml": text, "good.yml": compose(privileged=True)}))
    assert [u["file"] for u in r["unchecked"]] == ["bad.yml"] and "B010" in rules(r)


@pytest.mark.parametrize("change", [{"spec": []}, {"spec": {"containers": [1]}}, {"metadata": None}, {"spec": {"containers": {"a": 1}}}, {"metadata": {"name": "p", "labels": "x"}}])
def test_odd_manifest_does_not_hide_the_others(tmp_path, change):
    r = repository_review.scan(put(tmp_path, {"odd.yaml": pod() | change, "real.yaml": pod({"securityContext": {"privileged": True}})}))
    assert any(f["rule"] == "B010" and f["file"] == "real.yaml" for f in r["findings"])


def test_a_slow_file_is_stopped(tmp_path, monkeypatch):
    def slow(*_):
        try:
            while True:
                pass
        except Exception:  # a check that swallows errors must not swallow the time limit
            return []
    monkeypatch.setattr(repository_review, "SECONDS", 0.2)
    monkeypatch.setattr(deployment_boundary, "dockerfile", slow)
    r = repository_review.scan(put(tmp_path, {"Dockerfile": "FROM x:1\n", "c.yml": compose(privileged=True)}))
    assert r["unchecked"][0]["file"] == "Dockerfile" and "B010" in rules(r)


def test_variables_cannot_grow_without_end():
    env, value = {"A": "x" * 100}, "$A" * 8
    for _ in range(6):
        env["A"] = component_versions.expand(value, env)
        assert len(env["A"]) <= component_versions.MAX_REF
    assert deployment_boundary.dockerfile("ARG A=xxxxxxxx\n" + "ARG A=$A$A$A$A$A$A$A$A\n" * 6 + "FROM $A\n", "Dockerfile")


def test_requirements_cannot_read_outside(tmp_path):
    put(tmp_path, {"secret.txt": "vllm==0.5.0\n"})
    r = repository_review.scan(put(tmp_path / "repo", {"requirements.txt": "-r ../secret.txt\n"}))
    assert not r["findings"]


def test_no_network(tmp_path, monkeypatch):
    monkeypatch.setattr(socket, "socket", lambda *a, **k: pytest.fail("network"))
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: pytest.fail("network"))
    assert run(TOOLS / "samples/deploy") == 0


def test_never_writes_into_the_target(tmp_path, monkeypatch):
    root = put(tmp_path / "repo", {"c.yml": compose(privileged=True)})
    before = {p: p.stat().st_mtime_ns for p in root.rglob("*")}
    monkeypatch.setenv("ADSS_HOME", str(root / "home"))
    assert run(root, "--out", root / "report") == 3 and run(root) == 0
    (tmp_path / "in").symlink_to(root)
    assert run(root, "--out", tmp_path / "in/report") == 3
    assert {p: p.stat().st_mtime_ns for p in root.rglob("*")} == before


# ---------- no secret in any output ----------

def test_no_secret_in_any_format(tmp_path, capsys):
    root = put(tmp_path / "repo", {
        "Dockerfile": f"FROM x:1\nENV API_KEY {CANARY}\nENV DB_PASSWORD={CANARY}\nRUN curl https://u:{CANARY}@h.example/i.sh | sh\n",
        "c.yml": compose(environment={"A_PASSWORD": CANARY, "B_SECRET": "${B:-" + CANARY + "}", "URL": f"postgres://u:{CANARY}@db/x"}, command=f"serve --api-key {CANARY}", ports=[f"${{P:-{CANARY}}}:1"]),
        "k.yaml": pod({"env": [{"name": "X_TOKEN", "value": CANARY}], "args": ["--api-key", CANARY]}),
        "s.yaml": {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "s"}, "stringData": {"password": CANARY}},
        "g.yaml": {"model_list": [{"model_name": "m", "litellm_params": {"model": "openai/gpt-4o", "api_key": CANARY, "api_base": f"https://u:{CANARY}@relay.example/v1?key={CANARY}"}}], "general_settings": {"master_key": CANARY}},
        "a.yaml": {"binds": [{"port": 1, "listeners": [{"routes": [{"backends": [{"ai": {"provider": {"openAI": {}}}}], "policies": {"backendAuth": {"key": CANARY}}}]}]}]},
        "bad.yaml": f"services:\n  password: {CANARY}\n : [\n"})
    assert {"B002", "B015", "B016", "G003", "G005"} <= rules(repository_review.scan(root))
    for f in repository_review.FORMATS:
        run(root, "--format", f)
    run(root, "--format", "baseline", "--owner", "o", "--reason", "r", "--expires", soon())
    run(root, "--out", tmp_path / "o")
    text = "".join(capsys.readouterr()) + "".join(p.read_text() for p in (tmp_path / "o").iterdir())
    assert len(text) > 5000
    assert not [CANARY[i:i + 6] for i in range(len(CANARY) - 5) if CANARY[i:i + 6] in text]


# ---------- rules ----------

@pytest.mark.parametrize("svc,hit", [({"read_only": False}, True), ({"cap_drop": ["NET_RAW"]}, True), ({}, False), ({"cap_drop": ["all"]}, False)])
def test_compose_hardening(svc, hit):
    assert ("B024" in {f.rule for f in deployment_boundary.compose(yaml.safe_dump(compose(**svc)), "c.yml")}) is hit


@pytest.mark.parametrize("sec,hit", [({}, True), ({"readOnlyRootFilesystem": True}, True), ({"readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}, False)])
def test_kubernetes_hardening(sec, hit):
    d = pod({"securityContext": sec})
    assert ("B024" in {f.rule for f in deployment_boundary.kubernetes([(d, "k.yaml", "")])}) is hit


@pytest.mark.parametrize("image,env,rule", [
    ("semitechnologies/weaviate:1.38.0", {"AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED": "true"}, "B025"),
    ("semitechnologies/weaviate:1.38.0", {"AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED": "false", "AUTHENTICATION_APIKEY_ENABLED": "true"}, None),
    ("arizephoenix/phoenix:23.3.0", {"PHOENIX_ENABLE_AUTH": "false"}, "B025"),
    ("arizephoenix/phoenix:23.3.0", {"PHOENIX_DEFAULT_ADMIN_INITIAL_PASSWORD": "admin", "PHOENIX_ENABLE_AUTH": "true"}, "B027"),
    ("arizephoenix/phoenix:23.3.0", {"PHOENIX_DEFAULT_ADMIN_INITIAL_PASSWORD": "${PW:?}", "PHOENIX_ENABLE_AUTH": "true"}, None),
    ("vllm/vllm-openai:v0.36.0", {}, "B026"), ("vllm/vllm-openai:v0.36.0", {"VLLM_API_KEY": "${K:?}"}, None),
    ("qdrant/qdrant:v1.16.0", {}, "B026"), ("qdrant/qdrant:v1.16.0", {"QDRANT__SERVICE__API_KEY": "${K:?}"}, None),
])
def test_authentication_of_ai_services(image, env, rule):
    got = {f.rule for f in deployment_boundary.compose(yaml.safe_dump(compose(image=image, environment=env)), "c.yml")} & {"B025", "B026", "B027"}
    assert got == ({rule} if rule else set())


def test_settings_from_elsewhere_are_not_reported_as_missing():
    assert "B026" not in {f.rule for f in deployment_boundary.compose(yaml.safe_dump(compose(image="vllm/vllm-openai:v0.36.0", env_file=".env")), "c.yml")}


@pytest.mark.parametrize("cmd,hit", [("start.sh --NotebookApp.token=''", True), ("start.sh", False)])
def test_jupyter_without_a_token(cmd, hit):
    assert ("B025" in {f.rule for f in deployment_boundary.compose(yaml.safe_dump(compose(image="jupyter/base-notebook:1.2.3", command=cmd)), "c.yml")}) is hit


def test_dockerfile_user_comes_from_the_stage():
    f = lambda t: {x.rule for x in deployment_boundary.dockerfile(t, "Dockerfile")}
    assert "B006" not in f("FROM a:1 AS base\nUSER app\nFROM base\n")
    assert "B006" in f("FROM a:1 AS base\nUSER app\nFROM a:1\n") and "B001" not in f("ARG V=1.2\nFROM a:$V AS x\nFROM x\n")
    assert "B001" in f("ARG V=latest\nFROM a:$V\n")


def test_image_that_is_built_here_is_not_unpinned():
    f = lambda svc: {x.rule for x in deployment_boundary.compose(yaml.safe_dump(compose(**svc)), "c.yml")}
    assert "B001" in f({"image": "me/app:latest"}) and "B001" not in f({"image": "me/app:latest", "build": "."})


@pytest.mark.parametrize("account,sev", [({"automountServiceAccountToken": False}, None), ({}, Severity.MEDIUM)])
def test_service_account_can_switch_the_token_off(account, sev):
    sa = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "sa"}, **account}
    got = [f.severity for f in deployment_boundary.kubernetes([(sa, "k", ""), (pod(serviceAccountName="sa"), "k", "")]) if f.rule == "B020"]
    assert got == ([sev] if sev else [])


@pytest.mark.parametrize("extra,rule,hit", [
    ({"litellm_settings": {"set_verbose": True}}, "G028", True), ({"litellm_settings": {"set_verbose": False}}, "G028", False),
    ({"litellm_settings": {"callbacks": ["prometheus"]}}, "G011", False), ({"litellm_settings": {"callbacks": ["langfuse"]}}, "G011", True)])
def test_litellm_settings(extra, rule, hit):
    d = {"model_list": [{"model_name": "m", "litellm_params": {"model": "openai/gpt-4o-2024-08-06"}}], **extra}
    assert (rule in {f.rule for f in gateway_configuration.litellm(d, yaml.safe_dump(d), "g", [])}) is hit


@pytest.mark.parametrize("model,hit", [("anthropic/claude-opus-4-6", False), ("bedrock/us.anthropic.claude-opus-4-6-v1", False), ("anthropic/claude-opus-4-5", True), ("openai/gpt-4o", True), ("auto_router/x", False)])
def test_model_ids_that_name_one_snapshot(model, hit):
    d = {"model_list": [{"model_name": "m", "litellm_params": {"model": model}}]}
    assert ("G004" in {f.rule for f in gateway_configuration.litellm(d, "", "g", [])}) is hit


@pytest.mark.parametrize("img,env,cmd,rule,hit", [
    ("ghcr.io/berriai/litellm:v1.2.3", {"LITELLM_LOG": "DEBUG"}, "", "G028", True), ("ghcr.io/berriai/litellm:v1.2.3", {}, "--detailed_debug", "G028", True), ("ghcr.io/berriai/litellm:v1.2.3", {"LITELLM_LOG": "INFO"}, "", "G028", False),
    ("portkeyai/gateway:1.15.2", {}, "", "G029", True), ("portkeyai/gateway:1.15.2", {}, "npm start -- --headless", "G029", False), ("portkeyai/gateway:1.15.2", {"NODE_ENV": "production"}, "", "G029", False),
    ("portkeyai/gateway:1.15.2", {}, "", "G033", True), ("portkeyai/gateway:1.15.2", {"TRUSTED_CUSTOM_HOSTS": "a.example"}, "", "G033", False)])
def test_gateway_images(img, env, cmd, rule, hit):
    assert (rule in {f.rule for f in gateway_configuration.image(img, env, "c", "gw", 1, cmd)}) is hit


@pytest.mark.parametrize("policies,want", [({}, {"G035"}), ({"jwtAuth": {"mode": "strict", "issuer": "i"}}, set()), ({"jwtAuth": {"mode": "permissive", "issuer": "i"}}, {"G034"}), ({"apiKey": {"mode": "optional", "keys": []}}, {"G034"})])
def test_agentgateway_authentication(policies, want):
    d = {"binds": [{"port": 3000, "listeners": [{"routes": [{"policies": policies, "backends": [{"mcp": {"targets": []}}]}]}]}]}
    assert agentgateway_configuration.is_agentgateway(d)
    assert {f.rule for f in agentgateway_configuration.agentgateway(d, yaml.safe_dump(d), "g")} & {"G034", "G035"} == want


def test_version_of_another_product_is_not_the_version_of_vllm():
    use = lambda i: component_versions.image_use(i, {}, "f", 1).version
    assert use("vllm/vllm-openai:v0.5.6") and not use("lmcache/vllm-openai:v0.5.6") and not use("docker.io/lmcache/vllm-openai:v0.5.6")


@pytest.mark.parametrize("line,hit", [
    (f'  password: "{CANARY}"', True), ("  password:", False), ("  checksum/secret: 4a1f0c9be2d74a6f8f1b2c3d4e5f60718293a4b5c6d7e8f9", False), ("CREATE USER :U WITH PASSWORD :USERDBPASSWORD;", False),
    ('SESSION_SECRET_KEY="REPLACE_WITH_SESSION_SECRET_KEY"', False), ("  # password: hunter2hunter2", False)])
def test_what_counts_as_a_secret(line, hit):
    assert repository_review.Folder.assigned(line, []) is hit


def test_every_rule_has_a_fix():
    folder = Path(deployment_boundary.__file__).parents[1]
    names = ("deployment_boundary", "service_authentication", "gateway_configuration", "guardrail_settings", "higress_configuration", "agentgateway_configuration", "gateway_mcp_servers", "model_upstreams", "component_vulnerabilities")
    used = {r for m in names for r in re.findall(r'"([BGV]\d{3})"', next(folder.rglob(f"{m}.py")).read_text())}
    elsewhere = {"G030", "G031", "G032", "G036", "V002", "V003", "V004"}  # only in the check of one gateway and of the component versions
    assert len(used) > 50 and not used - repair_advice.FIX.keys() - elsewhere


# ---------- baseline and exit codes ----------

def baseline(root: Path, capsys, **change) -> dict:
    capsys.readouterr()
    assert run(root, "--format", "baseline", "--owner", "平台组", "--reason", "测试环境", "--expires", soon()) == 0
    d = yaml.safe_load(capsys.readouterr().out)
    for x in d["findings"]:
        x.update(change)
    return d


def test_baseline_accepts_old_reports_new_and_expires(tmp_path, capsys):
    root, b = put(tmp_path / "repo", {"c.yml": compose(privileged=True)}), tmp_path / "b.yml"
    b.write_text(yaml.safe_dump(baseline(root, capsys)))
    assert run(root, "--fail-on", "low") == 2 and run(root, "--fail-on", "low", "--baseline", b) == 0
    (root / "c.yml").write_text("# moved\n\n\n" + (root / "c.yml").read_text())
    assert run(root, "--fail-on", "low", "--baseline", b) == 0
    put(root, {"d.yml": compose(privileged=True)})
    assert run(root, "--fail-on", "critical", "--baseline", b) == 2
    (root / "d.yml").unlink()
    b.write_text(yaml.safe_dump(baseline(root, capsys, expires=str(today() - timedelta(days=2)))))
    assert run(root, "--fail-on", "low", "--baseline", b) == 2
    assert "例外已到期" in capsys.readouterr().out


@pytest.mark.parametrize("change", [{"expires": soon(400)}, {"expires": "soon"}, {"owner": ""}, {"reason": None}, {"fingerprint": None}])
def test_wrong_baseline_is_refused(tmp_path, capsys, change):
    root, b = put(tmp_path / "repo", {"c.yml": compose(privileged=True)}), tmp_path / "b.yml"
    b.write_text(yaml.safe_dump(baseline(root, capsys, **change)))
    assert run(root, "--baseline", b) == 3
    b.write_text("[]")
    assert run(root, "--baseline", b) == 3 and run(root, "--baseline", tmp_path / "none.yml") == 3


def test_exit_codes(tmp_path):
    root = put(tmp_path / "repo", {"c.yml": compose(networks=["i"]) | {"networks": {"i": {"internal": True}}}})
    assert run(root, "--fail-on", "low") == 0
    put(root, {"bad.yml": "services: [\n"})
    assert run(root) == 0 and run(root, "--fail-on", "low") == 1
    put(root, {"c.yml": compose(privileged=True)})
    assert run(root) == 0 and run(root, "--fail-on", "critical") == 2


# ---------- formats ----------

def test_sarif_gitlab_and_html(tmp_path, capsys, monkeypatch):
    root = put(tmp_path / "repo", {"a b#<img src=x>/c.yml": compose(privileged=True), "l.yml": "services: [\n"})
    b = tmp_path / "b.yml"
    monkeypatch.chdir(root)
    d = baseline(root, capsys)
    b.write_text(yaml.safe_dump({**d, "findings": d["findings"][:1]}))
    assert run(".", "--baseline", b, "--out", tmp_path / "o") == 0
    s = json.loads((tmp_path / "o/findings.sarif").read_text())
    res = s["runs"][0]["results"]
    assert s["version"] == "2.1.0" and len(res) == len(d["findings"])
    uri = res[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "a%20b%23%3Cimg%20src%3Dx%3E/c.yml"
    assert all(x["partialFingerprints"]["repositoryReview/v1"] for x in res) and sum("suppressions" in x for x in res) == 1
    assert {r["id"] for r in s["runs"][0]["tool"]["driver"]["rules"]} == {x["ruleId"] for x in res}
    assert "l.yml" in json.dumps(s["runs"][0]["invocations"])
    g = json.loads((tmp_path / "o/gl-code-quality-report.json").read_text())
    assert len(g) == len(res) - 1 and all(x.keys() == {"description", "check_name", "fingerprint", "severity", "location"} for x in g)
    page = (tmp_path / "o/report.html").read_text()
    assert "<img" not in page and "<script" not in page and "http" not in page.replace("http-equiv", "") and "平台组" in page and "l.yml" in page


def test_terminal_cannot_be_controlled(tmp_path, capsys):
    run(put(tmp_path, {"\x1b[2Jx.yml": compose(privileged=True), "y\n   通过.yml": "services: [\n"}))
    out = capsys.readouterr().out
    assert "\x1b" not in out and not [x for x in out.splitlines() if x.strip().startswith("通过")]


# ---------- templates ----------

def test_ci_templates():
    gh = (TOOLS / "deploy/pipelines/github/github-configuration-checks.yml").read_text()
    own = (TOOLS.parent / ".github/workflows/scan-and-publish-handbook.yml").read_text()
    uses = re.findall(r"uses: (\S+)", gh)
    assert len(uses) == 2 and all(re.search(r"@[0-9a-f]{40}$", u) and u in own for u in uses)
    d = yaml.safe_load(gh)
    assert d["permissions"] == {"contents": "read"} and "pull_request_target" not in gh and "--network none" in gh and ":/src:ro" in gh
    gl = yaml.safe_load((TOOLS / "deploy/pipelines/gitlab/gitlab-configuration-checks.yml").read_text())["configuration-checks"]
    assert gl["allow_failure"] is True and re.search(r"@sha256:", gl["image"]) and gl["variables"]["FAIL_ON"] == ""
    source = Path(repository_review.__file__).read_text()
    for text in (gh, "\n".join(gl["script"])):
        flags = re.findall(r"(?<=\s)--(?:out|baseline|fail-on)\b", text)
        assert len(set(flags)) == 3 and all(f'"{x}"' in source for x in flags) and "configuration-checks repository" in text
    assert "findings.sarif" in gh and "gl-code-quality-report.json" in str(gl)


# ---------- the result for another program ----------

def test_json_has_the_fields_of_every_check(tmp_path, capsys):
    def result(root, *more) -> dict:
        capsys.readouterr()
        run(root, "--format", "json", *more)
        return json.loads(capsys.readouterr().out)
    clean = compose(networks=["i"]) | {"networks": {"i": {"internal": True}}}
    root = put(tmp_path / "repo", {"c.yml": clean})
    r = result(root)
    assert {"result", "target", "findings", "notes", "run"} <= r.keys() and r["result"] == "pass" and [x for x in Audit().read() if x["component"] == "repository-review"][-1]["run"] == r["run"]
    put(root, {"h/Chart.yaml": "name: h\n", "h/templates/x.yaml": "kind: {{ .Values.k }}\n"})
    assert result(root)["result"] == "review" and run(root, "--fail-on", "low") == 0  # a template goes to a person, also when the pipeline goes on
    put(root, {"d.yml": compose(privileged=True)})
    r = result(root)
    assert r["result"] == "reject" and all(f["fix"] and f["fingerprint"] and f["severity"] for f in r["findings"])


def test_nothing_to_check_is_not_a_pass(tmp_path, capsys):
    assert run(put(tmp_path / "repo", {"a.md": "x"})) == 0
    assert "不表示通过" in capsys.readouterr().out


@pytest.mark.parametrize("name,odd", [("a.yml", {"services": [1]}), ("a.yml", {"services": {"a": {"image": "x:1", "volumes": 5}}}), ("a.yaml", pod({"env": 7})), ("a.yaml", pod() | {"spec": {"containers": [1]}})])
def test_an_odd_file_does_not_hide_the_others_from_the_deployment_check(tmp_path, name, odd):
    f, _ = deployment_boundary.check(put(tmp_path, {name: odd, "z.yml": compose(privileged=True), "z.yaml": pod({"securityContext": {"privileged": True}})}))
    assert {(x.rule, x.file) for x in f} >= {("B000", name), ("B010", "z.yml"), ("B010", "z.yaml")}


def test_a_patch_without_an_image_reports_what_it_sets_and_not_what_it_leaves_out(tmp_path):
    d = pod({"securityContext": {"privileged": True}})
    del d["spec"]["containers"][0]["image"]
    f, _ = deployment_boundary.check(put(tmp_path, {"p.yaml": d}))
    assert "B010" in {x.rule for x in f} and not {"B006", "B022", "B023", "B024"} & {x.rule for x in f}


def test_every_document_of_a_compose_file_and_every_item_of_a_list_is_read(tmp_path):
    put(tmp_path, {"c.yml": yaml.safe_dump_all([compose(), compose(privileged=True)]), "l.yaml": {"apiVersion": "v1", "kind": "List", "items": [pod({"securityContext": {"privileged": True}})]}})
    assert {x.file for x in deployment_boundary.check(tmp_path)[0] if x.rule == "B010"} == {"c.yml", "l.yaml"}

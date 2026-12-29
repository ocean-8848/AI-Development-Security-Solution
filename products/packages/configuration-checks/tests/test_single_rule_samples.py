"""The folders samples/*/bad break many rules at once, so they still fail when one rule is gone. Here every input breaks one rule, and the test
names that rule. The second half is the other way round: content that looks dangerous and is safe must not trigger the rule it looks like."""
import copy

import pytest
import yaml

from configuration_checks import cloud_development
from configuration_checks.gateway import gateway_configuration
from tool_testing.places import TOOLS

SAMPLES = TOOLS / "samples"
rules = lambda found: {f.rule for f in found}
SHA = "a" * 40
GATEWAY = yaml.safe_load((SAMPLES / "gateway/litellm-good.yaml").read_text())
IMAGE_ENV = {"LITELLM_SALT_KEY": "from-vault", "NO_DOCS": "true", "NO_OPENAPI": "true"}
model = lambda **k: lambda d: d["model_list"][0]["litellm_params"].update(k)
general = lambda **k: lambda d: d["general_settings"].update(k)


# ---------- K29 self-hosted gateway ----------

@pytest.mark.parametrize("rule,change", [
    ("G001", model(api_base="http://api.openai.com/v1")), ("G002", model(api_base="https://cheap-relay.example.net/v1")), ("G003", model(api_key="demo-upstream-key")),
    ("G004", model(model="openai/*")), ("G004", model(model="openai/gpt-4o")), ("G005", general(master_key="sk-1234")), ("G005", general(master_key=None)),
    ("G006", general(store_prompts_in_spend_logs=True)), ("G007", general(maximum_spend_logs_retention_period=None)), ("G008", general(disable_env_credential_login=False)),
    ("G009", general(allow_client_side_credentials=True)), ("G010", lambda d: d["litellm_settings"].update(user_url_validation=False)),
    ("G011", lambda d: d.update(litellm_settings={"success_callback": ["langfuse"]})), ("G012", general(pass_through_endpoints=[{"path": "/raw", "target": "https://api.openai.com"}]))])
def test_one_mistake_in_a_gateway_configuration(rule, change):
    d = copy.deepcopy(GATEWAY)
    assert rules(gateway_configuration.litellm(d, "", "f", [])) == set()
    change(d)
    assert rules(gateway_configuration.litellm(d, "", "f", [])) == {rule}


@pytest.mark.parametrize("rule,image,env", [
    ("G020", "berriai/litellm:v1.82.7", {}), ("G021", "berriai/litellm:v1.90.0", {}), ("G022", "berriai/litellm:latest", {}), ("G023", "berriai/litellm:v1.115.1", {"LITELLM_SALT_KEY": ""}),
    ("G024", "berriai/litellm:v1.115.1", {"NO_DOCS": "false"}), ("G027", "berriai/litellm:v1.115.1", {"DB_PASSWORD": "123456"})])
def test_one_mistake_in_a_gateway_container(rule, image, env):
    assert rules(gateway_configuration.image("berriai/litellm:v1.115.1", IMAGE_ENV, "f", "n", 1)) == set()
    assert rules(gateway_configuration.image(image, {**IMAGE_ENV, **env}, "f", "n", 1)) == {rule}


@pytest.mark.parametrize("rule,env", [("G026", {"SESSION_SECRET": ""}), ("G006", {"DEBUG": "true"}), ("G006", {"ERROR_LOG_ENABLED": "true"})])
def test_one_mistake_in_a_new_api_container(rule, env):
    good = {"SESSION_SECRET": "a-long-value-from-the-vault"}
    assert rules(gateway_configuration.image("calciumion/new-api:v1.0", good, "f", "n", 1)) == {"G025"}  # a reminder that every New API and One API gets
    assert rules(gateway_configuration.image("calciumion/new-api:v1.0", {**good, **env}, "f", "n", 1)) == {"G025", rule}


def workflow(on="pull_request", job="", step="", perms="permissions: {contents: read}", minutes="timeout-minutes: 5"):
    more = "".join(f"    {x}\n" for x in (perms, minutes, job) if x)
    return f"on: {on}\njobs:\n  a:\n{more}    steps:\n    - uses: anthropics/claude-code-action@{SHA}\n{step}"


# ---------- K32 cloud development ----------

@pytest.mark.parametrize("rule,text", [
    ("I010", workflow(step='    - run: echo "${{ github.event.issue.title }}"\n')), ("I011", workflow(step="    - uses: someone/action@v1\n")),
    ("I012", workflow(on="issues", perms="permissions: {contents: write}")), ("I013", workflow(step=f'    - uses: x/y@{SHA}\n      with: {{allowed_non_write_users: "*"}}\n')),
    ("I014", workflow(step="    - run: claude -p hi --dangerously-skip-permissions\n")), ("I015", workflow(step="    - run: kubectl apply -f k8s/\n")), ("I016", workflow(perms="")),
    ("I017", workflow(minutes="")), ("I021", workflow(on="issues", step="    - run: echo\n      env: {K: '${{ secrets.ANTHROPIC_API_KEY }}'}\n"))])
def test_one_mistake_in_a_workflow(rule, text):
    assert rules(cloud_development.github(workflow(), "f")) == set()
    assert rules(cloud_development.github(text, "f")) == {rule}


@pytest.mark.parametrize("rule,found", [
    ("I001", lambda: cloud_development.devcontainer({"postCreateCommand": "npm ci"}, "", "f")), ("I002", lambda: cloud_development.devcontainer({"runArgs": ["--privileged"]}, "", "f")),
    ("I003", lambda: cloud_development.devcontainer({"mounts": ["source=/var/run/docker.sock,target=/x,type=bind"]}, "", "f")),
    ("I004", lambda: cloud_development.devcontainer({"portsAttributes": {"3000": {"visibility": "public"}}}, "", "f")), ("I005", lambda: cloud_development.devcontainer({"containerEnv": {"API_KEY": "x"}}, "", "f")),
    ("I006", lambda: cloud_development.vscode({"tasks": [{"command": "x", "runOptions": {"runOn": "folderOpen"}}]}, "", "f")), ("I006", lambda: cloud_development.vscode({"task.allowAutomaticTasks": "on"}, "", "f")),
    ("I007", lambda: cloud_development.vscode({"terminal.integrated.env.linux": {"BASH_ENV": "x"}}, "", "f")), ("I008", lambda: cloud_development.vscode({"security.workspace.trust.enabled": False}, "", "f")),
    ("I009", lambda: cloud_development.vscode({"chat.tools.autoApprove": True}, "", "f"))])
def test_one_mistake_in_an_editor_or_container_file(rule, found):
    assert rules(found()) == {rule}


# ---------- K29 the table of versions ----------

def versions(tmp_path, **change):
    d = yaml.safe_load(gateway_configuration.VERSIONS.read_text("utf-8")) | change
    p = tmp_path / "versions.yaml"
    p.write_text(yaml.safe_dump(d, allow_unicode=True), "utf-8")
    return p


def compose(tmp_path, version):
    p = tmp_path / "compose.yaml"
    p.write_text(yaml.safe_dump({"services": {"gw": {"image": f"ghcr.io/berriai/litellm:v{version}", "environment": IMAGE_ENV}}}), "utf-8")
    return p


def test_a_production_gateway_passes_and_a_malicious_version_is_refused(person, tmp_path):
    code, out = person("configuration-checks", "model-gateway", str(compose(tmp_path, "1.115.1")))
    assert code == 0 and f"版本表截至 {gateway_configuration.load_versions()['as_of']}" in out
    code, out = person("configuration-checks", "model-gateway", str(compose(tmp_path, "1.82.7")))
    assert code == 2 and "G020" in out


def test_the_table_of_versions_is_data(person, tmp_path):
    ours = versions(tmp_path, litellm={"malicious": ["1.120.0"], "minimum": "1.119.0"})
    check = lambda v: person("configuration-checks", "model-gateway", str(compose(tmp_path, v)), "--versions", str(ours))
    assert "G020" in check("1.120.0")[1] and "G021" in check("1.118.0")[1] and check("1.121.0")[0] == 0


@pytest.mark.parametrize("age,says", [(30, False), (31, True)])
def test_an_old_table_says_so(person, tmp_path, age, says):
    from datetime import timedelta

    from inspection_runtime.state_store import today
    ours = versions(tmp_path, as_of=today() - timedelta(age), stale_after_days=30)
    _, out = person("configuration-checks", "model-gateway", str(compose(tmp_path, "1.115.1")), "--versions", str(ours))
    assert [("没有更新" in x) for x in out.splitlines() if "versions.yaml：" in x] == [says]


@pytest.mark.parametrize("change,says", [({"as_of": "soon"}, "as_of"), ({"stale_after_days": 0}, "stale_after_days"), ({"litellm": {"malicious": ["x"], "minimum": "1.0.0"}}, "版本号"), ({"litellm": None}, "litellm")])
def test_a_broken_table_is_not_an_empty_one(tmp_path, change, says):
    with pytest.raises(ValueError, match=says):
        gateway_configuration.load_versions(versions(tmp_path, **change))


# ---------- K32 GitLab pipelines ----------

IMAGE = "registry.example.com/agent@sha256:" + "b" * 64


def pipeline(top=None, **job):
    a = {"image": IMAGE, "timeout": "10m", "rules": [{"if": '$CI_PIPELINE_SOURCE == "merge_request_event"'}], "script": ["claude -p hi"]} | job
    return yaml.safe_dump({**(top or {}), "a": {k: v for k, v in a.items() if v is not None}}, width=10_000)


@pytest.mark.parametrize("rule,text", [
    ("I010", pipeline(script=["claude -p hi", 'bash -c "echo $CI_MERGE_REQUEST_TITLE"'])), ("I010", pipeline(script=["claude -p hi", 'eval "$CI_COMMIT_MESSAGE"'])),
    ("I011", pipeline(image="node:22")), ("I011", pipeline(image={"name": "node:22"})), ("I011", pipeline({"include": [{"project": "x/y", "file": "a.yml", "ref": "main"}]})),
    ("I011", pipeline({"include": "https://ci.example.net/a.yml"})), ("I011", pipeline({"include": [{"component": "gitlab.example.com/x/y@~latest"}]})),
    ("I012", pipeline(variables={"T": "$PROD_DEPLOY_TOKEN"})), ("I012", pipeline(script=['claude -p "$NPM_TOKEN"'])), ("I012", pipeline({"variables": {"T": "$PROD_DEPLOY_TOKEN"}})),
    ("I014", pipeline(script=["claude -p hi --dangerously-skip-permissions"])), ("I015", pipeline(script=["claude -p hi", "helm upgrade x y"])),
    ("I015", pipeline(environment={"name": "production"})), ("I017", pipeline(timeout=None))])
def test_one_mistake_in_a_gitlab_pipeline(rule, text):
    assert rules(cloud_development.gitlab(pipeline(), "f")) == set()
    assert rules(cloud_development.gitlab(text, "f")) == {rule}


@pytest.mark.parametrize("text", [
    pipeline({"include": [{"local": "/ci/a.yml"}, {"template": "Jobs/SAST.gitlab-ci.yml"}, {"project": "x/y", "file": "a.yml", "ref": SHA}, {"component": f"gitlab.example.com/x/y@{SHA}"},
                          {"remote": "https://ci.example.net/a.yml", "integrity": "sha256-x"}]}),
    pipeline(variables={"ANTHROPIC_API_KEY": "$REVIEW_ANTHROPIC_API_KEY"}), pipeline(script=["claude -p hi", 'echo "$CI_MERGE_REQUEST_TITLE"']),
    pipeline(timeout=None, extends=".base", top={".base": {"timeout": "5m"}}), pipeline(timeout=None, top={"default": {"timeout": "5m"}}),
    "a: {image: 'node:22', script: [npm test], environment: production}", "b: {script: !reference [.x, script]}"])
def test_a_normal_gitlab_pipeline_passes(text):
    assert rules(cloud_development.gitlab(text, "f")) == set()


def test_a_template_job_counts_only_through_the_job_that_uses_it():
    """A hidden job never runs. What it holds counts for the job that extends it, over several levels and for lists of names."""
    base = {".x": {"script": ["claude -p hi --yolo"], "image": IMAGE, "timeout": "5m"}, ".y": {"extends": ".x"}}
    assert rules(cloud_development.gitlab(yaml.safe_dump(base), "f")) == set()
    assert rules(cloud_development.gitlab(yaml.safe_dump({**base, "job": {"extends": [".y"], "stage": "test"}}), "f")) == {"I014"}
    assert rules(cloud_development.gitlab(yaml.safe_dump({".x": {"extends": ".x"}, "job": {"extends": ".x", "script": ["claude -p hi"], "image": IMAGE, "timeout": "5m"}}), "f")) == set(), "a circle ends"


@pytest.mark.parametrize("name", [".gitlab-ci.yml", "ci/agent.gitlab-ci.yml"])
def test_the_gitlab_file_of_a_repository_is_read(person, tmp_path, name):
    (tmp_path / name).parent.mkdir(exist_ok=True)
    (tmp_path / name).write_text(pipeline(script=["claude -p hi --yolo"]))
    assert "I014" in person("configuration-checks", "cloud-development", str(tmp_path))[1]
    (tmp_path / name).write_text("a: [")
    assert "I000" in person("configuration-checks", "cloud-development", str(tmp_path))[1]

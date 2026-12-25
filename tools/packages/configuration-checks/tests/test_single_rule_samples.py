"""The folders samples/*/bad break many rules at once, so they still fail when one rule is gone. Here every input breaks one rule, and the test
names that rule. The second half is the other way round: content that looks dangerous and is safe must not trigger the rule it looks like."""
import copy

import pytest
import yaml

from configuration_checks import cloud_development, gateway_configuration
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
    ("G020", "berriai/litellm:v1.82.7", {}), ("G021", "berriai/litellm:v1.90.0", {}), ("G022", "berriai/litellm:latest", {}), ("G023", "berriai/litellm:v1.110.0", {"LITELLM_SALT_KEY": ""}),
    ("G024", "berriai/litellm:v1.110.0", {"NO_DOCS": "false"}), ("G027", "berriai/litellm:v1.110.0", {"DB_PASSWORD": "123456"})])
def test_one_mistake_in_a_gateway_container(rule, image, env):
    assert rules(gateway_configuration.image("berriai/litellm:v1.110.0", IMAGE_ENV, "f", "n", 1)) == set()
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

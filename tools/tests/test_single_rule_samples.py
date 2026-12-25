"""The folders samples/*/bad break many rules at once, so they still fail when one rule is gone. Here every input breaks one rule, and the test
names that rule. The second half is the other way round: content that looks dangerous and is safe must not trigger the rule it looks like."""
import copy
from pathlib import Path

import pytest
import yaml

from configuration_checks import cloud_development, gateway_configuration
from credential_management import application_key_audit
from development_review import prototype_checks
from security_policies import application_source_rules

SAMPLES = Path(__file__).parent.parent / "samples"
rules = lambda found: {f.rule for f in found}
SHA = "a" * 40


# ---------- K29 self-hosted gateway ----------

GATEWAY = yaml.safe_load((SAMPLES / "gateway/litellm-good.yaml").read_text())
IMAGE_ENV = {"LITELLM_SALT_KEY": "from-vault", "NO_DOCS": "true", "NO_OPENAPI": "true"}
model = lambda **k: lambda d: d["model_list"][0]["litellm_params"].update(k)
general = lambda **k: lambda d: d["general_settings"].update(k)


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


# ---------- K25 prototype ----------

TABLE = "create table public.orders (id bigint primary key, owner uuid references auth.users);\nalter table public.orders enable row level security;\n"
JWT = "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJpc3MiOiAic3VwYWJhc2UiLCAicmVmIjogImRlbW8iLCAicm9sZSI6ICJzZXJ2aWNlX3JvbGUifQ.fakesignaturefakesignature"


@pytest.mark.parametrize("rule,text", [
    ("V001", "create table public.notes (id int);"), ("V002", 'create policy "anyone" on public.orders for select using (true);'), ("V002", "create policy p on public.orders for all using (auth.uid() = owner) with check (true);"),
    ("V003", "insert into storage.buckets (id, name, public) values ('invoices', 'invoices', true);"),
    ("V004", "create function public.total() returns int language sql security definer as 'select 1';")])
def test_one_mistake_in_a_migration(rule, text):
    assert rules(prototype_checks.sql({"supabase/1.sql": TABLE})) == set()
    assert rules(prototype_checks.sql({"supabase/1.sql": TABLE + text})) == {rule}


@pytest.mark.parametrize("rule,file,text", [
    ("V010", "server/db.ts", f'createClient("https://demo.supabase.co", "{JWT}")'), ("V011", "server/a.ts", "const k = import.meta.env.VITE_OPENAI_API_KEY;"),
    ("V012", "src/ask.ts", 'fetch("https://api.openai.com/v1/responses")'), ("V013", "firestore.rules", "match /{d=**} { allow read, write: if true; }"),
    ("V013", "database.rules.json", '{"rules": {".read": true}}'), ("V014", "app/api/orders/route.ts", "export async function POST(req) { return save(await req.json()); }"),
    ("V015", "server/a.ts", 'res.setHeader("Access-Control-Allow-Origin", "*")'), ("V016", "src/a.ts", "el.innerHTML = answer;"),
    ("V017", "server/a.ts", "db.query(`delete from orders where id = ${id}`)"), ("V018", "server/a.ts", "const isAdmin = req.body.isAdmin;"),
    ("V019", "server/a.ts", 'connect("postgres://app:notarealone@db.prod.example/app")')])
def test_one_mistake_in_a_prototype(rule, file, text):
    assert rules(application_source_rules.source(text, file)) == {rule}


# ---------- K11 application code ----------

@pytest.mark.parametrize("rule,file,text", [
    ("APP01", "web/src/a.ts", "const k = import.meta.env.VITE_ANTHROPIC_TOKEN;"), ("APP02", "server/a.py", 'logging.info("starting with %s", os.environ)'),
    ("APP03", "server/a.py", 'content = f"Use the key {crm_api_key} in the header."'), ("APP04", "server/a.py", "import openai\nsubprocess.run(cmd, capture_output=True)"),
    ("APP05", "server/a.py", 'url = f"https://crm.invalid/v1/customers?api_key={crm_key}"'), ("APP06", "server/a.py", "client = OpenAI()"),
    ("APP07", "mobile/ios/Config.swift", 'let modelKey = "sk-proj-' + "Zq8vN3rT6yLw1KpD9sXe4HbJ7mCf2GaU5oRi" + '"'), ("APP08", "server/a.py", "sentry_sdk.init(send_default_pii=True)"),
    ("APP09", "db/001.sql", "CREATE TABLE t (\n  openai_api_key text\n);"), ("APP10", "server/a.py", '@app.post("/api/chat")\ndef chat(body):\n    return client.chat.completions.create(messages=body["messages"])'),
    ("APP11", "server/a.py", 'MODEL_KEY = "sk-proj-' + "Zq8vN3rT6yLw1KpD9sXe4HbJ7mCf2GaU5oRi" + '"')])
def test_one_mistake_in_application_code(rule, file, text):
    assert rules(application_key_audit.source(text, file)) == {rule}


# ---------- K32 cloud development ----------

def workflow(on="pull_request", job="", step="", perms="permissions: {contents: read}", minutes="timeout-minutes: 5"):
    more = "".join(f"    {x}\n" for x in (perms, minutes, job) if x)
    return f"on: {on}\njobs:\n  a:\n{more}    steps:\n    - uses: anthropics/claude-code-action@{SHA}\n{step}"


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


# ---------- safe content that looks dangerous ----------

@pytest.mark.parametrize("check,folder,present", [
    # A variable, a column or a log line about a key; a reference into the vault; a public address with a parameter named key
    (application_key_audit.check, "appkeys", ["key_rotation_days", "vault://", "token_count", "idempotency_key"]),
    # Secured in a later migration, a policy for the service role, bound parameters, a write route with a login, a role that the server decides
    (prototype_checks.check, "proto", ["to service_role", "where id = $1", "requireUser", "enable row level security"]),
    # A container command that only installs, a public registry in a comment, curl in a document and not in a rule that always runs, a deploy job without an agent
    (cloud_development.check, "cloud", ["curl -fsSL", "kubectl apply", "secrets.DEPLOY_KEY", "alwaysApply: false"])])
def test_good_samples_look_dangerous_and_are_accepted(check, folder, present):
    text = "\n".join(p.read_text() for p in sorted((SAMPLES / folder / "good").rglob("*")) if p.is_file())
    assert [x for x in present if x not in text] == [], "the good samples are too clean to prove anything"
    assert [(x.rule, x.file, x.evidence) for x in check(SAMPLES / folder / "good")[0]] == []

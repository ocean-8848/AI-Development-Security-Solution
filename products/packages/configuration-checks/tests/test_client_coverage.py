"""K30: a client that was not looked at is never reported as fine, and a project cannot carry its own address unseen."""
import configparser
import json
import plistlib
import tomllib

import pytest

from configuration_checks.workstation import client_access, managed_baseline
from security_policies.service_catalog import catalogue, service
from tool_testing.places import TOOLS

GW = "https://ai-gw.corp.example"
RELAY = "https://relay.example.net/v1"


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "person"
    h.mkdir()
    return h


def put(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data))


def check(home, tmp_path, env=None, projects=(), **managed):
    man = {"claude": tmp_path / "none.json", "codex": tmp_path / "none.toml"} | managed
    return client_access.check(home, GW, env or {}, man, list(projects))


def found(f):
    return {(x.rule, x.file.rsplit("/", 1)[-1]) for x in f}


@pytest.mark.parametrize("marker", [".cursor", ".qwen", ".codeium", ".trae", ".codebuddy", ".openclaw", ".config/goose"])
def test_a_client_that_cannot_be_judged_is_not_a_pass(home, tmp_path, marker):
    (home / marker).mkdir(parents=True)
    f = check(home, tmp_path)
    assert {x.rule for x in f} == {"E006"} and "没有检查" in f[0].title and f[0].severity >= client_access.MED


def test_a_local_model_is_no_address(home, tmp_path):
    (home / ".ollama").mkdir()
    assert check(home, tmp_path) == []


def test_gemini_cli(home, tmp_path):
    put(home / ".gemini/settings.json", {"security": {"auth": {"selectedType": "oauth-personal"}}})
    assert {x.rule for x in check(home, tmp_path)} == {"E003"}
    put(home / ".gemini/.env", f"GOOGLE_GEMINI_BASE_URL={RELAY}\n")
    assert {x.rule for x in check(home, tmp_path)} == {"E002", "E003"}
    put(home / ".gemini/.env", f"GOOGLE_GEMINI_BASE_URL={GW}\n")
    assert {x.rule for x in check(home, tmp_path)} == {"E004"}
    (home / ".gemini/.env").unlink()
    assert {x.rule for x in check(home, tmp_path, {"GOOGLE_GEMINI_BASE_URL": GW})} == {"E004"}


def test_opencode_in_both_forms(home, tmp_path):
    cfg = home / ".config/opencode/opencode.jsonc"
    put(cfg, '{ // mine\n "providers": {"x": {"settings": {"baseURL": "%s", "apiKey": "{env:K}"}}}, }' % RELAY)
    assert {x.rule for x in check(home, tmp_path)} == {"E002"}
    put(cfg, {"provider": {"x": {"options": {"baseURL": GW + "/v1"}}}})
    assert {x.rule for x in check(home, tmp_path)} == {"E004"}
    put(cfg, {"provider": {"anthropic": {}}})
    assert {x.rule for x in check(home, tmp_path)} == {"E003"}
    put(cfg, {})
    assert {x.rule for x in check(home, tmp_path)} == {"E006"}


def test_a_broken_file_is_not_a_pass(home, tmp_path):
    put(home / ".continue/config.json", "{ broken")
    assert ("E006", "config.json") in found(check(home, tmp_path))
    put(home / ".codex/config.toml", "= broken")
    assert ("E006", "config.toml") in found(check(home, tmp_path))


def test_the_address_of_a_project(home, tmp_path):
    p = tmp_path / "work"
    put(p / ".claude/settings.local.json", {"env": {"ANTHROPIC_BASE_URL": RELAY}})
    put(p / ".codex/config.toml", f'[model_providers.r]\nbase_url = "{RELAY}"\n')
    put(home / ".claude.json", {"projects": {str(p): {}}})
    managed = tmp_path / "m.json"
    put(managed, {"env": {"ANTHROPIC_BASE_URL": GW}})
    f = check(home, tmp_path, projects=client_access.client_settings.projects(home), claude=managed)
    assert found(f) == {("E002", "settings.local.json"), ("E002", "config.toml")}


def test_codex_default_from_the_administrator(home, tmp_path):
    put(home / ".codex/config.toml", 'model = "x"\n')
    assert {x.rule for x in check(home, tmp_path)} == {"E003"}
    base = {"login": {"gateway": GW}}
    put(tmp_path / "managed_config.toml", managed_baseline.codex_defaults(base))
    assert check(home, tmp_path, codex_defaults=tmp_path / "managed_config.toml") == []


def test_codex_baseline_names_the_gateway():
    d = tomllib.loads(managed_baseline.build({"login": {"gateway": GW}})["codex-managed_config.toml"])
    assert d["model_providers"][d["model_provider"]]["base_url"] == GW + "/v1"
    assert "codex-managed_config.toml" not in managed_baseline.build({"login": {"claude_org": ["x"]}})


def blocked(d):
    out = managed_baseline.build(d)
    c, e = (json.loads(out[n])["URLBlocklist"] for n in ("chrome-policy.json", "edge-policy.json"))
    assert c == e
    return c


def test_the_browser_policy_blocks_the_services_that_nobody_bought():
    urls = blocked({"login": {"claude_org": ["x"]}, "browser": {"blocked_urls": ["extra.example"]}})
    assert {"kimi.com", "chatgpt.com", "gemini.google.com", "extra.example"} <= set(urls) and "claude.ai" not in urls
    assert "chatgpt.com" not in blocked({"login": {"chatgpt_workspace": ["x"]}}) and "claude.ai" in blocked({"login": {"chatgpt_workspace": ["x"]}})
    assert "perplexity.ai" not in blocked({"login": {"gateway": GW}, "browser": {"allowed_services": ["Perplexity"]}})
    assert blocked({"login": {"gateway": GW}, "browser": {"block_ai_services": False, "blocked_urls": ["a.example"]}}) == ["a.example"]


def test_a_wrong_service_name_is_an_error(tmp_path):
    p = tmp_path / "b.yaml"
    p.write_text("login: {gateway: https://g.example}\nbrowser: {allowed_services: [Perplexty]}\n")
    with pytest.raises(ValueError, match="Perplexty"):
        managed_baseline.load(p)


def test_the_example_blocks_something():
    assert len(blocked(managed_baseline.load(TOOLS / "examples/baseline.yaml"))) > 50


def test_catalogue_knows_the_usual_addresses():
    hosts = ["claude.com", "grok.com", "poe.com", "kimi.ai", "metaso.cn", "yiyan.baidu.com", "notebooklm.google.com", "chat.mistral.ai", "manus.im", "api.siliconflow.cn", "api.x.ai",
             "api.groq.com", "www.kimi.com", "chat.z.ai", "chat.minimaxi.com", "character.ai", "jan.ai", "cody.dev"]
    assert [h for h in hosts if not service(h)] == ["jan.ai", "cody.dev"], "these two are not in it: the list is a sample, not a promise"
    names = [s["app"] for s in catalogue()]
    domains = [d for s in catalogue() for d in s["domains"]]
    assert len(names) == len(set(names)) and len(domains) == len(set(domains)) and all(s["source"] for s in catalogue())


# ---------- packages and the way out ----------

PACKAGES = {"npm_registry": "https://npm.corp.example/", "pypi_index": "https://pypi.corp.example/simple/", "min_age_days": 7}


def test_package_managers_wait_and_run_no_scripts():
    out = managed_baseline.build({"login": {"gateway": GW}, "packages": PACKAGES | {"brew_bottles": "https://brew.corp.example"}})
    assert out["npmrc"].splitlines()[1:] == ["registry=https://npm.corp.example/", "ignore-scripts=true", "min-release-age=7"]
    pip = configparser.ConfigParser()
    pip.read_string(out["pip.conf"])
    assert dict(pip["global"]) == {"index-url": "https://pypi.corp.example/simple/", "uploaded-prior-to": "P7D", "only-binary": ":all:"}
    assert "HOMEBREW_SYSTEM_ENV_TAKES_PRIORITY=1" in out["brew.env"] and "HOMEBREW_BOTTLE_DOMAIN=https://brew.corp.example" in out["brew.env"]
    assert not {"npmrc", "pip.conf", "brew.env"} & set(managed_baseline.build({"login": {"gateway": GW}}))


@pytest.mark.parametrize("bad", [{"npm_registry": "http://npm.corp.example/"}, {"min_age_days": 0}, {"min_age_days": "7\nregistry=x"}, {"colour": 1}, {"pypi_index": "https://a.example/\nx=1"}])
def test_a_wrong_package_policy_is_refused(tmp_path, bad):
    p = tmp_path / "b.json"
    p.write_text(json.dumps({"login": {"gateway": GW}, "packages": PACKAGES | bad}))
    with pytest.raises(ValueError, match="packages"):
        managed_baseline.load(p)


def acl(text, name):
    return {d for line in text.splitlines() if line.startswith(f"acl {name} dstdomain") for d in line.split()[3:]}


def test_the_way_out_is_closed_by_default():
    text = managed_baseline.build({"login": {"gateway": GW, "claude_org": ["x"]}, "network_allow": ["github.com", "api.github.com"]})["squid-egress.conf"]
    rules = [line for line in text.splitlines() if line.startswith("http_access")]
    assert rules[-1] == "http_access deny all" and rules.index("http_access allow company_ok") < rules.index("http_access deny ai_services")
    assert {"ai-gw.corp.example", ".claude.ai", ".github.com"} <= acl(text, "company_ok") and ".api.github.com" not in acl(text, "company_ok")
    assert {".chatgpt.com", ".siliconflow.cn"} <= acl(text, "ai_services") and ".claude.ai" not in acl(text, "ai_services")


# ---------- configuration profiles ----------

def test_a_profile_holds_the_same_settings_as_the_file(tmp_path):
    d = managed_baseline.load(TOOLS / "examples/baseline.yaml")
    out = managed_baseline.build(d)
    for plist, name in (("com.anthropic.claudecode", "claude-managed-settings"), ("com.google.Chrome", "chrome-policy"), ("com.microsoft.Edge", "edge-policy")):
        assert plistlib.loads(out[f"{plist}.plist"].encode()) == json.loads(out[f"{name}.json"])
    p = tmp_path / "com.anthropic.claudecode.plist"
    p.write_text(out[p.name])
    assert not managed_baseline.drift(d, {"claude": p})
    p.write_bytes(plistlib.dumps({"permissions": {}}, fmt=plistlib.FMT_BINARY))
    assert {f.rule for f in managed_baseline.drift(d, {"claude": p})} == {"H003"}
    p.write_text("broken")
    assert {f.rule for f in managed_baseline.drift(d, {"claude": p})} == {"H002"}


def test_a_broken_profile_is_no_crash_and_no_pass(home, tmp_path):
    put(home / ".claude/settings.json", {})
    (tmp_path / "x.plist").write_text("broken")
    f = client_access.check(home, GW, {}, {"claude": tmp_path / "x.plist", "codex": tmp_path / "no"})
    assert {"E003", "E006"} <= {x.rule for x in f}


def test_a_profile_counts_before_the_file(tmp_path, monkeypatch):
    p = tmp_path / "x.plist"
    monkeypatch.setattr(managed_baseline.client_settings, "PROFILE", str(p))
    assert managed_baseline.live_path("claude", "darwin").name == "managed-settings.json"
    p.write_text("")
    assert managed_baseline.live_path("claude", "darwin") == p and managed_baseline.live_path("claude", "linux") != p and managed_baseline.live_path("codex", "darwin") != p


WORKSPACE = 'allowed_chatgpt_workspaces = ["00000000-0000-0000-0000-000000000000"]\n'


@pytest.mark.parametrize("managed,rules", [
    ("# chatgpt\n", {"E003"}),
    ('forced_login_method = "chatgpt"\n', {"E003"}),  # any account of ChatGPT, also a private one; and no key of this file
    ('allowed_login_methods = ["chatgpt"]\n', {"E003"}),
    ("allowed_chatgpt_workspaces = []\n", {"E003"}),  # login with an API key is still possible
    (WORKSPACE, {"E004"}),
    (WORKSPACE + 'allowed_login_methods = ["chatgpt", "api"]\n', {"E004"}),
    ("= broken", {"E003", "E006"}),
    (WORKSPACE + 'allowed_login_methods = ["chatgpt"]\n', set()),
])
def test_codex_is_only_locked_by_a_named_workspace(home, tmp_path, managed, rules):
    put(home / ".codex/auth.json", {"auth_mode": "chatgpt", "tokens": {"account_id": "personal"}})
    put(tmp_path / "requirements.toml", managed)
    assert {x.rule for x in check(home, tmp_path, codex=tmp_path / "requirements.toml")} == rules


def test_the_baseline_with_a_workspace_locks_codex(home, tmp_path):
    put(home / ".codex/config.toml", 'model = "x"\n')
    put(tmp_path / "requirements.toml", managed_baseline.codex({"login": {"chatgpt_workspace": ["w1"]}}))
    assert check(home, tmp_path, codex=tmp_path / "requirements.toml") == []

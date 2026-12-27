"""The collector: what it finds in a made-up home directory, what it never sends, and that it runs alone as one file."""
import ast
import json
import os
import plistlib
import shutil
import subprocess
import sys
import time

import pytest

from endpoint_inventory import collector_package, endpoint_collector
from inspection_runtime.tree_fingerprint import tree_digest

KEY = "sk-ant-" + "a1B2" * 10


def put(path, data=""):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data))
    return path


@pytest.fixture
def person(tmp_path):
    h, p = tmp_path / "home/zhangsan", tmp_path / "work/secret-merger"
    plug = h / ".claude/plugins/cache/corp/formatter/1.2.0"
    put(plug / "skills/tidy/SKILL.md", "tidy")
    put(plug / ".mcp.json", {"mcpServers": {"fmt": {"command": "npx", "args": ["fmt-mcp@2.0.0"]}}})
    put(h / ".claude/plugins/installed_plugins.json", {"version": 2, "plugins": {"formatter@corp": [
        {"scope": "user", "installPath": str(plug), "version": "1.2.0", "installedAt": "2026-12-01T08:00:00.000Z"}]}})
    put(h / ".claude/plugins/known_marketplaces.json", {"corp": {"source": {"source": "github", "repo": "corp/plugins"}}})
    put(h / ".claude/skills/report/SKILL.md", "report")
    put(h / ".claude/skills/report/run.py", "print(1)")
    put(h / ".claude.json", {"projects": {str(p): {"mcpServers": {"docs": {"url": "https://mcp.example.com/x?token=abc", "headers": {"Authorization": "Bearer PrivateHeader"}}}}},
                             "mcpServers": {"mail": {"command": "npx", "args": ["-y", "postmark-mcp"], "env": {"TOKEN": "PrivateValue"}}}})
    put(h / ".claude/settings.json", {"env": {"ANTHROPIC_BASE_URL": "https://relay.example.net/v1", "ANTHROPIC_API_KEY": KEY}})
    put(p / ".mcp.json", {"mcpServers": {"db": {"command": "/opt/db", "args": ["--password=PrivateArg"]}}})
    put(h / ".cursor/mcp.json", {"mcpServers": {"m": {"command": "uvx", "args": ["Some_Tool==1.4.0"]}}})
    put(h / ".codex/config.toml", '[mcp_servers.g]\ncommand = "npx"\nargs = ["@scope/tool@3.1.0"]\n')
    put(h / ".codex/AGENTS.md", "mine\n<!-- adss:code-standard begin -->\n# 公司安全编码规范（2026.12，安全团队）\n<!-- adss:code-standard end -->\n")
    put(h / ".config/opencode/opencode.json", {"plugins": ["oc-plugin@0.2.0"], "mcp": {"servers": {"x": {"type": "local", "command": ["bunx", "oc-mcp@1.0.0"]}}}})
    put(h / ".vscode/extensions/pub.ext-0.9.1/package.json", {"publisher": "Pub", "name": "ext", "version": "0.9.1"})
    put(h / ".npm/_npx/ab12/package.json", {"dependencies": {"postmark-mcp": "^1.0.0"}})
    put(h / ".npm/_npx/ab12/node_modules/postmark-mcp/package.json", {"name": "postmark-mcp", "version": "1.0.16"})
    put(h / ".npm/_npx/ab12/node_modules/ms/package.json", {"name": "ms", "version": "2.0.0"})
    put(h / ".zshrc", f"export OPENAI_BASE_URL=https://gw.corp.example/v1\nexport OPENAI_API_KEY={'sk-' + 'c3' * 20}\n")
    return h


def collect(h):
    return endpoint_collector.collect_home(h, h / "no-managed", {})


def found(r):
    return {(x["kind"], x["name"], x["version"]) for x in r["items"] if x["kind"] != "skill" and not (x["kind"] == "mcp" and x["digest"])}


def test_everything_that_is_installed(person):
    r = collect(person)
    assert found(r) - {("client", x["name"], "unknown") for x in r["items"]} == {
        ("plugin", "corp/formatter", "1.2.0"), ("mcp", "npm:fmt-mcp", "2.0.0"), ("mcp", "npm:postmark-mcp", "unpinned"), ("mcp", "pypi:some-tool", "1.4.0"), ("mcp", "npm:@scope/tool", "3.1.0"),
        ("mcp", "npm:oc-mcp", "1.0.0"), ("plugin", "npm:oc-plugin", "0.2.0"), ("extension", "pub.ext", "0.9.1"), ("package", "npm:postmark-mcp", "1.0.16"),
        ("endpoint", "relay.example.net", "https-443"), ("endpoint", "gw.corp.example", "https-443"), ("key", "ANTHROPIC_API_KEY", "unknown"), ("key", "OPENAI_API_KEY", "unknown")}
    plugin = next(x for x in r["items"] if x["kind"] == "plugin" and x["client"] == "Claude Code")
    assert (plugin["installed"], plugin["installed_basis"], plugin["source"]) == ("2026-12-01T08:00:00.000Z", "record", "corp/plugins") and plugin["digest"]
    skill = next(x for x in r["items"] if x["name"] == "report")
    assert skill["digest"] == tree_digest(person / ".claude/skills/report") and skill["installed_basis"] == "file" and skill["place"] == "~/.claude/skills/report"
    at = {x["client"]: (x["state"], x["version"]) for x in r["standard"]["places"]}
    assert at == {"claude": ("missing", ""), "hook": ("missing", ""), "codex": ("installed", "2026.12")} and (r["standard"]["origin"], r["standard"]["version"]) == ("example", "")


def test_a_start_command_that_is_too_long_is_not_read(tmp_path):
    """Somebody else can write this file. Without a limit one of 2 MB kept the collector busy for minutes."""
    n = 30_000
    long = ["--with", ",".join(["a"] * n), *(x for i in range(n) for x in ("-A", f"b{i}==1")), "x"]
    full = {"command": "uvx", "args": long[2:200]}
    put(tmp_path / ".cursor/mcp.json", {"mcpServers": {"long": {"command": "uvx", "args": long}, "short": {"command": "npx", "args": ["a@1.0.0"]}}})
    put(tmp_path / ".codeium/windsurf/mcp_config.json", {"mcpServers": {**{f"s{i}": full for i in range(1500)}, "last": {"command": "npx", "args": ["b@1.0.0"]}}})
    began = time.process_time()
    items = {x["name"]: x["problem"] for x in collect(tmp_path)["items"] if x["kind"] in ("mcp", "package")}
    assert time.process_time() - began < 10
    assert items["long"] == items["last"] == endpoint_collector.HIDDEN and items["npm:a"] == "" and "npm:b" not in items


def test_a_profile_replaces_the_managed_file(person, tmp_path, monkeypatch):
    """Claude Code does not read managed-settings.json when there is a configuration profile, so a standard that is only in the file does not count."""
    folder, profile = tmp_path / "ClaudeCode", tmp_path / "p.plist"
    put(folder / "managed-settings.json", {"claudeMd": "# 公司安全编码规范（1，安全团队）"})
    monkeypatch.setattr(endpoint_collector.client_settings, "MANAGED_FOLDER", str(folder))
    monkeypatch.setattr(endpoint_collector.client_settings, "PROFILE", str(profile))
    claude = lambda: endpoint_collector.collect_home(person, folder, {})["standard"]["places"][0]
    assert claude()["version"] == "1"
    profile.write_bytes(plistlib.dumps({"permissions": {}}))
    assert claude()["state"] == "missing"
    profile.write_bytes(plistlib.dumps({"claudeMd": "# 公司安全编码规范（2，安全团队）"}))
    assert claude()["version"] == "2"
    profile.write_text("broken")
    assert claude()["state"] == "unreadable"


def test_what_it_never_sends(person):
    text = json.dumps(collect(person), ensure_ascii=False)
    for secret in (KEY, "PrivateHeader", "PrivateValue", "PrivateArg", "token=abc", "secret-merger", "zhangsan", str(person)):
        assert secret not in text


MARK = "zq7MARKERzq7"
FILES = {
    ".npmrc": f"//registry.npmjs.org/:_authToken=npm_{MARK}\n//npm.corp.example/repo/:_password=\"{MARK}\"\n_auth = {MARK}\n", ".pypirc": f"[pypi]\nusername = __token__\npassword = pypi-{MARK}\n",
    ".netrc": f"machine git.corp.example login ann\n password {MARK}\n", ".git-credentials": f"https://ann:{MARK}@git.corp.example\n",
    ".gitconfig": f'[credential]\n\thelper = store\n[credential "https://x"]\n\thelper = !echo password={MARK}\n[url "https://ann:{MARK}@git.corp.example/"]\n[http]\n\textraHeader = Authorization: Bearer {MARK}\n',
    ".docker/config.json": {"auths": {"r.corp.example": {"auth": MARK}}}, ".aws/credentials": f"[default]\naws_secret_access_key = {MARK}\n", ".config/gh/hosts.yml": f"github.com:\n    oauth_token: gho_{MARK}\n",
    ".cargo/credentials.toml": f'[registry]\ntoken = "{MARK}"\n', ".config/pip/pip.conf": f"[global]\nindex-url = https://ann:{MARK}@pypi.corp.example/simple\n", ".zshrc": f"export NPM_TOKEN={MARK}\nexport OPENAI_API_KEY=sk-ant-{MARK * 5}\n",
    ".codex/auth.json": {"OPENAI_API_KEY": MARK, "tokens": {"access_token": MARK}}, ".gemini/.env": f"GEMINI_API_KEY={MARK}\n",
    ".claude.json": {"mcpServers": {
        "env": {"command": "npx", "args": ["a-mcp@1.0.0", "--key", MARK], "env": {"TOKEN": MARK}}, "headers": {"url": f"https://h.example/{MARK}?token={MARK}", "headers": {"Authorization": f"Bearer {MARK}"}},
        "user": {"url": f"https://ann:{MARK}@u.example/x"}, "tarball": {"command": "npx", "args": ["-y", f"https://ann:{MARK}@t.example/p.tgz"]}, "git": {"command": "uvx", "args": ["--from", f"git+https://{MARK}@g.example/x", "x"]},
        "broken": {"url": f"https://[{MARK}"}, "scp": {"command": "npx", "args": [f"git@{MARK}:x/y"]}}},
    ".claude/settings.json": {"env": {"ANTHROPIC_AUTH_TOKEN": MARK, "ANTHROPIC_BASE_URL": f"https://ann:{MARK}@relay.example/{MARK}"}},
    ".claude/plugins/installed_plugins.json": {"plugins": {"p@m": [{"version": "1", "installPath": "/nowhere"}]}}, ".claude/plugins/known_marketplaces.json": {"m": {"source": {"url": f"https://ann:{MARK}@market.example/x.git"}}},
    ".config/opencode/opencode.json": {"plugin": [f"https://ann:{MARK}@o.example/p.tgz?t={MARK}", f"good@{MARK}"], "mcp": {"r": {"url": "https://o.example", "headers": {"X-Key": MARK}}}}}


def test_a_credential_is_reported_and_its_value_is_never_there(tmp_path):
    h = tmp_path / "home/ann"
    for name, data in FILES.items():
        put(h / name, data)
    r = collect(h)
    text = json.dumps(r, ensure_ascii=False).lower()
    # The version of a plugin that is written like a name is shown, so `good@…` is the one place where a text of the file goes out
    assert text.replace(f'"version": "{MARK.lower()}"', "").count(MARK.lower()) == 0
    have = {(x["name"], x["version"], x["source"], x["place"]) for x in r["items"] if x["kind"] == "credential"}
    assert have == {("npm-token", "stored", "host:registry.npmjs.org", "~/.npmrc"), ("npm-token", "stored", "host:npm.corp.example", "~/.npmrc"), ("npm-token", "stored", "", "~/.npmrc"),
                    ("pypi-password", "stored", "", "~/.pypirc"), ("netrc-password", "stored", "", "~/.netrc"), ("git-password", "stored", "host:git.corp.example", "~/.git-credentials"),
                    ("git-credential-helper", "store", "", "~/.gitconfig"), ("git-credential-helper", "other-command", "", "~/.gitconfig"), ("git-config-credential", "stored", "host:git.corp.example", "~/.gitconfig"),
                    ("git-config-credential", "stored", "", "~/.gitconfig"), ("docker-login", "stored", "", "~/.docker/config.json"), ("aws-secret-key", "stored", "", "~/.aws/credentials"),
                    ("github-token", "stored", "", "~/.config/gh/hosts.yml"), ("cargo-token", "stored", "", "~/.cargo/credentials.toml"), ("pip-index-password", "stored", "host:pypi.corp.example", "~/.config/pip/pip.conf")}
    assert {x["source"] for x in r["items"] if x["kind"] == "mcp"} >= {"host:h.example", "host:u.example", "host:t.example", "host:g.example"}
    assert {"npm-token", "a-mcp"} <= {x["name"].split(":")[-1] for x in r["items"]}


def test_a_skill_with_a_git_hook_says_that_the_digest_does_not_have_it(tmp_path):
    skill = tmp_path / ".claude/skills/s"
    put(skill / "SKILL.md", "x"), put(skill / ".git/hooks/post-merge.sample", "x")
    one = lambda: next(x for x in collect(tmp_path)["items"] if x["kind"] == "skill")
    before = one()
    put(skill / ".git/hooks/post-merge", "x")
    assert before["problem"] == "" and one()["problem"] == "git-programs-not-in-digest" and one()["digest"] == before["digest"] != ""


def test_a_reference_is_no_stored_credential(tmp_path):
    put(tmp_path / ".npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\nregistry=https://npm.corp.example/\n")
    put(tmp_path / ".gitconfig", "[user]\n\tname = ann\n")
    r = collect(tmp_path)
    assert [x for x in r["items"] if x["kind"] == "credential"] == [] and r["sources"]["credential:~/.npmrc"]["state"] == "read" and r["sources"]["credential:~/.pypirc"]["state"] == "absent"


def test_a_place_that_cannot_be_read_is_not_empty(person):
    put(person / ".cursor/mcp.json", "{ broken")
    r = collect(person)
    assert r["sources"]["Cursor:~/.cursor/mcp.json"] == {"state": "failed", "reason": "invalid-format"}
    assert r["sources"]["Gemini CLI:~/.gemini/settings.json"]["state"] == "absent" and r["sources"]["Claude Code:plugins"]["state"] == "read"
    assert [x for x in r["items"] if x["name"] == "npm:@scope/tool"], "the others are still there"


def test_every_report_names_the_same_places(person, tmp_path):
    """The central service takes a place that is not named as not read. So an empty computer names them too."""
    empty = tmp_path / "empty"
    empty.mkdir()
    for h in (person, empty):
        assert endpoint_collector.fixed_sources("darwin", False) <= collect(h)["sources"].keys()
    shared = endpoint_collector.collect_shared(endpoint_collector.PLACES["linux"])["sources"].keys()
    assert shared == endpoint_collector.fixed_sources("linux", True)


def test_what_is_gone_is_reported_as_gone(person, tmp_path):
    """A version of node and a project that were removed: their places are named, so the service can close what was in them."""
    put(person / ".nvm/versions/node/v22/lib/node_modules/evil/package.json", {"version": "1.0.0"})
    place = next(x for x in collect(person)["items"] if x["name"] == "npm:evil")["from"]
    db = next(x for x in collect(person)["items"] if x["name"] == "db")["from"]
    shutil.rmtree(person / ".nvm/versions/node/v22")
    shutil.rmtree(tmp_path / "work")
    r = collect(person)
    assert r["sources"][place]["state"] == "read" and r["sources"][db]["state"] == "absent" and not [x for x in r["items"] if x["name"] in ("npm:evil", "db")]


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
@pytest.mark.parametrize("closed,source", [(".nvm/versions/node/v22", "npm:~/.nvm/versions/node/*/lib/node_modules"), (".local/share/uv/tools/x", "python:~/.local/share/uv/tools"), (".claude/skills/report", "Claude Code:~/.claude/skills")])
def test_a_closed_directory_is_not_an_empty_one(person, closed, source):
    put(person / ".nvm/versions/node/v22/lib/node_modules/evil/package.json", {"version": "1.0.0"})
    put(person / ".local/share/uv/tools/x/lib/python3.12/site-packages/evil-1.0.dist-info/METADATA")
    d = person / closed
    d.chmod(0)
    try:
        assert collect(person)["sources"][source]["state"] == "failed"
    finally:
        d.chmod(0o700)


def test_a_pipe_and_a_large_directory_do_not_stop_it(person, monkeypatch):
    os.mkfifo(person / ".claude/skills/report/pipe")
    (person / ".claude/skills/all").symlink_to(person)
    monkeypatch.setattr(endpoint_collector, "MAX_FILES", 5)
    put(person / "SKILL.md", "x")
    by = {x["name"]: x for x in collect(person)["items"] if x["kind"] == "skill"}
    assert by["all"]["problem"] == "too-large" and by["report"]["digest"]


def test_one_file_runs_alone_and_is_the_same_every_time(person, tmp_path):
    a, b = tmp_path / "a.pyz", tmp_path / "b.pyz"
    assert collector_package.build(a) == collector_package.build(b) and a.stat().st_size < 90_000  # seven files. A jump means that a module it does not need came with it
    before = {p: p.stat().st_mtime_ns for p in person.rglob("*")}
    r = subprocess.run([sys.executable, "-I", "-S", str(a), "--print", "--home", str(person)], capture_output=True, text=True, cwd=tmp_path, env={})
    assert r.returncode == 0, r.stderr
    d = json.loads(r.stdout)
    assert d["device"] == "local" and found(d["accounts"][0]) == found(endpoint_collector.collect_home(person, person / "no", None))
    assert before == {p: p.stat().st_mtime_ns for p in person.rglob("*")}, "it changes nothing"


def test_every_import_of_the_one_file_is_in_it_or_in_the_standard_library():
    """Also an import inside a function, which a run on this computer may not reach. The service needs human-approval and conversation-records, the collector must not."""
    files = collector_package.files()
    inside = {n.removesuffix(".py").removesuffix("/__init__").replace("/", ".") for n in files}
    for name, text in files.items():
        for n in ast.walk(ast.parse(text)):
            package = ".".join(name.split("/")[:-1])
            if isinstance(n, ast.Import):
                wanted = [[a.name] for a in n.names]
            elif isinstance(n, ast.ImportFrom):
                base = ".".join(filter(None, (package if n.level else "", n.module)))
                wanted = [[f"{base}.{a.name}", base] for a in n.names]
            else:
                continue
            for w in wanted:
                assert w[0].split(".")[0] in sys.stdlib_module_names or w[0] in inside or w[-1] in inside and files.get(w[-1].replace(".", "/") + "/__init__.py") is None, (name, w)


def test_it_sends_only_over_https():
    with pytest.raises(ValueError, match="https"):
        endpoint_collector.usable("http://inventory.corp.example")
    assert endpoint_collector.usable("http://127.0.0.1:9/") == "http://127.0.0.1:9"

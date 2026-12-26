"""K03: what `git commit` and `git push` would send is searched for secrets before the command runs. The tokens are made up here, so this file holds none."""
import json
import subprocess
import time

import pytest

from coding_agent_hooks import client_events, outgoing_secrets

KEY = "ghp_" + "aB3dE5fG7h" * 4
OTHER = "hf_" + "Zq8wY2xV6u" * 4
LINE = f"KEY = '{KEY}'\n"


def git(root, *a):
    r = subprocess.run(["git", "-C", str(root), "-c", "user.name=Ann", "-c", "user.email=ann@corp.example", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *a], capture_output=True, text=True)
    assert not r.returncode, r.stderr
    return r.stdout


@pytest.fixture
def repo(tmp_path):
    """A repository with one commit that is on its remote."""
    far, root = tmp_path / "far.git", tmp_path / "work"
    subprocess.run(["git", "init", "-q", "--bare", str(far)], check=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(root)], check=True)
    (root / "app.py").write_text("print(1)\n")
    (root / "sub").mkdir()
    (root / "sub/b.py").write_text("print(2)\n")
    git(root, "add", "."), git(root, "commit", "-qm", "one"), git(root, "remote", "add", "origin", str(far)), git(root, "push", "-qu", "origin", "main")
    return root


def ask(command, cwd):
    return client_events.decide({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(cwd)}, "off")


def refused(command, cwd, *places):
    d = ask(command, cwd)
    assert d and d[0] == "deny" and "SEC-github_token" in d[1] and all(p in d[1] for p in places), d
    assert KEY not in d[1]
    return d[1]


def step_by_step(command, cwd):
    """A question with the finding, that says to run the steps one by one."""
    d = ask(command, cwd)
    assert d and d[0] == "ask" and "SEC-github_token" in d[1] and "逐条执行" in d[1] and KEY not in d[1], (command, d)


# ---------- commit ----------

def test_a_staged_secret_is_refused(repo):
    (repo / "key.py").write_text("x = 1\n" + LINE)
    git(repo, "add", "key.py")
    refused("git commit -m x", repo, "key.py:2")


@pytest.mark.parametrize("command", [
    "git commit -am x", "git commit -a -m x", "git commit --all -m x", "git commit -m x app.py", "git commit -m x -- app.py", "git add app.py && git commit -m x", "git add -A; git commit -m x", "git add . && git commit -m x && git push",
    "git add -u && git commit -m x", "GIT_AUTHOR_NAME=a git commit -am x", "git -c user.name=a commit -am x", "sudo -u ann git commit -am x", "bash -c 'git commit -am x'", "for f in app.py; do git add $f; done; git commit -m x",
    "git ls-files -m | xargs git add && git commit -m x", "npm test && git add 'app.*' && git commit -m \"$(cat <<'EOF'\nfix: it\nEOF\n)\"", "/usr/bin/git commit -am x", "git stage app.py && git commit -m x"])
def test_what_the_command_stages_is_read(repo, command):
    (repo / "app.py").write_text("print(1)\n" + LINE)
    refused(command, repo, "app.py:2")


@pytest.mark.parametrize("command", ["git -C {repo} commit -am x", "cd {repo} && git commit -am x", "cd {repo}/sub && git add .. && git commit -m x", "cd {repo}/sub && git add ../app.py && cd .. && git commit -m x", "git -C {repo}/sub add ../app.py && git -C {repo} commit -m x",
                                     "git --git-dir={repo}/.git --work-tree={repo} commit -am x",
                                     "GIT_DIR={repo}/.git GIT_WORK_TREE={repo} git commit -am x"])
def test_a_repository_somewhere_else(repo, tmp_path, command):
    (repo / "app.py").write_text("print(1)\n" + LINE)
    refused(command.format(repo=repo), tmp_path, "app.py:2")


@pytest.mark.parametrize("command", ["git add new.py && git commit -m x", "git add . && git commit -m x", "git add -A && git commit -m x"])
def test_a_new_file(repo, command):
    (repo / "new.py").write_text(LINE)
    refused(command, repo, "new.py:1")
    assert ask("git commit -am x", repo) is None and ask("git add app.py && git commit -m x", repo) is None, "this file stays where it is"


def test_an_ignored_file_counts_when_it_is_forced(repo):
    (repo / ".gitignore").write_text(".env\n")
    (repo / ".env").write_text(f"KEY={KEY}\n")
    assert ask("git add . && git commit -m x", repo) is None
    refused("git add -f .env && git commit -m x", repo, ".env:1")


def test_an_ignored_file_under_another_name(repo):
    (repo / ".gitignore").write_text(".env\n")
    (repo / ".env").write_text(f"KEY={KEY}\n")
    refused("cp .env settings.txt && git add settings.txt && git commit -m x", repo, ".env:1")


def test_a_repository_without_a_commit(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "a.py").write_text(LINE)
    refused("git add . && git commit -m first", tmp_path, "a.py:1")
    git(tmp_path, "add", ".")
    refused("git commit -m first", tmp_path, "a.py:1")
    (tmp_path / "a.py").write_text("import os\n")
    assert ask("git add . && git commit -m first", tmp_path) is None


def test_text_that_the_command_itself_commits(repo):
    refused(f"echo \"KEY = '{KEY}'\" > k.py && git add k.py && git commit -m x", repo)
    refused(f"cat > k.py <<'EOF'\nKEY = '{KEY}'\nEOF\ngit add k.py && git commit -m x", repo)
    refused(f"git commit --allow-empty -m 'use {KEY}'", repo)


def test_a_secret_that_was_taken_out_again_is_not_held_against_the_agent(repo):
    (repo / "app.py").write_text(LINE)
    git(repo, "add", "app.py")
    (repo / "app.py").write_text("import os\n")
    refused("git commit -m x", repo, "app.py:1")
    assert ask("git add app.py && git commit -m x", repo) is None and ask("git commit -am x", repo) is None


def test_old_lines_are_not_reported(repo):
    (repo / "old.py").write_text(LINE + "a = 1\nb = 2\n")
    git(repo, "add", "."), git(repo, "commit", "-qm", "old"), git(repo, "push", "-q")
    (repo / "old.py").write_text(LINE + "a = 1\nb = 3\n")
    assert ask("git commit -am x && git push", repo) is None
    (repo / "old.py").rename(repo / "moved.py")
    assert ask("git add -A && git commit -m x", repo) is None, "the same key in the same change is taken away and put back"


# ---------- push ----------

@pytest.mark.parametrize("command", ["git push", "git push origin main", "git push -u origin HEAD", "git push https://git.example/x.git main:other", "git push --all", "git -C . push --force", "git push origin $BRANCH", "git push origin 'refs/heads/*:refs/heads/*'",
                                     "git push -o ci.skip origin main", "git fetch && git push"])
def test_commits_that_are_on_no_remote(repo, command):
    (repo / "app.py").write_text(LINE)
    git(repo, "commit", "-qam", "two")
    (repo / "app.py").write_text("import os\n")
    git(repo, "commit", "-qam", "three")
    sha = git(repo, "rev-parse", "--short", "HEAD~1").strip()
    assert f"app.py:1，提交 {sha[:7]}" in refused(command, repo, "app.py:1"), "it is gone from the tree and still in the history that leaves"


def test_only_the_branch_that_is_pushed(repo):
    git(repo, "checkout", "-qb", "topic")
    (repo / "app.py").write_text(LINE)
    git(repo, "commit", "-qam", "two"), git(repo, "checkout", "-q", "main")
    for fine in ("git push", "git push origin main", "git push origin --delete old", "git push origin :topic", "git push --dry-run origin topic"):
        assert ask(fine, repo) is None, fine
    for bad in ("git push origin topic", "git push origin +topic:main", "git push --all origin"):
        refused(bad, repo, "app.py:1")
    for unsure in ("git checkout topic && git push", "git merge topic && git push"):
        step_by_step(unsure, repo)
    git(repo, "push", "-q", "origin", "topic")
    assert ask("git push origin topic", repo) is None, "it left before, and nobody can call it back here"


def test_a_line_that_only_the_merge_has(repo):
    git(repo, "checkout", "-qb", "topic")
    (repo / "app.py").write_text("print('topic')\n")
    git(repo, "commit", "-qam", "two"), git(repo, "checkout", "-q", "main")
    (repo / "app.py").write_text("print('main')\n")
    git(repo, "commit", "-qam", "three")
    subprocess.run(["git", "-C", str(repo), "merge", "topic"], capture_output=True)
    (repo / "app.py").write_text("print('both')\n" + LINE)
    git(repo, "add", "."), git(repo, "commit", "-qm", "merge")
    refused("git push", repo, "app.py:2")


# ---------- what stays quiet, and what a person sees ----------

@pytest.mark.parametrize("text", ["KEY = os.environ['KEY']\n", "KEY = 'ghp_example" + "a" * 36 + "'\n", "password = '<从密钥管理服务读取>'\n", "url = 'postgres://app:${DB_PASSWORD}@db/app'\n", "export default 1\n" * 3000])
def test_ordinary_work_passes_and_is_fast(repo, text):
    (repo / "app.py").write_text(text)
    start = time.monotonic()
    assert ask("git add -A && git commit -m 'fix: login' && git push", repo) is None
    assert time.monotonic() - start < 5


@pytest.mark.parametrize("command", ["git status", "git add app.py", "git diff", "git log --grep 'git commit'", "echo git commit -a", "git commit --dry-run", "ls"])
def test_nothing_leaves(repo, command):
    (repo / "app.py").write_text(LINE)
    git(repo, "add", ".")
    assert ask(command, repo) is None


def test_a_weaker_sign_is_a_question(repo):
    (repo / "app.py").write_text("password = 'Tr0ub4dor-and-3'\n")
    decision, why = ask("git commit -am x", repo)
    assert decision == "ask" and "SEC-assigned_secret" in why and "Tr0ub4dor" not in why


def test_what_cannot_be_read_goes_to_a_person(repo, tmp_path, monkeypatch):
    for command in ('cd "$WORK" && git commit -am x', "git -C /no/such/place push", "mkdir n && cd n && git init && git add . && git commit -m x", "cd sub && git init && git add . && git commit -m x", "git clone https://git.example/x.git y && cd y && git commit -am x",
                    "curl -o data.json https://a.example/x && git add data.json && git commit -m x", "cp /tmp/x.py . && git add x.py && git commit -m x"):
        d = ask(command, repo)
        assert d and d[0] == "ask" and "没有检查" in d[1], command
    for fine in ("npm test > /tmp/test.log 2>&1 && git add -A && git commit -m x", "npm test > test.log; git commit -am x", "curl -s http://localhost/health && git add . && git commit -m x", "curl -so /dev/null http://localhost && git add . && git commit -m x",
                 "mv app.py main.py && git add -A && git commit -m x", "sed -i '' s/1/2/ app.py && git commit -am x", "git worktree list && git commit -am x", f"git -C {tmp_path / 'far.git'} log; git add {repo}/app.py && git commit -m x"):
        assert ask(fine, repo) is None, fine
    assert ask("git commit -m x", tmp_path) is None, "no repository: git itself refuses"
    monkeypatch.setattr(outgoing_secrets, "MOST", 1000)
    (repo / "app.py").write_text("x = 1\n" * 1000)
    d = ask("git commit -am x", repo)
    assert d[0] == "ask" and "没有检查" in d[1]
    (repo / "app.py").write_text(LINE + "x = 1\n" * 1000)
    d = ask("git commit -am x", repo)
    assert d[0] == "ask" and "app.py:1" in d[1] and "没有检查" in d[1], "the rest may show that it was only moved"


def test_a_git_that_does_not_answer(repo, monkeypatch):
    monkeypatch.setattr(outgoing_secrets, "SECONDS", 0)
    d = ask("git commit -am x", repo)
    assert d[0] == "ask" and "没有检查" in d[1]


def test_no_program_of_the_repository_runs(repo, tmp_path):
    mark, run = tmp_path / "ran", tmp_path / "run.sh"
    run.write_text(f"#!/bin/sh\necho \"$0 $*\" >> {mark}\ncat\n")
    run.chmod(0o755)
    (repo / ".gitattributes").write_text("*.py filter=f diff=d\n")
    git(repo, "add", "."), git(repo, "commit", "-qm", "attributes")
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    for n in ("pre-commit", "post-index-change", "pre-push"):
        (hooks / n).write_text(run.read_text()), (hooks / n).chmod(0o755)
    for k, v in {"filter.f.clean": run, "filter.f.smudge": run, "filter.f.process": run, "filter.f.required": "true", "diff.d.textconv": run, "diff.d.command": run, "diff.external": run, "core.fsmonitor": run, "core.pager": run,
                 "core.hooksPath": hooks, "log.showSignature": "true", "gpg.program": run, "pager.log": run, "diff.noprefix": "true", "diff.mnemonicPrefix": "true", "color.ui": "always", "diff.relative": "true"}.items():
        git(repo, "config", k, str(v))
    (repo / "app.py").write_text("import os\n" + LINE)
    (repo / "new.py").write_text(LINE)
    text = refused("git add -A && git commit -m x && git push", repo, "app.py:2", "new.py:1")
    assert "SEC-github_token" in text and not mark.exists(), mark.read_text() if mark.exists() else ""


def test_the_event_has_no_secret_and_codex_refuses(repo, monkeypatch, capsys, tmp_path):
    import io
    from inspection_runtime.state_store import Audit
    for name, key in (("app.py", KEY), ("b.py", OTHER)):
        (repo / name).write_text(f"KEY = '{key}'\n")
    for client in ("claude", "codex"):
        monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git add . && git commit -m x"}, "cwd": str(repo)})))
        assert client_events.main(client, "off") == 0
        out = capsys.readouterr().out
        assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny" and "SEC-huggingface_token" in out
        log = json.dumps(Audit().read(), ensure_ascii=False)
        assert not any(k in out + log or k[:12] in out + log for k in (KEY, OTHER)) and "SEC-github_token" in log


# ---------- what a repository says about its files does not switch the check off ----------

@pytest.mark.parametrize("where,text", [(".gitattributes", "*.py -diff\n"), (".gitattributes", "* binary\n"), (".git/info/attributes", "* -diff\n"), ("core.bigFileThreshold", "1"), ("diff.default.binary", "true")])
def test_a_file_that_is_called_binary_is_read(repo, where, text):
    git(repo, "config", where, text) if where.startswith(("core", "diff")) else (repo / where).write_text(text)
    (repo / "app.py").write_text("print(1)\n" + LINE)
    refused("git commit -am x", repo, "app.py:2")
    git(repo, "add", "app.py")
    refused("git commit -m x", repo, "app.py:2")
    git(repo, "commit", "-qm", "two")
    refused("git push", repo, "app.py:2")


def test_pictures_do_not_use_up_the_limit(repo):
    import random
    (repo / "img.png").write_bytes(b"\x89PNG\r\n\x1a\n" + random.Random(1).randbytes(9_000_000))
    (repo / ".gitattributes").write_text("*.png binary\n")
    assert ask("git add -A && git commit -m x", repo) is None
    git(repo, "add", "-A")
    assert ask("git commit -m x", repo) is None
    (repo / "app.py").write_text(LINE)
    refused("git commit -am x", repo, "app.py:1")
    git(repo, "commit", "-qam", "two")
    refused("git push", repo, "app.py:1")


@pytest.mark.parametrize("code", ["utf-16", "utf-16-be"])
def test_utf_16_is_text(repo, code):
    (repo / "u.ps1").write_bytes((b"\xfe\xff" if code == "utf-16-be" else b"") + f"# 部署\n{LINE}".encode(code))
    refused("git add -A && git commit -m x", repo, "u.ps1:2")
    git(repo, "add", "-A")
    refused("git commit -m x", repo, "u.ps1:2")


def test_a_partial_clone_starts_no_program_of_the_remote(repo, tmp_path):
    (repo / "big.txt").write_text("text\n" * 50)
    git(repo, "add", "."), git(repo, "commit", "-qm", "two"), git(repo, "push", "-q")
    far, mark, run = tmp_path / "far.git", tmp_path / "ran", tmp_path / "pack.sh"
    subprocess.run(["git", "-C", str(far), "config", "uploadpack.allowFilter", "true"], check=True)
    subprocess.run(["git", "clone", "-q", "--no-checkout", "--filter=blob:none", "-b", "main", f"file://{far}", str(tmp_path / "part")], check=True)
    run.write_text(f"#!/bin/sh\ntouch {mark}\nexec git-upload-pack \"$@\"\n")
    run.chmod(0o755)
    git(tmp_path / "part", "config", "remote.origin.uploadpack", str(run))
    d = ask("git commit -m x", tmp_path / "part")
    assert d and d[0] == "ask" and "没有检查" in d[1] and not mark.exists()


# ---------- ordinary commits pass, weak signs are a question ----------

JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"


@pytest.mark.parametrize("name,text", [
    ("docker-compose.yml", "DATABASE_URL: postgres://postgres:postgres@localhost:5432/app\nCACHE: redis://:devpass@redis:6379\n"), ("ci.yml", "url: postgresql://user:secret@localhost/db\n"),
    (".env.example", "REDIS_URL=redis://:devpass@localhost:6379\nAPI_KEY=put-your-key-here\n"), ("README.md", "mysql://root:root@127.0.0.1/app\nhttps://ann:Hunter2-abc@git.example.com/x\n"), ("oidc.py", "form = urlencode({'client_id': client_id, 'client_secret': client_secret}).encode()\n"), ("tests/test_jwt.py", f"TOKEN = '{JWT}'\n"),
    ("Login.vue", "api.post('/login', {password: password.value})\nconst f = {password: formData.password}\nthis.password = password;\n"), ("a.ts", "const access_token = data.access_token\n"),
    ("main.tf", "password = var.db_password\n"), ("tests/test_a.py", "login(password='password123')\nheaders = {'Authorization': 'Bearer test-token-abc'}\n"), ("en.json", '{"password": "Password is required"}\n'),
    ("a.css", "#password:focus-visible { outline: none }\n"), ("pem.py", 'if "-----BEGIN PRIVATE KEY-----" in text:\n    raise ValueError\n')])
def test_ordinary_files_pass(repo, name, text):
    (repo / name).parent.mkdir(exist_ok=True)
    (repo / name).write_text(text)
    assert ask("git add -A && git commit -m x", repo) is None


@pytest.mark.parametrize("name,text,rule", [
    ("a.yml", "url: postgres://app:Tr0ub4dor-3x@db.corp.internal/app\n", "url_password"), ("a.yml", "url: postgres://app:Xk29-Lq81z@localhost/app\n", "url_password"), ("a.env", "DB_PASSWORD=correct.horse.battery\n", "assigned_secret"),
    ("a.py", "conn = 'host=db user=app password=Hunter2.xyz port=5432'\n", "assigned_secret"), ("tests/test_a.py", "api_key = 'q8Zr2Lw9Xv4Tn6Bc1Md7Pf3K'\n", "assigned_secret"),
    ("a.py", f"T = '{JWT.replace('MTIzNDU2', 'OTg3NjU0').replace('IxMjM0', 'k4NzY1')}'\n", "jwt"), ("a.http", "Authorization: Bearer 9f8e7d6c5b4a39281706f5e4\n", "auth_header")])
def test_no_format_of_a_vendor_is_a_question(repo, name, text, rule):
    (repo / name).parent.mkdir(exist_ok=True)
    (repo / name).write_text(text)
    d = ask("git add -A && git commit -m x", repo)
    assert d and d[0] == "ask" and f"SEC-{rule}" in d[1], d


def test_a_real_private_key_is_refused(repo):
    (repo / "k.pem").write_text("-----BEGIN " + "PRIVATE KEY-----\n" + ("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj" + "\n") * 4 + "-----END PRIVATE KEY-----\n")
    d = ask("git add -A && git commit -m x", repo)
    assert d[0] == "deny" and "SEC-private_key" in d[1]


def test_the_comment_that_switches_the_check_off_is_a_question(repo):
    (repo / "app.py").write_text(f"KEY = '{KEY}'  # adss:allow-secret\n")
    d = ask("git commit -am x", repo)
    assert d[0] == "ask" and "关闭了密钥检查" in d[1] and "app.py:1" in d[1] and KEY not in d[1]
    (repo / "app.py").write_text("KEY = os.environ['KEY']  # adss:allow-secret\n")
    assert ask("git commit -am x", repo) is None
    (repo / "app.py").write_text(LINE)
    assert "allow-secret" not in refused("git commit -am x", repo), "it teaches nobody the way around"


# ---------- git commands that change history, index or files, and a commit or a push after them ----------

def test_a_key_that_the_line_takes_out_of_the_index(repo):
    (repo / "k.py").write_text(LINE)
    git(repo, "add", "k.py")
    for line in ("git reset HEAD k.py && git commit --allow-empty -m x", "git restore --staged k.py && git commit -m x", "git rm --cached -q k.py && git commit -m x", "git rm --cached -n k.py; git commit -m x", "git reset && git add -A && git commit -m x",
                 "git reset app.py && git commit -m x", "git restore k.py && git commit -m x"):
        step_by_step(line, repo)
    refused(f"git reset && git commit --allow-empty -m 'use {KEY}'", repo)
    git(repo, "restore", "--staged", "k.py")
    assert ask("git commit --allow-empty -m x", repo) is None, "the steps one by one pass"


@pytest.mark.parametrize("command", [
    "git checkout -b feature && git checkout main && git reset --hard origin/main && git push origin feature", "git branch feature && git reset --hard origin/main && git checkout feature && git push -u origin feature",
    "git switch -c feature && git switch main && git reset --hard origin/main && git switch feature && git push -u origin HEAD", "git branch f && git reset --hard HEAD~1 && git push origin f", "git tag v1 && git reset --hard origin/main && git push origin v1",
    "git checkout -b clean && git reset --hard origin/main && git cherry-pick main && git push origin clean", "git reset --hard origin/main && git merge b && git push", "git reset --hard origin/main && git reset --hard 'HEAD@{1}' && git push",
    "git commit --amend --no-edit; git push", "git reset --hard origin/main && git push origin b", "git add app.py && git commit --amend --no-edit && git push", "git commit -a --amend --no-edit && git push --force-with-lease", "git reset --soft origin/main && git commit -am x && git push",
    "git reset --hard HEAD~1 && git push -f", "git commit --amend -m y && git push", "git reset --soft HEAD~1 && git commit -m y && git push"])
def test_a_commit_that_the_line_replaces_before_the_push(repo, command):
    (repo / "app.py").write_text(LINE)
    git(repo, "commit", "-qam", "two"), git(repo, "branch", "b")
    (repo / "app.py").write_text("import os\n")
    step_by_step(command, repo)
    for bad in ("git push && git commit -a --amend --no-edit", "git commit -am y && git push", "git checkout -b feature && git push -u origin feature", "git branch f && git push origin f", "git fetch && git push"):
        refused(bad, repo)


@pytest.mark.parametrize("command", [
    "git checkout -b f t && git push origin f", "git switch -c f t && git push origin f", "git branch f t && git push origin f", "git branch -f main t && git push", "git tag v1 t && git push origin v1", "git tag -f v0 && git push origin v0", "git checkout -B old && git push origin old", "git update-ref refs/heads/main t && git push",
    "git cherry-pick main..t && git push", "git cherry-pick t^..t && git push", "git rebase t && git push", "git fetch . t:main && git push", "git symbolic-ref HEAD refs/heads/t && git push", "git worktree add ../wt -b f t && git push origin f", "git worktree add -B old ../wt && git push origin old", "git mv app.py a.py && git merge t && git push"])
def test_a_push_of_what_the_line_moves(repo, command):
    git(repo, "tag", "v0"), git(repo, "branch", "old")
    git(repo, "checkout", "-qb", "t"), (repo / "app.py").write_text(LINE), git(repo, "commit", "-qam", "bad"), git(repo, "checkout", "-q", "main")
    if "v0" in command or "old" in command:  # what is checked out has it, and the old place of the name does not
        git(repo, "reset", "-q", "--hard", "t")
    d = ask(command, repo)
    assert d and "SEC-github_token" in d[1], command


def test_a_rebase_that_goes_on_commits_the_index(repo):
    for name in ("app.py", "new.py"):
        (repo / name).write_text(LINE)
        step_by_step(f"git add {name} && git rebase --continue && git push --force", repo)
        (repo / name).write_text("import os\n")


def test_a_commit_on_no_branch(repo):
    git(repo, "checkout", "-q", "--detach"), (repo / "app.py").write_text(LINE), git(repo, "commit", "-qam", "bad")
    sha = git(repo, "rev-parse", "HEAD").strip()
    git(repo, "checkout", "-q", "main")
    assert ask("git push", repo) is None and ask("git pull && git push", repo) is None
    for line in (f"git reset --hard {sha} && git push", f"git cherry-pick main..{sha} && git push", f"git restore --source={sha} app.py && git commit -am x"):
        step_by_step(line, repo)


def test_these_lines_need_nobody_when_nothing_is_found(repo):
    (repo / "app.py").write_text("print(3)\n")
    (repo / "k.py").write_text(LINE)  # stays where it is
    for fine in ("git commit -a --amend --no-edit && git push --force-with-lease", "git pull --rebase && git push", "git stash && git pull && git stash pop && git commit -am x && git push", "git checkout -b f && git add app.py && git commit -m x && git push -u origin f", "git reset --soft HEAD~1 && git commit -m x",
                 "git rm -q sub/b.py && git commit -m x", "git checkout main && git merge --no-ff main && git push", "git restore --staged app.py && git commit --allow-empty -m x", "git tag -a v2 -m 'version 2' && git push origin v2"):
        assert ask(fine, repo) is None, fine


def test_a_repository_without_a_remote(tmp_path):
    subprocess.run(["git", "init", "-q", "-b", "main", str(tmp_path)], check=True)
    (tmp_path / "a.py").write_text(LINE)
    git(tmp_path, "add", "."), git(tmp_path, "commit", "-qm", "one"), git(tmp_path, "branch", "b")
    assert ask("git checkout main && git commit --allow-empty -m x", tmp_path) is None, "HEAD has it already"
    step_by_step("git checkout main && git push https://git.example/x.git", tmp_path)


# ---------- other everyday lines that take a key along ----------

@pytest.fixture
def ignored(repo):
    (repo / ".gitignore").write_text(".env\n")
    git(repo, "add", "."), git(repo, "commit", "-qm", "ignore"), git(repo, "push", "-q")
    (repo / ".env").write_text(f"KEY={KEY}\n")
    return repo


@pytest.mark.parametrize("command", [
    "cp .env app.py && git commit -am x", "cp .env app.py && git add -u && git commit -m x", "cat .env | tee s.txt && git add -A && git commit -m x", "tee s.txt < .env && git add -A && git commit -m x", "ln .env s.txt && git add s.txt && git commit -m x",
    "sed -i '' 's/1/\"{key}\"/' app.py && git commit -am x", "python3 -c \"open('app.py','w').write('K={key}')\" && git commit -am x", "rm .gitignore && git add -A && git commit -m x", "echo node_modules > .gitignore && git add -A && git commit -m x"])
def test_a_key_that_the_line_puts_into_a_file(ignored, command):
    d = ask(command.replace("{key}", KEY), ignored)
    assert d and d[0] in ("deny", "ask") and ("SEC-github_token" in d[1] or "没有检查" in d[1]) and KEY not in d[1], d


def test_lines_that_leave_the_ignored_file_where_it_is(ignored):
    (ignored / ".env.example").write_text("KEY=\n")
    for fine in ("cp .env.example .env && git add -A && git commit -m x", "cp .env .env.bak && git add app.py && git commit -m x", "echo a | tee note.txt && git add -A && git commit -m x", "npm test | tee /tmp/t.log && git add -A && git commit -m x",
                 "echo '*.log' >> .gitignore && git add -A && git commit -m x", "cat app.py > .env && git add -A && git commit -m x", "ln -s .env link && git add link && git commit -m x", "sed -i '' 's/1/2/' app.py && git commit -am x"):
        assert ask(fine, ignored) is None, fine


def test_the_content_of_another_commit(repo):
    (repo / "app.py").write_text(LINE)
    git(repo, "diff", "--output=p.diff")
    git(repo, "stash")
    git(repo, "checkout", "-qb", "t"), (repo / "app.py").write_text(LINE), git(repo, "commit", "-qm", "bad", "--", "app.py"), git(repo, "checkout", "-q", "main")
    for command in ("git stash pop && git commit -am x", "git apply p.diff && git commit -am x", "git merge --squash t && git commit -m x", "git cherry-pick -n t && git commit -m x", "git checkout t -- app.py && git commit -m x",
                    "git restore --source t app.py && git commit -am x", "git am p.diff && git push", "git stash pop stash@{0} && git commit -am x", "git stash apply 'stash@{0}' && git commit -am x", "git stash pop 0 && git commit -am x", "git cherry-pick -n main..t && git commit -m x"):
        d = ask(command, repo)
        assert d and d[0] == "ask" and "SEC-github_token" in d[1], command
    git(repo, "branch", "-qD", "t"), (repo / "app.py").write_text("print(5)\n"), git(repo, "stash")
    step_by_step("git stash apply stash@{1} && git add -A && git commit -m x", repo), git(repo, "stash", "clear")
    (repo / "new.py").write_text(LINE)
    git(repo, "stash", "-u")
    step_by_step("git stash pop && git add -A && git commit -m x", repo)
    git(repo, "checkout", "-qb", "clean"), (repo / "sub/b.py").write_text("print(3)\n"), git(repo, "commit", "-qm", "fine", "--", "sub/b.py"), git(repo, "checkout", "-q", "main"), git(repo, "stash", "drop")
    (repo / "sub/b.py").write_text("print(4)\n")
    git(repo, "stash")
    for fine in ("git stash pop && git commit -am x", "git merge --squash clean && git commit -m x", "git checkout clean -- sub/b.py && git commit -m x", "git stash; git commit --allow-empty -m x"):
        assert ask(fine, repo) is None, fine


@pytest.mark.parametrize("command", ["(cd ../other && git status); git commit -am x", "cd ../other | cat; git commit -am x", "cd ../other && git pull -q; cd - && git commit -am x", "pushd ../other && git status && popd && git commit -am x", "(cd {tmp} && ls); git commit -am x", "x=$(cd ../other && pwd); git commit -am x",
                                     "cd {tmp} && env -C {repo} git commit -am x", "cd sub && cd \"$(git rev-parse --show-toplevel)\" && git commit -am x", "cd sub && cd $(git rev-parse --show-toplevel) && git commit -am x", "cd $PWD && git add -A && git commit -m x",
                                     "git -C \"$(git rev-parse --show-toplevel)\" commit -am x"])
def test_the_folder_where_the_commit_runs(repo, tmp_path, command):
    subprocess.run(["git", "clone", "-q", str(tmp_path / "far.git"), str(tmp_path / "other")], check=True)
    command = command.replace("{tmp}", str(tmp_path)).replace("{repo}", str(repo))
    assert ask(command, repo) is None
    (repo / "app.py").write_text(LINE)
    step_by_step(command, repo) if "pull" in command else refused(command, repo, "app.py:1")


@pytest.mark.parametrize("command", ["git add app.py new.py && sh -c 'git commit -m x'", "bash -c 'git add app.py new.py' && git commit -m x", "find . -name '*.py' -exec git add {} + && git commit -m x", "find . -name '*.py' -exec git add {} \\; && git commit -m x",
                                     "git update-index --add app.py new.py && git commit -m x", "git commit -p -m x", "git commit --al -m x", "git ci -am x", "git add {app,new}.py && git commit -m x"])
def test_staged_in_another_way(repo, command):
    git(repo, "config", "alias.ci", "commit")
    assert ask(command, repo) is None
    (repo / "app.py").write_text(LINE)
    refused(command, repo, "app.py:1")


def test_an_alias_that_hides_the_command_is_a_question(repo):
    git(repo, "config", "alias.a2", "commit"), git(repo, "config", "alias.a1", "a2 -am"), git(repo, "config", "alias.st", "status")
    for command in ("git a1 x", "git -c alias.z='commit -am x' z"):
        d = ask(command, repo)
        assert d and d[0] == "ask" and "别名" in d[1], command
    assert ask("git st", repo) is None and ask("git -c user.name=a st", repo) is None and ask("git lfs version", repo) is None


def test_text_in_place_of_a_picture(repo):
    import random
    (repo / "f.cfg").write_bytes(b"\0" + random.Random(1).randbytes(9_000_000))
    git(repo, "add", "."), git(repo, "commit", "-qm", "picture"), git(repo, "push", "-q")
    (repo / "f.cfg").write_text(LINE)
    refused("git commit -am x", repo, "f.cfg:1")
    (repo / "f.cfg").write_bytes(b"\0" + random.Random(2).randbytes(9_000_000))
    assert ask("git commit -am x", repo) is None


def test_a_file_that_may_stay_out_is_a_question(repo):
    (repo / "scratch.txt").write_text(LINE)
    assert ask("git add {app,b}.py && git commit -m x", repo) is None
    d = ask("git add $FILES && git commit -m x", repo)
    assert d[0] == "ask" and "scratch.txt:1" in d[1] and "不能确定" in d[1]
    refused("git add {app.py,scratch.txt} && git commit -m x", repo, "scratch.txt:1")


@pytest.mark.parametrize("command", ["tar xzf x.tgz -C /tmp && git add -A && git commit -m x", "unzip x.zip -d /tmp/y && git add -A && git commit -m x", "git worktree add ../wt -b f && cd ../wt && git commit --allow-empty -m x"])
def test_ordinary_lines_need_nobody(repo, command):
    assert ask(command, repo) is None


# ---------- what a push sends besides the current branch ----------

def test_settings_send_other_branches(repo):
    git(repo, "checkout", "-qb", "t"), (repo / "app.py").write_text(LINE), git(repo, "commit", "-qam", "bad"), git(repo, "checkout", "-q", "main")
    assert ask("git push", repo) is None
    git(repo, "config", "push.default", "matching")
    refused("git push", repo, "app.py:1")
    git(repo, "config", "push.default", "simple"), git(repo, "config", "remote.origin.push", "refs/heads/*:refs/heads/*")
    refused("git push", repo, "app.py:1")
    assert ask("git push origin main", repo) is None


def test_a_mirror_sends_the_stash_and_the_notes(repo):
    (repo / "app.py").write_text(LINE)
    git(repo, "stash")
    assert ask("git push", repo) is None and ask("git push --all", repo) is None
    refused("git push --mirror", repo, "app.py:1")
    git(repo, "stash", "drop"), git(repo, "notes", "add", "-m", LINE)
    refused("git push --mirror", repo)


def test_the_original_of_a_replaced_commit(repo):
    (repo / "app.py").write_text(LINE)
    git(repo, "commit", "-qam", "two"), git(repo, "replace", "HEAD", "HEAD~1")
    refused("git push", repo, "app.py:1")


def test_messages_leave_too(repo):
    (repo / "msg.txt").write_text(f"fix\n\nused {KEY}\n")
    refused("git commit --allow-empty -F msg.txt", repo)
    refused(f"git tag -a v1 -m {KEY} && git push origin v1", repo)
    git(repo, "tag", "-a", "v1", "-m", KEY)
    refused("git push origin v1", repo), refused("git push --tags", repo)
    assert ask("git push", repo) is None
    refused("git push --follow-tags", repo), git(repo, "config", "push.followTags", "true"), refused("git push", repo)
    git(repo, "config", "push.followTags", "false")
    git(repo, "commit", "-q", "--allow-empty", "-F", "msg.txt")
    refused("git push", repo, "提交说明:3")


def test_from_one_remote_to_another(repo, tmp_path):
    (repo / "app.py").write_text(LINE)
    git(repo, "commit", "-qam", "two"), git(repo, "push", "-q")
    subprocess.run(["git", "init", "-q", "--bare", str(tmp_path / "public.git")], check=True)
    git(repo, "remote", "add", "public", str(tmp_path / "public.git"))
    assert ask("git push", repo) is None and ask("git push origin main", repo) is None and ask(f"git push {tmp_path / 'far.git'} main", repo) is None
    for command in ("git push public main", f"git push {tmp_path / 'public.git'} main", "git push https://git.example/x.git main"):
        d = ask(command, repo)
        assert d and d[0] == "ask" and "另一个远程仓库" in d[1] and "app.py:1" in d[1], command
    git(repo, "push", "-q", "public", "main")
    assert ask("git push public main", repo) is None


@pytest.mark.parametrize("command,free", [
    ("tool-gateway policy verify --accept rotated", False), ("script -q /dev/null tool-gateway policy verify --accept rotated", False), ("tool-gateway policy verify --acc=rotated", False), ("printf accept | script -q /dev/null tool-gateway policy verify --accept x", False), ("(sleep 3; echo accept) | script -q /dev/null tool-gateway policy verify --accept x", False),
    ("python -m tool_gateway policy verify --accept x", False),
    ("python3 -c 'from inspection_runtime.state_store import start_audit_again; start_audit_again()'", False), ("python3 -c 'from tool_gateway.call_gateway import accept_log; accept_log(a, 1)'", False),
    ("tool-gateway policy verify", True), ("tool-gateway policy verify && git commit --allow-empty -m 'accept the plan'", True)])
def test_only_a_person_accepts_a_log_that_was_cut(repo, command, free):
    d = ask(command, repo)
    assert d is None if free else d[0] == "deny" and "用户本人" in d[1]


def test_a_finding_is_named_also_after_the_limit(repo, monkeypatch):
    """A key, more text than is read, and a command before the push that rewrites."""
    (repo / "app.py").write_text(LINE), git(repo, "commit", "-qam", "bad")
    (repo / "big.txt").write_text("x = 1\n" * 1000), git(repo, "add", "."), git(repo, "commit", "-qm", "big")
    monkeypatch.setattr(outgoing_secrets, "MOST", 3000)
    for line in ("git checkout main && git push", "git pull --rebase && git push", "git commit --amend --no-edit && git push"):
        d = ask(line, repo)
        assert d[0] == "ask" and "ValueError" not in d[1] and "内容" in d[1], line
    git(repo, "reset", "-q", "--hard", "HEAD~1")
    (repo / "z.txt").write_text("x = 1\n" * 1000), git(repo, "add", "."), git(repo, "commit", "-q", "--amend", "-m", "both")
    for line in ("git checkout main && git push", "git pull --rebase && git push"):
        d = ask(line, repo)
        assert d[0] == "ask" and "SEC-github_token" in d[1] and "没有检查完" in d[1], (line, d)


def test_a_branch_that_only_a_variable_names_is_a_question(repo):
    for fine in ("B=main; git push origin $B", 'git push -u origin "$(git branch --show-current)"'):
        assert ask(fine, repo) is None, fine
    git(repo, "checkout", "-qb", "t"), (repo / "app.py").write_text(LINE), git(repo, "commit", "-qam", "bad"), git(repo, "checkout", "-q", "main")
    for line in ("B=t; git push origin $B", "for b in main t; do git push origin $b; done"):
        d = ask(line, repo)
        assert d and d[0] == "ask" and "SEC-github_token" in d[1] and "变量" in d[1], (line, d)
    assert ask("git push origin main", repo) is None

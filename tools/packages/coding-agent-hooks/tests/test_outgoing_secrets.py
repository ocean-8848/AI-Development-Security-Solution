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
    for bad in ("git push origin topic", "git push origin +topic:main", "git checkout topic && git push", "git merge topic && git push", "git push --all origin"):
        refused(bad, repo, "app.py:1")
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
    refused("git commit -am x", repo, "app.py:1")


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

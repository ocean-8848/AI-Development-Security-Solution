"""A job without a person: one command with fixed arguments, and nothing that needs the judgement of a person."""
import json
import os

import pytest

from human_approval import result_retry, reviewers, task_identity
from inspection_runtime.state_store import Audit, now_iso
from tool_testing.people import seed, signed_out

LINE = "endpoint-inventory expected-devices /srv/devices.csv"
ARGS = ["/srv/devices.csv"]
ALL_DAY = "0-23"


@pytest.fixture
def boss(monkeypatch):
    signed_out(monkeypatch)
    seed("boss", "B", "admin", "1", "correct horse battery")
    seed("dev", "D", "employee", "1", "correct horse battery")


@pytest.fixture
def file(boss, tmp_path):
    f = task_identity.issue("nightly", LINE, ALL_DAY, 30, tmp_path / "keys/nightly.json", "boss")
    reviewers.sign_out()
    return f


def events(name):
    return [e for e in Audit().read() if e["event"] == name]


def test_the_job_does_its_step_and_no_other(file):
    who = task_identity.use(file, task_identity.EXPECTED, ARGS)
    assert reviewers.require(who, "x", "admin", job=task_identity.running(task_identity.EXPECTED))["role"] == "task"
    for other in (lambda: reviewers.require(who, "x"), lambda: reviewers.require(who, "x", "admin", job=task_identity.running(task_identity.RETRY)), lambda: result_retry.retry(who),
                  lambda: task_identity.issue("more", LINE, ALL_DAY, 30, file.parent / "b", who), lambda: reviewers.add("eve", "E", "admin", "1", "correct horse battery", by=who)):
        with pytest.raises(reviewers.PeopleError):
            other()
    assert not reviewers.logged_in(who) and [e["unexpected"] for e in events("task_identity_used")] == [[]]


def test_a_name_without_the_credential_is_nothing(file):
    with pytest.raises(reviewers.PeopleError):
        reviewers.require("task:nightly", "x", "admin", job=task_identity.running(task_identity.EXPECTED))


@pytest.mark.parametrize("line", [
    "component-trust package accept npm:x --by boss", "ai-asset-registry approve AI-AGT-0001 --by boss", "incident-response containment undo x", "content-protection retrieval release-batch x",
    "reviewer-directory add eve --role admin", "reviewer-directory task-identity issue x", "endpoint-inventory enroll M1 --person x", "endpoint-inventory reader x", "component-trust registry rollback x",
    "endpoint-inventory expected-devices /a.csv --by boss", "endpoint-inventory expected-devices relative.csv", "endpoint-inventory expected-devices /a.csv /b.csv", "endpoint-inventory", "sh -c x"])
def test_what_needs_a_person_is_refused_when_it_is_issued(boss, tmp_path, line):
    with pytest.raises(ValueError):
        task_identity.issue("x", line, ALL_DAY, 30, tmp_path / "x.json", "boss")
    assert not (tmp_path / "x.json").exists() and not task_identity.listing()


def test_only_an_admin_who_logged_in_issues(boss, tmp_path):
    for by in ("dev", "nobody", None):
        with pytest.raises(reviewers.PeopleError):
            task_identity.issue("x", LINE, ALL_DAY, 30, tmp_path / "x.json", by)
    reviewers.sign_out()
    with pytest.raises(reviewers.PeopleError):
        task_identity.issue("x", LINE, ALL_DAY, 30, tmp_path / "x.json", "boss")


def refused(file, args=ARGS, command=task_identity.EXPECTED):
    with pytest.raises(reviewers.PeopleError) as e:
        task_identity.use(file, command, args)
    assert events("task_identity_refused")
    return str(e.value)


def test_other_arguments_are_refused(file):
    assert "参数" in refused(file, ["/tmp/mine.csv"]) and "参数" in refused(file, [], task_identity.RETRY)
    assert "nightly.json" not in refused(file, [*ARGS, "--jamf", "x"])
    task_identity.use(file, task_identity.EXPECTED, ["--task-identity", str(file), *ARGS])  # this one is about who, not what


def test_it_ends(file, monkeypatch):
    now = task_identity.time.time()
    monkeypatch.setattr(task_identity.time, "time", lambda: now + 31 * 86400)
    assert "到期" in refused(file)
    monkeypatch.setattr(task_identity.time, "time", lambda: now)
    task_identity.revoke("nightly", "x")
    assert "吊销" in refused(file)


def test_it_ends_with_the_admin_who_issued_it(file):
    reviewers.sign_in("boss", "correct horse battery")
    reviewers.add("ann", "A", "admin", "1", "correct horse battery", by="boss")
    reviewers.sign_in("ann", "correct horse battery")
    reviewers.deactivate("boss", "ann", lambda person: [])
    assert "签发人" in refused(file)


def test_the_file_is_for_one_account(file):
    assert file.stat().st_mode & 0o777 == 0o600 and json.loads(file.read_text())["secret"] not in str(task_identity.listing())
    file.chmod(0o640)
    with pytest.raises(reviewers.PeopleError, match="chmod 600"):
        task_identity.use(file, task_identity.EXPECTED, ARGS)
    file.chmod(0o600)
    os.symlink(file, file.parent / "link")
    with pytest.raises(OSError):
        task_identity.use(file.parent / "link", task_identity.EXPECTED, ARGS)


def test_another_machine_or_time_is_marked(boss, tmp_path):
    hour = int(now_iso()[11:13])
    far = f"{(hour + 5) % 24}-{(hour + 6) % 24}"
    f = task_identity.issue("odd", LINE, far, 30, tmp_path / "odd.json", "boss", host="another-host")
    task_identity.use(f, task_identity.EXPECTED, ARGS)
    assert events("task_identity_used")[-1]["unexpected"] == ["机器", "时间"]


def test_the_command_issues_lists_and_revokes(boss, person, monkeypatch, tmp_path):
    monkeypatch.setattr(reviewers.getpass, "getpass", lambda prompt="": "correct horse battery")
    monkeypatch.setattr("sys.stderr.isatty", lambda: True, raising=False)
    out = tmp_path / "n.json"
    code, said = person("reviewer-directory", "task-identity", "issue", "n", "--command", LINE, "--hours", "18-19", "--out", out, "--by", "boss")
    assert code == 0 and f"{LINE} --task-identity {out}" in said
    code, said = person("reviewer-directory", "task-identity", "list")
    assert code == 0 and "有效" in said and LINE in said
    assert person("reviewer-directory", "task-identity", "revoke", "n", "--reason", "x")[0] == 0 and "已吊销" in person("reviewer-directory", "task-identity", "list")[1]
    assert person("reviewer-directory", "task-identity", "issue", "n", "--command", "ai-asset-registry approve X", "--hours", "18-19", "--out", out, "--by", "boss")[0] == 3

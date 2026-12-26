"""USE-05, USE-14, IAM-13: which outside AI applications may read mail and files, and is a grant that was removed really gone."""
import csv
import json
import os
import shlex
import time
from datetime import datetime, timezone

import pytest

from human_approval import reviewers
from inspection_runtime.state_store import Audit
from nonhuman_identity import application_access, application_grants
from tool_testing.commands import start
from tool_testing.people import seed, signed_out
from tool_testing.places import TOOLS

S = TOOLS / "samples/grants"
OK = TOOLS / "examples/approved-applications.yaml"
CHATGPT, MEETING, PHOTO = (f"00000000000{n}-example.apps.googleusercontent.com" for n in (1, 2, 3))
CLAUDE = "08ad6f98-a4f8-4635-bb8d-f1a3044760f0"
T = datetime(2026, 12, 20, 9, tzinfo=timezone.utc).timestamp()
HOUR = 3600


@pytest.fixture(autouse=True)
def day(monkeypatch):
    for p, r in (("sec", "security"), ("ann", "employee")):
        seed(p, p, r, "1", "correct horse battery")
    monkeypatch.setattr(reviewers, "login", reviewers.get)
    clock = [T]
    monkeypatch.setattr(time, "time", lambda: clock[0])
    return lambda hours: clock.__setitem__(0, T + hours * HOUR)


def google(file, tenant="corp.example"):
    return application_grants.import_google(S / file if isinstance(file, str) else file, tenant, time.time(), "sec")


def entra(tenant="corp", roles=True, **files):
    f = {"grants": [S / "entra-grants.json"], "principals": [S / "entra-principals.json"], "roles": [S / "entra-app-roles.json"] if roles else [], **files}
    return application_grants.import_entra(f["grants"], f["principals"], f["roles"], tenant, time.time(), "sec")


def written(path, value):
    path.write_text(value if isinstance(value, str) else json.dumps(value), "utf-8")
    os.utime(path, (4e9, 4e9))
    return path


def tokens(path, *rows):
    with path.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerows([["user", "clientId", "displayText", "anonymous", "nativeApp", "userKey", "scopes"], *rows])
    os.utime(path, (4e9, 4e9))
    return path


def app(client):
    return next(a for a in application_grants.applications(OK) if a["client"] == client)


def remove(client=CHATGPT, provider="google", tenant="corp.example"):
    return application_grants.remove(provider, tenant, client, "sec")


# ---------- is it gone ----------

def test_a_grant_that_comes_back_after_it_was_removed_is_found(day, tmp_path):
    google("google-tokens.csv")
    day(1), remove()
    day(2), google("google-tokens-after.csv")
    assert app(CHATGPT)["people"] == 0 and app(CHATGPT)["state"] == {"gone": 2}
    day(3), google(tokens(tmp_path / "again.csv", ["bob@corp.example", CHATGPT, "ChatGPT", "", "", "", "openid https://www.googleapis.com/auth/drive"], ["dan@corp.example"]))
    a = app(CHATGPT)
    assert a["state"] == {"gone": 1, "returned": 1} and a["people"] == 1 and a["group"] == "unapproved"
    assert [e["returned"] for e in Audit().read() if e["event"] == "application_grants_imported"] == [0, 0, 1]


def test_a_partial_export_does_not_close_a_case(day):
    google("google-tokens.csv")
    day(1), remove()
    day(2), google("google-tokens-partial.csv")  # has ann without the grant, and nothing about bob
    assert app(CHATGPT)["state"] == {"gone": 1, "unchecked": 1}


def test_an_export_of_one_application_or_without_the_empty_rows_proves_nothing_about_others(day, tmp_path):
    google("google-tokens.csv")
    day(1), remove()
    day(2), google(tokens(tmp_path / "one.csv", ["ann@corp.example", MEETING, "Example Meeting Assistant", "", "", "", "openid"]))  # `print tokens clientid …`
    assert app(CHATGPT)["state"] == {"unchecked": 2}


def test_a_grant_that_is_still_there(day, tmp_path):
    google("google-tokens.csv")
    day(1), remove()
    day(2), google(tokens(tmp_path / "x.csv", *csv.reader((S / "google-tokens.csv").read_text().splitlines()[1:]), ["eve@corp.example"]))
    assert app(CHATGPT)["state"] == {"still": 2}


def test_a_removal_that_is_not_confirmed_is_shown_for_an_approved_application_too(day):
    google("google-tokens.csv")
    assert app(MEETING)["group"] == "approved"
    remove(MEETING)
    assert app(MEETING)["group"] == "pending"


def test_an_old_export_is_refused_or_proves_nothing(day, tmp_path):
    google("google-tokens.csv")
    after = tmp_path / "after.csv"
    after.write_bytes((S / "google-tokens-after.csv").read_bytes())
    day(2), remove()
    os.utime(after, (4e9, 4e9))
    application_grants.import_google(after, "corp.example", T + HOUR, "sec")  # made before the removal was asked for
    assert app(CHATGPT)["state"] == {"unchecked": 2}
    day(4)
    for text, file, at in (("完全相同", after, T + 3 * HOUR), ("更早", S / "google-tokens-partial.csv", T + HOUR), ("将来", S / "google-tokens-partial.csv", T + 9 * HOUR)):
        with pytest.raises(ValueError, match=text):
            application_grants.import_google(file, "corp.example", at, "sec")
    os.utime(after, (T, T)), after.write_text(after.read_text() + "eve@corp.example,,,,,,\n"), os.utime(after, (T, T))
    with pytest.raises(ValueError, match="文件的修改时间"):
        application_grants.import_google(after, "corp.example", T + 3 * HOUR, "sec")
    assert app(CHATGPT)["state"] == {"unchecked": 2}


def test_an_export_of_another_tenant_is_refused(day, tmp_path):
    google("google-tokens.csv"), entra()
    day(1)
    with pytest.raises(ValueError, match="另一个租户"):
        google(tokens(tmp_path / "o.csv", ["ann@other.example", CHATGPT, "ChatGPT", "", "", "", "openid"], ["bob@other.example"]))
    sp = json.loads((S / "entra-principals.json").read_text().replace("00000001-0000-4000", "00000009-0000-4000"))
    gr = json.loads((S / "entra-grants.json").read_text().replace("00000001-0000-4000", "00000009-0000-4000"))
    with pytest.raises(ValueError, match="另一个租户"):
        entra(roles=False, principals=[written(tmp_path / "p.json", sp)], grants=[written(tmp_path / "g.json", gr)])


def test_entra_a_list_never_proves_that_a_grant_is_gone_but_the_answer_for_each_one_does(day, tmp_path):
    entra()
    day(1)
    out = remove(CLAUDE, "entra", "corp")
    assert out == [f"DELETE https://graph.microsoft.com/v1.0/oauth2PermissionGrants/example-grant-{n}" for n in (1, 2)]
    day(2), entra(grants=[written(tmp_path / "g.json", {"value": json.loads((S / "entra-grants.json").read_text())["value"][2:]})])
    assert app(CLAUDE)["state"] == {"unchecked": 2}
    ask, left = application_grants.check_request("corp")
    assert [r["id"] for r in ask["requests"]] == ["tenant", "example-grant-1", "example-grant-2"] and not left
    answer = json.loads((S / "entra-check.json").read_text())
    day(26), application_grants.import_check(S / "entra-check.json", "corp", time.time(), "sec")
    assert app(CLAUDE)["state"] == {"gone": 1, "unchecked": 1}, "429 is no answer"
    answer["responses"][0]["body"]["id"] = "somebody-else"
    day(26.5)
    with pytest.raises(ValueError, match="另一个租户"):
        application_grants.import_check(written(tmp_path / "a.json", answer), "corp", time.time(), "sec")
    day(27), entra(grants=[written(tmp_path / "back.json", json.loads((S / "entra-grants.json").read_text().replace("example-grant-1", "example-grant-9")))])
    assert app(CLAUDE)["state"]["returned"] == 1, "a new consent has another id"


def test_entra_an_answer_from_before_the_removal_proves_nothing(day, tmp_path):
    entra()
    day(48), remove(CLAUDE, "entra", "corp")  # the answer itself carries its date: 2026-12-21
    day(49), application_grants.import_check(S / "entra-check.json", "corp", time.time(), "sec")
    assert app(CLAUDE)["state"] == {"unchecked": 2}


# ---------- which applications ----------

def test_the_groups(day):
    google("google-tokens.csv"), entra()
    found = {a["client"]: a for a in application_grants.applications(OK)}
    assert {c: (a["group"], a["people"], a["everyone"]) for c, a in found.items()} == {
        CHATGPT: ("unapproved", 2, False), CLAUDE: ("unapproved", 2, False), PHOTO: ("unknown", 1, False), MEETING: ("approved", 1, False),
        "00000103-0000-4000-8000-000000000000": ("unapproved", 0, True), "00000104-0000-4000-8000-000000000000": ("approved", 0, True)}
    assert found[CHATGPT]["known"] == "guess" and found[CLAUDE]["known"] == "id"
    assert found["00000103-0000-4000-8000-000000000000"]["access"] == ["everyone", "mail-read"]


def test_a_name_does_not_make_an_application_approved_and_more_access_than_approved_is_shown(day, tmp_path):
    google(tokens(tmp_path / "t.csv", ["ann@corp.example", "evil", "会议助手", "", "", "", "https://mail.google.com/"], ["bob@corp.example", MEETING, "x", "", "", "", "https://www.googleapis.com/auth/calendar https://www.googleapis.com/auth/gmail.send"]))
    assert app("evil")["group"] == "unknown" and app(MEETING)["group"] == "excess" and app(MEETING)["beyond"] == ["mail-send"]
    ended = tmp_path / "ok.yaml"
    ended.write_text(OK.read_text("utf-8").replace("2027-03-31", "2026-12-19"), "utf-8")
    assert {a["group"] for a in application_grants.applications(ended)} == {"unknown", "expired"}


@pytest.mark.parametrize("provider,scope,want", [
    ("google", "https://mail.google.com/", {"mail-read", "mail-send"}), ("google", "https://www.googleapis.com/auth/gmail.modify", {"mail-read", "mail-send"}),
    ("google", "https://www.googleapis.com/auth/drive.file", {"files-limited"}), ("google", "https://www.googleapis.com/auth/drive", {"files-read"}),
    ("google", "https://www.googleapis.com/auth/new.thing", {"other"}), ("google", "openid", set()),
    ("entra", "Mail.ReadWrite.Shared", {"mail-read"}), ("entra", "Mail.Send", {"mail-send"}), ("entra", "Sites.Selected", {"files-limited"}), ("entra", "Files.Read.All", {"files-read"}),
    ("entra", "Directory.ReadWrite.All", {"admin"}), ("entra", "offline_access", set()), ("entra", "user_impersonation", {"other"})])
def test_access(provider, scope, want):
    assert application_access.access(provider, scope) == want


@pytest.mark.parametrize("name,ai", [("ChatGPT", True), ("ＣｈａｔＧＰＴ", True), ("Chat\u200bGPT", True), ("Otter.ai", True), ("Read AI", True), ("AI助手", True), ("Mail Merge", False), ("Maintenance", False), ("Paint", False)])
def test_a_name_is_only_a_guess(name, ai):
    assert application_access.recognise("google", "x", name, "") == ("guess" if ai else "")


# ---------- files that do not say what is needed ----------

@pytest.mark.parametrize("text,why", [("clientId,displayText,anonymous,nativeApp,users,scopes\nx,y,,,3,openid\n", "每人一行"), ("user,tokenCount\nann@corp.example,2\n", "每人一行"),
                                      ("user,clientId,displayText\nann@corp.example,x,y\n", "scopes"), ("user,clientId,displayText,scopes\n", "没有内容"), ("", "没有内容"),
                                      ("user,clientId,displayText,scopes\n\"ann@corp.example\nx\",c,y,openid\n", "不能识别")])
def test_wrong_google_files(tmp_path, text, why):
    with pytest.raises(ValueError, match=why):
        google(written(tmp_path / "x.csv", text))


def test_an_incomplete_list_of_principals_is_refused(tmp_path):
    sp = json.loads((S / "entra-principals.json").read_text())
    sp["value"] = [x for x in sp["value"] if x["displayName"] != "Example CRM"]
    with pytest.raises(ValueError, match="缺 1 个"):
        entra(principals=[written(tmp_path / "p.json", sp)])


# ---------- commands, people ----------

def test_a_hostile_name_or_address_does_not_become_a_command(day, tmp_path, capsys):
    bad, who = "x';touch${IFS}/tmp/p;'", "o'b$(id)@corp.example"
    google(tokens(tmp_path / "t.csv", [who, bad, "ChatGPT\n; rm -rf ~ #", "", "", "", "https://mail.google.com/"], ["dan@corp.example"]))
    assert start("nonhuman-identity", "application-grants", "remove", bad, "--provider", "google", "--tenant", "corp.example", "--by", "sec") == 0
    out = capsys.readouterr().out
    assert [shlex.split(x) for x in out.splitlines()] == [["gam", "user", who, "delete", "token", "clientid", bad]] and "rm -rf" not in out
    start("nonhuman-identity", "application-grants", "list", "--approved", OK)
    assert "\n; rm" not in capsys.readouterr().out


def test_the_report_has_counts_and_names_only_for_somebody_who_logs_in(day, capsys):
    google("google-tokens.csv"), entra(roles=False)
    run = lambda *more: (start("nonhuman-identity", "application-grants", "list", "--approved", OK, *more), capsys.readouterr())
    for more in ((), ("--format", "json")):
        code, got = run(*more)
        assert code == 1 and "ann@" not in got.out + got.err and "00000011-" not in got.out and "ChatGPT" in got.out
    assert "没有读应用权限" in run()[1].out
    assert "ann@corp.example" in run("--names", "--by", "sec")[1].out
    assert run("--names")[0] == 3 and run("--names", "--by", "ann")[0] == 3
    assert [(e["user"], e["names"]) for e in Audit().read() if e["event"] == "application_grants_read"] == [("sec", True)]
    assert not any("ann@" in json.dumps(e) for e in Audit().read())


def test_who_acts_is_asked(day, monkeypatch):
    google("google-tokens.csv")
    for do in (lambda by: application_grants.import_google(S / "google-tokens-after.csv", "corp.example", T, by), lambda by: application_grants.remove("google", "corp.example", CHATGPT, by),
               lambda by: application_grants.import_entra([], [], [], "corp", T, by), lambda by: application_grants.import_check(S / "entra-check.json", "corp", T, by)):
        with pytest.raises(reviewers.PeopleError):
            do("ann")
    signed_out(monkeypatch)
    with pytest.raises(reviewers.PeopleError):
        remove()


def test_nothing_imported_is_not_a_clean_result(capsys):
    assert start("nonhuman-identity", "application-grants", "list", "--approved", OK) == 3
    assert "还没有导入" in capsys.readouterr().err


def test_the_commands_from_the_import_to_the_check(day, capsys):
    def run(*argv):
        return start("nonhuman-identity", "application-grants", *argv), capsys.readouterr()
    asks = ("--tenant", "corp", "--by", "sec")
    lists = ("--grants", S / "entra-grants.json", "--principals", S / "entra-principals.json", "--app-roles", S / "entra-app-roles.json")
    assert run("import-entra", *lists, *asks, "--exported-at", "yesterday")[0] == 3
    assert run("import-entra", *lists, *asks, "--exported-at", "2026-12-20T17:00+08:00")[0] == 0
    day(1)
    assert run("remove", CLAUDE.upper(), "--provider", "entra", *asks)[1].out.startswith("DELETE https://graph.microsoft.com/")
    assert len(json.loads(run("check-request", "--tenant", "corp")[1].out)["requests"]) == 3
    day(26)
    code, got = run("import-check", S / "entra-check.json", *asks, "--exported-at", "2026-12-21T10:00")
    assert code == 1 and "确认删除 1，仍在 0，没有核对 1" in got.out

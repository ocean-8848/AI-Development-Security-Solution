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
        w.writerows([["user", "clientId", "displayText", "anonymous", "nativeApp", "userKey", "scopes"], *([*r, *[""] * (7 - len(r))] for r in rows)])
    os.utime(path, (4e9, 4e9))
    return path


@pytest.mark.parametrize("end", ["ann@t", "ann@corp.example,p", "ann@corp.example,p1,Photo", "ann@corp.example,p1,Photo,,,,openid"])
def test_a_file_that_was_cut_off_confirms_no_removal(day, tmp_path, end):
    head = "user,clientId,displayText,anonymous,nativeApp,userKey,scopes\n"
    row = f"ann@corp.example,{CHATGPT},ChatGPT,,,,https://www.googleapis.com/auth/drive\n"
    google(written(tmp_path / "1.csv", head + row + "dan@corp.example,,,,,,\n"))
    day(1), remove(), day(2)
    cut = written(tmp_path / "2.csv", head + "dan@corp.example,,,,,,\n" + end)
    if end.count(",") == 6:
        assert google(cut)["gone"] == 0
    else:
        with pytest.raises(ValueError, match="只写了一半"):
            google(cut)
    assert app(CHATGPT)["state"] == {"unchecked": 1}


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


LIST = ("nonhuman-identity", "application-grants", "list", "--approved", OK)


@pytest.mark.parametrize("client,name,scope,before", [("notes1", "Notes Helper", "https://www.googleapis.com/auth/drive.file", "low"),
                                                      (MEETING, "Example Meeting Assistant", "https://www.googleapis.com/auth/calendar.readonly", "approved")])
def test_a_removed_grant_that_is_back_is_named_whatever_the_application_may_do(day, tmp_path, capsys, client, name, scope, before):
    row = ["ann@corp.example", client, name, "", "", "", scope]
    google(tokens(tmp_path / "1.csv", row, ["dan@corp.example"]))
    assert app(client)["group"] == before
    day(1), remove(client)
    day(2), google(tokens(tmp_path / "2.csv", ["ann@corp.example"], ["dan@corp.example"]))
    assert start(*LIST) == 0
    day(3), capsys.readouterr()
    again = tokens(tmp_path / "3.csv", row, ["dan@corp.example"], ["eve@corp.example"])
    assert start("nonhuman-identity", "application-grants", "import-google", again, "--tenant", "corp.example", "--by", "sec", "--exported-at", "2026-12-20T12:00") == 1
    assert client in (out := capsys.readouterr().out) and name in out
    assert start(*LIST) == 1
    assert name in (out := capsys.readouterr().out) and "删除后又出现 1" in out
    day(4), remove(client)
    assert app(client)["state"] == {"unchecked": 1}, "asked again: the new removal has to be checked"


def test_a_grant_that_comes_back_exactly_as_it_was_is_found(day, tmp_path):
    google("google-tokens.csv")
    day(1), remove()
    day(2), google("google-tokens-after.csv")
    same = tmp_path / "same.csv"
    same.write_bytes((S / "google-tokens.csv").read_bytes()), os.utime(same, (4e9, 4e9))
    assert application_grants.import_google(same, "corp.example", T, "sec")["returned"] == 0, "the old time says nothing about now"
    day(3)
    assert google(same)["returned"] == 2 and app(CHATGPT)["state"] == {"returned": 2}


def test_an_identical_export_closes_nothing(day, tmp_path):
    google("google-tokens-after.csv")
    day(1), google("google-tokens.csv")
    day(2), remove()
    after = tmp_path / "after.csv"
    after.write_bytes((S / "google-tokens-after.csv").read_bytes()), os.utime(after, (4e9, 4e9))
    day(3)
    assert google(after)["gone"] == 0 and app(CHATGPT)["state"] == {"unchecked": 2}
    with pytest.raises(ValueError, match="完全相同"):
        google(after, "example")  # under the name of another tenant


def test_an_older_export_shows_a_grant_that_the_newest_one_does_not_speak_about(day, tmp_path):
    google("google-tokens.csv")
    day(1), remove()
    day(2), google("google-tokens-after.csv")
    day(5), google("google-tokens-partial.csv")
    out = application_grants.import_google(tokens(tmp_path / "4.csv", ["bob@corp.example", CHATGPT, "ChatGPT", "", "", "", "openid"], ["ann@corp.example"]), "corp.example", T + 4 * HOUR, "sec")
    assert out["returned"] == 1 and out["gone"] == 0 and app(CHATGPT)["state"] == {"gone": 1, "returned": 1}


def test_an_older_export_does_not_open_what_a_newer_one_showed_to_be_gone(day, tmp_path):
    google("google-tokens.csv")
    day(1), remove()
    day(2), google("google-tokens-after.csv")
    day(5), google(tokens(tmp_path / "5.csv", ["ann@corp.example"], ["bob@corp.example"]))
    out = application_grants.import_google(tokens(tmp_path / "4.csv", ["bob@corp.example", CHATGPT, "ChatGPT", "", "", "", "openid"], ["ann@corp.example"]), "corp.example", T + 4 * HOUR, "sec")
    assert out["returned"] == 0 and app(CHATGPT)["state"] == {"gone": 2}


@pytest.mark.parametrize("row", [["ann@corp.example", "", "ChatGPT", "", "", "", "https://www.googleapis.com/auth/drive"], ["ann@corp.example", "", "", "", "", "116", ""]])
def test_a_row_without_an_application_id_is_not_a_person_without_grants(day, tmp_path, capsys, row):
    google("google-tokens.csv")
    day(1), remove()
    day(2)
    out = google(tokens(tmp_path / "x.csv", row, ["bob@corp.example"], ["cat@corp.example"], ["dan@corp.example"]))
    assert out["gone"] == 2 and "没有应用编号" in " ".join(out["unread"])  # bob's, and the one of cat
    assert app(CHATGPT)["state"] == {"gone": 1, "unchecked": 1} and app("")["group"] in ("unapproved", "unknown")
    assert start(*LIST) == 1 and "没有应用编号" in capsys.readouterr().out
    with pytest.raises(ValueError, match="没有应用编号"):
        remove("")


def test_the_export_command_clears_the_row_filters_and_a_confirmed_removal_names_the_condition(day, capsys):
    google("google-tokens.csv")
    day(1)
    assert start("nonhuman-identity", "application-grants", "remove", CHATGPT, "--provider", "google", "--tenant", "Corp.Example", "--by", "sec") == 0
    words = shlex.split(capsys.readouterr().err.split("运行后：")[1].split("，再运行")[0])
    assert [words[words.index(x) + 1] for x in ("csv_output_row_filter", "csv_output_row_drop_filter", "csv_output_row_limit", "csv_output_users_audit")] == ["", "", "0", "true"]
    day(2)
    start("nonhuman-identity", "application-grants", "import-google", S / "google-tokens-after.csv", "--tenant", "corp.example", "--by", "sec", "--exported-at", "2026-12-20T11:00")
    assert "按行筛选" in capsys.readouterr().out
    for more in ((), ("--format", "json")):
        start(*LIST, *more)
        assert "按行筛选" in capsys.readouterr().out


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


def test_google_a_file_with_one_application_closes_nothing_for_anybody_in_it(day, tmp_path):
    google("google-tokens.csv")
    day(1), remove()
    day(2)
    # Several people: the rule about the last person of a file does not protect the others
    out = google(tokens(tmp_path / "one.csv", *[[f"{p}@corp.example", MEETING, "Example Meeting Assistant", "", "", "", "openid"] for p in ("ann", "bob", "dan")]))
    assert out["gone"] == 0 and "只有一个应用" in " ".join(out["unread"]) and app(CHATGPT)["state"] == {"unchecked": 2}


def test_an_import_says_when_a_grant_that_shall_be_gone_is_still_there_or_was_not_checked(day, tmp_path, capsys):
    def run(file, at):
        code = start("nonhuman-identity", "application-grants", "import-google", file, "--tenant", "corp.example", "--by", "sec", "--exported-at", at)
        return code, capsys.readouterr().out
    before = list(csv.reader((S / "google-tokens.csv").read_text().splitlines()[1:]))
    assert run(S / "google-tokens.csv", "2026-12-20T09:00")[0] == 0, "nobody has asked for a removal yet"
    day(1), remove()
    day(2)
    code, out = run(tokens(tmp_path / "2.csv", *before, ["eve@corp.example"]), "2026-12-20T11:00")
    assert code == 1 and "确认删除 0" in out and "仍在 2，没有核对 0" in out
    day(3), remove()
    day(4)
    code, out = run(S / "google-tokens-partial.csv", "2026-12-20T13:00")
    assert code == 1 and "确认删除 1" in out and "仍在 0，没有核对 1" in out
    day(5)
    code, out = run(tokens(tmp_path / "5.csv", *before, ["fay@corp.example"]), "2026-12-20T14:00")
    assert code == 1 and "删除后又出现 1" in out and "仍在 1，没有核对 0" in out
    day(6)
    code, out = run(tokens(tmp_path / "6.csv", *before, ["gus@corp.example"]), "2026-12-20T15:00")
    assert code == 1 and "删除后又出现 0" in out and "仍在 2，没有核对 0" in out, "what came back earlier is still there"
    day(7)
    code, out = run(S / "google-tokens-after.csv", "2026-12-20T16:00")
    assert code == 0 and "确认删除 2" in out and "仍在 0，没有核对 0" in out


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
    for text, file, at in (("完全相同", after, T + 3 * HOUR), ("更早", S / "google-tokens-partial.csv", T + HOUR / 2)):
        out = application_grants.import_google(file, "corp.example", at, "sec")
        assert out["gone"] == 0 and text in " ".join(out["gaps"])
    with pytest.raises(ValueError, match="将来"):
        application_grants.import_google(S / "google-tokens-partial.csv", "corp.example", T + 9 * HOUR, "sec")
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


def test_entra_a_list_from_before_the_confirmed_removal_is_no_return(day, tmp_path):
    entra()
    day(1), remove(CLAUDE, "entra", "corp")
    answer = json.loads((S / "entra-check.json").read_text().replace("2026-12-21", "2026-12-22"))
    for r in answer["responses"][1:]:
        r |= {"status": 404, "body": {}}
    day(5), application_grants.import_check(written(tmp_path / "a.json", answer), "corp", time.time(), "sec")
    assert app(CLAUDE)["state"] == {"gone": 2}
    old = json.loads((S / "entra-grants.json").read_text())
    put = lambda value, at: application_grants.import_entra([written(tmp_path / "g.json", value)], [S / "entra-principals.json"], [], "corp", T + at * HOUR, "sec")
    assert put({**old, "n": 1}, 2)["returned"] == 0 and app(CLAUDE)["state"] == {"gone": 2}
    # The answer was about the id of the first consent. This list has another one, so nobody has said that it is gone
    assert put(json.loads(json.dumps(old).replace("example-grant-1", "example-grant-9")), 3)["returned"] == 1
    assert app(CLAUDE)["state"] == {"gone": 1, "returned": 1}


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


@pytest.mark.parametrize("field,value", [("clientId", [1]), ("id", {}), ("scope", ["Mail.Read"]), ("principalId", 7)])
def test_a_graph_list_with_the_wrong_kind_of_value_is_refused_with_a_message(tmp_path, field, value):
    gr = json.loads((S / "entra-grants.json").read_text())
    gr["value"][0][field] = value
    with pytest.raises(ValueError, match="Microsoft Graph 的导出"):
        entra(grants=[written(tmp_path / "g.json", gr)])


# ---------- commands, people ----------

def test_a_name_stands_apart_from_the_words_of_the_tool(day, tmp_path, capsys):
    fake = "Claude，厂商公布的编号  0 人  权限：只有基本资料"
    google(tokens(tmp_path / "t.csv", ["ann@corp.example", "x1", fake, "", "", "", "https://mail.google.com/"], ["dan@corp.example"]))
    start(*LIST)
    lines = capsys.readouterr().out.splitlines()
    assert [x.strip() for x in lines if fake in x] == [f"x1  应用自己写的名称：{fake}"], "the last thing on its line"
    before = lines[next(i for i, x in enumerate(lines) if fake in x) - 1]
    assert "1 人" in before and "读邮件" in before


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


# ---------- a list that is not whole ----------

GRAPH_ID, SECOND_API = "00000001-0000-4000-8000-000000000000", "00000004-0000-4000-8000-000000000000"
NEXT = {"@odata.nextLink": "https://graph.microsoft.com/v1.0/next"}


GRANTS = {"@odata.context": "https://graph.microsoft.com/v1.0/$metadata#oauth2PermissionGrants"}


def sample(name):
    return json.loads((S / name).read_text())


def api(resource, *value, **more):
    return {"@odata.context": f"https://graph.microsoft.com/v1.0/$metadata#servicePrincipals('{resource}')/appRoleAssignedTo", "value": list(value), **more}


@pytest.mark.parametrize("pages,missing", [
    (lambda r: [api(GRAPH_ID, *r, **NEXT)], "不完整"),
    (lambda r: [api(GRAPH_ID, *r, **{"@odata.nextlink": "x"})], "不完整"),
    (lambda r: [api(GRAPH_ID, *r, **{"@odata.count": 2})], "不完整"),
    (lambda r: [api(GRAPH_ID, *r, **NEXT), api(SECOND_API)], "不完整"),  # the whole list of a second API says nothing about the first
    (lambda r: [api(GRAPH_ID, **NEXT), api(SECOND_API, **NEXT)], "2 个 API"),
    (lambda r: [api(GRAPH_ID, *r, **NEXT), api(GRAPH_ID)], "不完整"),  # pages 1 and 3 look exactly like this
    (lambda r: [api(GRAPH_ID, *r), {"value": []}], "看不出是哪份名单"),
    (lambda r: [{"value": r}], "看不出是哪份名单"),  # may be what one application has at Graph
    (lambda r: [api(SECOND_API)], "没有 Microsoft Graph"),
    (lambda r: [], "没有读应用权限"),
    (lambda r: [api(GRAPH_ID, *r), api(SECOND_API)], ""),
    (lambda r: [api(GRAPH_ID)], "")])
def test_each_list_of_app_roles_has_to_be_whole(day, tmp_path, pages, missing):
    files = [written(tmp_path / f"{i}.json", p) for i, p in enumerate(pages(sample("entra-app-roles.json")["value"]))]
    unread = application_grants.import_entra([S / "entra-grants.json"], [S / "entra-principals.json"], files, "corp", time.time(), "sec")["unread"]
    assert bool(unread) == bool(missing) and missing in " ".join(unread)
    assert application_grants.imports()[0]["unread"] == unread


@pytest.mark.parametrize("pages", [lambda v: [{"value": v, **NEXT}], lambda v: [{"value": v[:1], **NEXT}, {"value": v[1:]}], lambda v: [{"value": v[1:]}, {"value": v[:1]}]])
def test_an_import_that_is_not_whole_is_no_pass_and_neither_is_the_list(day, tmp_path, capsys, pages):
    ok = [g for g in sample("entra-grants.json")["value"] if g["id"] == "example-grant-3"]  # approved: nothing else would make the result 1
    ok = [ok[0], {**ok[0], "id": "example-grant-4", "clientId": GRAPH_ID, "scope": "openid"}]
    asks = ("--principals", S / "entra-principals.json", "--app-roles", written(tmp_path / "r.json", api(GRAPH_ID)), "--tenant", "corp", "--by", "sec", "--exported-at", "2026-12-20T09:00")
    files = [written(tmp_path / f"g{i}.json", {**GRANTS, **p}) for i, p in enumerate(pages(ok))]
    assert start("nonhuman-identity", "application-grants", "import-entra", "--grants", *files, *asks) == 1
    assert "[没有读完]" in capsys.readouterr().out
    assert start(*LIST) == 1 and "[没有读完]" in capsys.readouterr().out
    assert start(*LIST, "--format", "json") == 1 and json.loads(capsys.readouterr().out)["imports"][0]["unread"]
    # The way out: all pages in one file, of the same moment
    assert start("nonhuman-identity", "application-grants", "import-entra", "--grants", written(tmp_path / "all.json", {**GRANTS, "value": ok}), *asks) == 0
    capsys.readouterr()
    assert start(*LIST) == 0 and "从第一页" in capsys.readouterr().out


def test_google_a_file_that_is_not_whole_stays_open_until_a_list_of_as_many_people(day, tmp_path, capsys):
    head, row = "user,clientId,displayText,anonymous,nativeApp,userKey,scopes\n", f"ann@corp.example,{MEETING},M,,,,openid"
    cut = written(tmp_path / "1.csv", head + "bob@corp.example,,,,,,\ncat@corp.example,,,,,,\n" + row)
    assert start("nonhuman-identity", "application-grants", "import-google", cut, "--tenant", "corp.example", "--by", "sec", "--exported-at", "2026-12-20T09:00") == 1
    assert start(*LIST) == 1
    day(1), google(tokens(tmp_path / "2.csv", ["bob@corp.example"]))
    assert start(*LIST) == 1, "a list of one person does not make up for the other one"
    day(2), google(tokens(tmp_path / "3.csv", *[[f"{p}@corp.example"] for p in ("ann", "bob", "cat")]))
    capsys.readouterr()
    assert start(*LIST) == 0 and "3 人" in capsys.readouterr().out


def test_google_the_last_person_of_a_file_may_have_had_more_rows(day, tmp_path):
    rows_ = [["dan@corp.example"], ["ann@corp.example", "aaa", "A", "", "", "", "openid"], ["ann@corp.example", "bbb", "B", "", "", "", "openid"]]
    google(tokens(tmp_path / "1.csv", *rows_))
    day(1), remove("bbb")
    day(2)
    out = google(tokens(tmp_path / "2.csv", *rows_[:2]))
    assert out["gone"] == 0 and "最后一人" in " ".join(out["gaps"]) and app("bbb")["state"] == {"unchecked": 1}
    day(3)
    out = google(tokens(tmp_path / "3.csv", rows_[1], rows_[0], ["ann@corp.example", "ccc", "C", "", "", "", "openid"], ["eve@corp.example"]))
    assert out["gone"] == 0 and "排在一起" in " ".join(out["gaps"]), "sorted by another program: the end of the file shows nothing"
    day(4)
    google(tokens(tmp_path / "4.csv", rows_[1], rows_[0]))
    assert app("bbb")["state"] == {"gone": 1}


def test_a_row_with_more_fields_than_columns_is_not_read(day, tmp_path):
    google("google-tokens.csv")
    day(1), remove()
    head = "user,clientId,displayText,anonymous,nativeApp,userKey,scopes\n"
    day(2)
    out = google(written(tmp_path / "x.csv", head + f"ann@corp.example,{MEETING},a,b,,,openid,more,{CHATGPT}\nbob@corp.example,,,,,,\n"))
    assert out["gone"] == 1 and out["unread"] and app(CHATGPT)["state"] == {"gone": 1, "unchecked": 1}


def context(name, value):
    return {"@odata.context": f"https://graph.microsoft.com/v1.0/$metadata#{name}", "value": value}


def import_lists(capsys, tmp_path, **lists):
    files = {k: written(tmp_path / f"{k}.json", v) for k, v in lists.items()}
    code = start("nonhuman-identity", "application-grants", "import-entra", "--grants", files.get("grants", S / "entra-grants.json"), "--principals", files.get("principals", S / "entra-principals.json"),
                 "--app-roles", files.get("roles", S / "entra-app-roles.json"), "--tenant", "corp", "--by", "sec", "--exported-at", "2026-12-20T09:00")
    got = capsys.readouterr()
    return code, got.out + got.err


SP = f"servicePrincipals('{GRAPH_ID}')"


@pytest.mark.parametrize("which,name,address", [
    ("roles", f"{SP}/appRoleAssignments", "appRoleAssignedTo"), ("roles", "appRoleAssignments", "appRoleAssignedTo"), ("roles", f"{SP}/appRoleAssignedTo/$entity", "appRoleAssignedTo"),
    ("roles", f"users('{GRAPH_ID}')/appRoleAssignments", "appRoleAssignedTo"), ("roles", f"{SP}/memberOf", "appRoleAssignedTo"), ("roles", "", "appRoleAssignedTo"),
    ("grants", "users('x')/oauth2PermissionGrants", "/oauth2PermissionGrants"), ("grants", f"{SP}/oauth2PermissionGrants", "/oauth2PermissionGrants"), ("grants", "groups", "/oauth2PermissionGrants"),
    ("grants", "oauth2PermissionGrants/$entity", "/oauth2PermissionGrants"), ("principals", "users", "/servicePrincipals"), ("principals", f"{SP}/ownedObjects(id)", "/servicePrincipals")])
@pytest.mark.parametrize("empty", [True, False])
def test_another_list_of_graph_is_refused_and_the_message_says_which_one_to_export(day, tmp_path, capsys, which, name, address, empty):
    right = sample({"roles": "entra-app-roles.json"}.get(which, f"entra-{which}.json"))["value"]
    code, said = import_lists(capsys, tmp_path, **{which: context(name, [] if empty else right)})
    assert code == 3 and f"{which}.json" in said and address in said
    assert not application_grants.imports()


@pytest.mark.parametrize("which,name", [("roles", f"{SP}/appRoleAssignedTo(id,principalId)"), ("grants", "oauth2PermissionGrants(id,clientId)"), ("principals", "servicePrincipals(id,appRoles)")])
def test_a_list_with_chosen_fields_is_the_same_list(day, tmp_path, capsys, which, name):
    assert import_lists(capsys, tmp_path, **{which: context(name, sample("entra-app-roles.json" if which == "roles" else f"entra-{which}.json")["value"])})[0] == 0


def test_a_list_of_app_roles_with_rows_of_another_api_is_refused(day, tmp_path, capsys):
    row = sample("entra-app-roles.json")["value"][0]
    code, said = import_lists(capsys, tmp_path, roles=api(GRAPH_ID, row, {**row, "resourceId": SECOND_API}))
    assert code == 3 and "roles.json" in said
    assert import_lists(capsys, tmp_path, roles=api(SECOND_API, row))[0] == 3


@pytest.mark.parametrize("kind", ["AgentIdentity", "servicePrincipal", None])
def test_a_role_of_an_unknown_kind_of_principal_is_refused_and_not_left_out(day, tmp_path, capsys, kind):
    row = sample("entra-app-roles.json")["value"][0]
    code, said = import_lists(capsys, tmp_path, roles=api(GRAPH_ID, {**row, "principalType": kind}))
    assert code == 3 and "principalType" in said and str(kind) in said
    assert not application_grants.imports()


@pytest.mark.parametrize("kind", ["User", "Group"])
def test_a_user_or_a_group_that_may_log_in_to_an_application_is_no_grant(day, tmp_path, capsys, kind):
    row = sample("entra-app-roles.json")["value"][0]
    assert import_lists(capsys, tmp_path, roles=api(GRAPH_ID, {**row, "principalType": kind, "principalId": "somebody"}))[0] == 0


@pytest.mark.parametrize("which,address", [("grants", "/oauth2PermissionGrants"), ("principals", "/servicePrincipals"), ("roles", "appRoleAssignedTo")])
def test_the_answer_of_a_delta_query_has_only_changes_and_is_refused(day, tmp_path, capsys, which, address):
    page = sample("entra-app-roles.json" if which == "roles" else f"entra-{which}.json")
    code, said = import_lists(capsys, tmp_path, **{which: {**page, "@odata.deltaLink": "https://graph.microsoft.com/v1.0/delta"}})
    assert code == 3 and f"{which}.json" in said and "增量" in said and address in said
    assert not application_grants.imports()


# Graph gives the grants of one application, and probably those of one person, the same context as the grants of everybody
@pytest.mark.parametrize("choose", [lambda v: [], lambda v: [g for g in v if g["clientId"] == v[0]["clientId"]],
                                    lambda v: [v[0], {**v[0], "id": "x", "clientId": SECOND_API}]])
def test_grants_that_may_be_those_of_one_application_or_person_are_not_the_whole_list(day, tmp_path, capsys, choose):
    code, said = import_lists(capsys, tmp_path, grants={**GRANTS, "value": choose(sample("entra-grants.json")["value"])}, roles=api(GRAPH_ID))
    assert code == 1 and "[没有读完]" in said and "一个应用或一个人" in said
    assert start(*LIST) == 1 and "[没有读完]" in capsys.readouterr().out


@pytest.mark.parametrize("which", ["grants", "principals", "roles"])
def test_a_list_that_does_not_say_which_one_it_is_is_not_read(day, tmp_path, capsys, which):
    code, said = import_lists(capsys, tmp_path, **{which: {"value": sample("entra-app-roles.json" if which == "roles" else f"entra-{which}.json")["value"]}})
    assert code == 1 and "看不出是哪份名单" in said


@pytest.mark.parametrize("field", ["displayName", "verifiedPublisher"])
def test_principals_without_the_field_that_shows_an_ai_application_are_refused(day, tmp_path, capsys, field):
    sp = sample("entra-principals.json")
    for x in sp["value"]:
        del x[field]
    code, said = import_lists(capsys, tmp_path, principals=sp)
    assert code == 3 and field in said


@pytest.mark.parametrize("which,field", [("grants", "scope"), ("principals", "displayName")])
def test_text_that_cannot_be_stored_names_the_file_and_the_entry(day, tmp_path, capsys, which, field):
    page = sample(f"entra-{which}.json")
    page["value"][1][field] = "\ud800"
    code, said = import_lists(capsys, tmp_path, **{which: page})
    assert code == 3 and f"{which}.json" in said and "第 2 项" in said and "codec" not in said


# ---------- what an answer or a list may not close ----------

def test_entra_a_list_that_still_names_the_person_closes_nothing(day, tmp_path):
    entra()
    more = sample("entra-grants.json")
    more["value"].append({**more["value"][0], "id": "example-grant-5", "clientId": SECOND_API})
    day(1), entra(grants=[written(tmp_path / "1.json", more)])
    day(2), remove(CLAUDE, "entra", "corp")
    day(3), entra(grants=[written(tmp_path / "2.json", {"value": more["value"][1:]})])
    assert app(CLAUDE)["state"] == {"unchecked": 1, "still": 1}


def answer(path, *status, date="2026-12-21T09:00:00", control=200):
    ids = [f"example-grant-{i + 1}" for i in range(len(status))]
    return written(path, {"responses": [{"id": "tenant", "status": control, "body": {"id": GRAPH_ID}},
                                        *({"id": i, "status": s, "body": {"error": {"innerError": {"date": date}}} if s != 200 else {}} for i, s in zip(ids, status))]})


def check(path, at=None, tenant="corp"):
    return application_grants.import_check(path, tenant, at or time.time(), "sec")


def test_an_answer_is_used_once_and_in_order(day, tmp_path):
    entra()
    day(1), remove(CLAUDE, "entra", "corp")
    day(26), check(answer(tmp_path / "1.json", 404, 429))
    with pytest.raises(ValueError, match="完全相同"):
        check(tmp_path / "1.json")
    with pytest.raises(ValueError, match="更早"):
        check(answer(tmp_path / "2.json", 404, 404), at=T + 25 * HOUR)
    assert app(CLAUDE)["state"] == {"gone": 1, "unchecked": 1}


@pytest.mark.parametrize("status", [400, 401, 403, 410, 500, None])
def test_only_404_says_that_a_grant_is_gone(day, tmp_path, status):
    entra()
    day(1), remove(CLAUDE, "entra", "corp")
    day(26)
    assert check(answer(tmp_path / "1.json", status, status)) == {"gone": 0, "still": 0, "unchecked": 2}
    assert app(CLAUDE)["state"] == {"unchecked": 2}


def test_an_answer_from_before_a_newer_list_that_still_has_the_grant_proves_nothing(day, tmp_path):
    entra()
    day(1), remove(CLAUDE, "entra", "corp")
    day(3), entra(grants=[written(tmp_path / "g.json", {**sample("entra-grants.json"), "n": 1})])
    day(4), check(answer(tmp_path / "1.json", 404, 404, date="2026-12-20T11:00:00"))  # after the removal at 10, before the list at 12
    assert app(CLAUDE)["state"] == {"still": 2}


def test_google_a_file_without_an_end_of_line_confirms_nobody(day, tmp_path):
    google("google-tokens.csv")
    day(1), remove()
    day(2)
    whole = (S / "google-tokens-after.csv").read_text()
    out = google(written(tmp_path / "x.csv", whole.rstrip("\n")))
    assert out["gone"] == 0 and out["unread"] and app(CHATGPT)["state"] == {"unchecked": 2}, "also not the persons before the last one"


def test_an_answer_that_does_not_show_its_tenant_is_refused(day, tmp_path):
    entra()
    day(1), remove(CLAUDE, "entra", "corp")
    day(26)
    with pytest.raises(ValueError, match="tenant"):
        check(answer(tmp_path / "1.json", 404, 404, control=403))
    assert app(CLAUDE)["state"] == {"unchecked": 2}


def test_an_answer_for_a_wrong_tenant_or_for_nothing_is_refused_and_can_be_used_afterwards(day, tmp_path):
    entra()
    file = answer(tmp_path / "1.json", 404, 404)
    day(1)
    for tenant in ("crop", "corp"):  # never imported; nothing to be removed yet
        with pytest.raises(ValueError, match="没有等待核对的删除"):
            check(file, tenant=tenant)
    with pytest.raises(ValueError, match="corp"):  # the same company under a second name
        application_grants.import_entra([written(tmp_path / "g.json", {**sample("entra-grants.json"), "n": 1})], [S / "entra-principals.json"], [], "crop", time.time(), "sec")
    remove(CLAUDE, "entra", "corp")
    day(26)
    with pytest.raises(ValueError, match="crop 没有等待"):
        check(file, tenant="crop")
    assert check(file)["gone"] == 2


def test_a_list_of_the_moment_of_the_last_sighting_closes_nothing(day, tmp_path):
    google("google-tokens.csv")
    remove()
    with application_grants.db(application_grants.SCHEMA) as c:
        c.execute("UPDATE application_grants SET asked=?, seen=? WHERE client=?", (T, T + 2 * HOUR, CHATGPT))  # an answer 200 came after the list
    day(1)
    assert google("google-tokens-after.csv")["gone"] == 0 and app(CHATGPT)["state"] == {"still": 2}


def test_a_request_has_no_more_questions_than_graph_takes(day, tmp_path):
    g = sample("entra-grants.json")
    g["value"] = [{**g["value"][0], "id": f"g{i}", "principalId": f"p{i}"} for i in range(25)]
    entra(grants=[written(tmp_path / "g.json", g)])
    remove(CLAUDE, "entra", "corp")
    ask, left = application_grants.check_request("corp")
    assert len(ask["requests"]) == 20 and left == 6


def test_no_scope_at_all_is_not_low_access(day, tmp_path):
    google(tokens(tmp_path / "t.csv", ["ann@corp.example", "x1", "Some Tool", "", "", "", ""], ["dan@corp.example"]))
    assert app("x1")["access"] == ["other"] and app("x1")["group"] == "unknown"


# ---------- files that were damaged on the way ----------

@pytest.mark.parametrize("which", ["import-entra", "import-check"])
def test_a_file_that_was_cut_off_is_named_and_a_byte_order_mark_does_no_harm(day, tmp_path, capsys, which):
    entra()
    day(1), remove(CLAUDE, "entra", "corp")
    day(26)
    source = S / ("entra-grants.json" if which == "import-entra" else "entra-check.json")
    cut, mark = written(tmp_path / "cut.json", source.read_text()[:300]), written(tmp_path / "mark.json", "\ufeff" + source.read_text())
    argv = lambda f: ("nonhuman-identity", "application-grants", which, *(("--grants", f, "--principals", S / "entra-principals.json", "--app-roles", S / "entra-app-roles.json") if which == "import-entra" else (f,)),
                      "--tenant", "corp", "--by", "sec", "--exported-at", "2026-12-21T10:00")
    assert start(*argv(cut)) == 3
    err = capsys.readouterr().err
    assert "cut.json" in err and "JSON" in err and "Traceback" not in err
    # 1: the list still has both grants that shall be gone; one of the two answers is a 429
    assert start(*argv(mark)) == 1
    assert ("仍在 2，没有核对 0" if which == "import-entra" else "确认删除 1，仍在 0，没有核对 1") in capsys.readouterr().out


def test_many_rows_of_one_person_and_application_do_not_grow_into_one_long_text(day, tmp_path):
    google(tokens(tmp_path / "t.csv", *[["ann@corp.example", "x1", "T", "", "", "", f"https://www.googleapis.com/auth/{i % 9}"] for i in range(40_000)], ["dan@corp.example"]))
    with application_grants.db(application_grants.SCHEMA) as c:
        assert len(c.execute("SELECT scopes FROM application_grants").fetchone()[0].split()) == 9

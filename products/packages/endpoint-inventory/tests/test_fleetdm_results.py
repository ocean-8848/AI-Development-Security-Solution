"""Exported results of Fleet (fleetdm.com). The files are made up after the public API reference; no real Fleet was used."""
import json
import os
import re
import time

import pytest

from endpoint_inventory import client_catalog, component_reference, device_registry, endpoint_collector, fleetdm_sightings, impact_query, investigation_view, removal_cases, risk_trends, snapshot_history
from inspection_runtime.state_store import now_iso
from tool_testing.places import TOOLS
from tool_testing.scenes.endpoint_inventory import data, fleet, item, run  # noqa: F401 - a fixture

H = 3600
MAIL = dict(type="mcp_server", name="mail", identifier="mail", source="cursor", command="cmd", args='["/c","npx","-y","postmark-mcp@1.0.16","--token=PrivateArg"]')
EXT = "abcdefghijklmnopabcdefghijklmnop"


def row(serial, table="ai_tools", ago=1.0, host=None, **columns):
    return dict(host_id=host or serial, host_name=f"pc-{serial}", last_fetched=now_iso(time.time() - ago * H), columns=dict(hardware_serial=serial, source_table=table, **(columns or dict(type="", name=""))))


def bring(tmp_path, capsys, *files, expected=("W-1", "W-2"), ago=0.5, save=True, **scope):
    """Import as a person does. A file is a list of rows (the API), or a text."""
    (tmp_path / "scope.json").write_text(json.dumps(dict(expected=list(expected), snapshots=[]) | scope))
    args = []
    for i, f in enumerate(files):
        (tmp_path / f"{i}.json").write_text(f if isinstance(f, str) else json.dumps(dict(report_id=1, report_clipped=False, count=len(f), results=f)))
        args += ["--fleetdm", tmp_path / f"{i}.json"]
    capsys.readouterr()
    code = run("fleet", tmp_path / "scope.json", *args, *(["--observed", now_iso(time.time() - ago * H)] if save else []))
    out, err = capsys.readouterr()
    return code, json.loads(out) if code != 3 else {}, err


def servers(**x):
    return {".cursor/mcp.json": {"mcpServers": x}}


NPX = lambda *args: dict(command="npx", args=list(args))
LOCAL = dict(command="/opt/x", args=[])


def rows(ref):
    return [(x["device"], x["state"], x["match"]) for x in impact_query.affected(ref)["rows"]]


def unknown(ref):
    return {x["device"]: x["reason"] for x in impact_query.affected(ref)["unknown"]}


def test_a_windows_computer_is_in_the_answer_and_one_without_a_result_is_not_known(tmp_path, capsys):
    code, r, _ = bring(tmp_path, capsys, [row("W-1", **MAIL)], denied=["mcp:npm:postmark-mcp@1.0.16"])
    assert code == 1 and r["devices"] == {"W-1": "partial", "W-2": "missing"} and r["impact"] == {"mcp:npm:postmark-mcp@1.0.16": ["W-1"]}
    q = impact_query.affected("npm:postmark-mcp@>=1.0.0 <1.0.17")
    assert [(x["device"], x["client"], x["state"], x["match"]) for x in q["rows"]] == [("W-1", "Cursor", "present", "确定")] and impact_query.code(q) == 2
    assert "ai_tools" in unknown("npm:postmark-mcp")["W-2"]
    assert "W-1" in unknown("npm:nothing") and impact_query.code(impact_query.affected("npm:nothing")) == 1, "Fleet does not look everywhere, so it never says no"
    assert "PrivateArg" not in json.dumps([r, q, snapshot_history.dashboard()])
    assert "安装 不知道" in impact_query.text(q) and "W-1" not in impact_query.text(impact_query.without_names(q))
    assert risk_trends.report()["items"][0]["trend"] == "新增" and "Fleet" in investigation_view.render({})


def test_no_result_of_a_table_an_empty_one_and_an_old_one_are_different(tmp_path, capsys):
    browser = [row("W-1", "chrome_extensions", browser_type="edge", identifier=EXT, version="1"), row("W-2", "chrome_extensions", browser_type="")]
    _, r, err = bring(tmp_path, capsys, [row("W-2", ago=90)], browser)
    assert {(p["device"], p["item"], p["reason"]) for p in r["problems"]} == {("W-1", "ai_tools", "no-result"), ("W-2", "ai_tools", "old-result")} and "vscode_extensions" in err
    assert r["fleet"].keys() == {"W-1", "W-2"} and "ai_tools" not in r["fleet"]["W-1"]
    why = unknown("npm:nothing")
    assert "没有 ai_tools" in why["W-1"] and "没有 ai_tools" not in why["W-2"] and "太旧" in why["W-2"]
    assert rows(EXT) == [("W-1", "present", "确定")]


def test_an_old_sighting_is_not_a_fact_of_today(tmp_path, capsys):
    bring(tmp_path, capsys, [row("W-1", ago=90, **MAIL)])
    assert rows("npm:postmark-mcp") == [("W-1", "unsure", "确定")] and "W-1" in unknown("npm:postmark-mcp")


def test_fleet_never_proves_a_removal(tmp_path, capsys):
    bad = dict(denied=["mcp:npm:postmark-mcp@1.0.16"])
    bring(tmp_path, capsys, [row("W-1", ago=4, **MAIL)], ago=3, **bad)
    bring(tmp_path, capsys, [row("W-1", ago=2)], ago=1, **bad)
    assert rows("npm:postmark-mcp") == [("W-1", "unsure", "确定")] and "不能证明" in impact_query.affected("npm:postmark-mcp")["rows"][0]["note"]
    assert risk_trends.report()["items"][0]["trend"] == "待补查"


@pytest.mark.parametrize("text, says", [
    (json.dumps(dict(report_clipped=True, count=1, results=[row("W-1", **MAIL)])), "report_cap"),
    (json.dumps(dict(report_clipped=False, count=9, results=[row("W-1", **MAIL)])), "per_page"),
    (json.dumps(dict(report_clipped=False, count=1, results=[row("X-9", **MAIL)])), "X-9"),
    (json.dumps(dict(report_clipped=False, count=1, results=[dict(row("W-1"), columns={"name": "x"})])), "fleetdm-queries.sql"),
    (json.dumps(dict(report_clipped=False, count=1, results=[row("W-1", ago=-5, **MAIL)])), "--observed"),
    ("[]", "fleetdm-queries.sql"), ("", "fleetdm-queries.sql"), ('{"message": "Authentication required"}', "fleetdm-queries.sql")])
def test_a_file_that_is_not_whole_is_refused(tmp_path, capsys, text, says):
    code, _, err = bring(tmp_path, capsys, text)
    assert code == 3 and says in err and snapshot_history.newest() is None


def test_the_live_form_of_fleetctl(tmp_path, capsys):
    lines = [dict(host="a", rows=[row("W-1", **MAIL)["columns"]]), dict(host="PRIVATE-NAME", rows=[], error="no such table: ai_tools"), dict(host="c", rows=None)]
    code, r, err = bring(tmp_path, capsys, "\n".join(map(json.dumps, lines)))
    assert code == 1 and r["devices"] == {"W-1": "partial", "W-2": "missing"} and "2 台" in err and "PRIVATE-NAME" not in err
    assert rows("npm:postmark-mcp") == [("W-1", "present", "确定")]


def test_serials_that_name_no_computer_are_counted(tmp_path, capsys):
    _, r, err = bring(tmp_path, capsys, [row("", host=1, **MAIL), row("System Serial Number", host=2, **MAIL), row("W-1")])
    assert r["observations"] == [] and "2 台" in err


def test_the_same_item_counts_once(tmp_path, capsys):
    plugin = dict(name="Corp.Helper", version="1.2.0")
    tools = [row("W-1", **MAIL), row("W-1", **MAIL), row("W-1", type="ide_plugins", name="Helper", identifier="corp.helper", source="vscode", version="1.2.0"),
             row("W-1", type="browser_extension", name="A", identifier=EXT, source="edge", version="3"), row("W-1", type="agents", name="maybe", source="", confidence="60")]
    more = [row("W-1", "vscode_extensions", vscode_edition="vscode", **plugin)], [row("W-1", "chrome_extensions", browser_type="edge", identifier=EXT, version="3")]
    richer = dict(device="W-1", user="u1", coverage="complete", assets=[dict(client="Cursor", kind="mcp", name="npm:postmark-mcp", version="1.0.16", scan="REJECT", source="local")])
    _, r, _ = bring(tmp_path, capsys, tools, *more, snapshots=[richer])
    assert sorted((x["key"], x["client"], x["source"], x["scan"]) for x in r["observations"]) == [
        (f"extension:browser:{EXT}@3", "edge", "fleet", "UNSCANNED"), ("extension:corp.helper@1.2.0", "VS-Code", "fleet", "UNSCANNED"), ("mcp:npm:postmark-mcp@1.0.16", "Cursor", "local", "REJECT")]
    assert r["devices"]["W-1"] == "partial", "Fleet saw something that the snapshot did not have, so it was not complete"
    _, r, _ = bring(tmp_path, capsys, tools, ago=0.2)
    assert ("agent", "maybe", "unsure-agent") in {(p["kind"], p["item"], p["reason"]) for p in r["problems"]}, "a guess of Fleet is shown, and not as a fact"


def test_with_the_collector_on_the_same_computer(fleet, tmp_path, capsys):  # noqa: F811
    scope = dict(expected=("M-1", "M-2", "M-3"))
    cursor = item(client="Cursor", place="~/.cursor/mcp.json")
    fleet.send(data("M-1", [cursor], 2))
    fleet.send(data("M-2", [cursor], 3))
    fleet.send(data("M-2", [], 0.7))
    fleet.send(data("M-3", [cursor], 60))
    bring(tmp_path, capsys, [row("M-1", **MAIL), row("M-2", **MAIL), row("M-3", **MAIL)], **scope)
    q = impact_query.affected("npm:postmark-mcp@1.0.16")
    assert sorted((x["device"], x["person"], x["state"], x["place"]) for x in q["rows"]) == [
        ("M-1", "wang", "present", "~/.cursor/mcp.json"), ("M-2", "li", "removed", "~/.cursor/mcp.json"), ("M-3", "zhao", "present", "~/.cursor/mcp.json")]
    assert "Fleet" in q["rows"][1]["note"] and q["unknown"] == [] and q["devices"] == q["enrolled"] == 3
    fleet.send(data("M-3", [], 0.1))
    assert ("M-3", "removed", "确定") in rows("npm:postmark-mcp"), "the collector looked later, and in the place itself"
    q = impact_query.affected("npm:nothing")
    assert q["unknown"] == [] and q["not_found"] == 3 and impact_query.code(q) == 1, "every collector has answered. That Fleet is there too makes nothing less known"


def test_a_removal_goes_on_for_a_computer_without_a_collector(tmp_path, capsys, monkeypatch):
    bring(tmp_path, capsys, [row("W-1", **MAIL)])
    monkeypatch.setattr(removal_cases.reviewers, "require", lambda *a, **k: None)
    p = removal_cases.progress(removal_cases.start("npm:postmark-mcp", "", "sec"))
    assert [(x["device"], x["state"]) for x in p["devices"]] == [("W-1", "present")] and device_registry.devices() == {}


def test_hostile_text(tmp_path, capsys):
    evil = "\x1b[31m\u202e=HYPERLINK(1)"
    _, r, err = bring(tmp_path, capsys, [row("W-1", type="mcp_server", name=evil, source=evil, command=evil, args=evil), row("W-1", type="apps", name=evil, identifier=evil, version=evil, source=evil),
                                         row("W-1", type=evil, name=evil)])
    text = json.dumps(r, ensure_ascii=False) + err
    assert "\x1b" not in text and "\u202e" not in text and "HYPERLINK(1)" not in text and len(r["observations"]) == 2
    assert all("unnamed-" in x["key"] for x in r["observations"]) and "1 行" in err
    code, _, err = bring(tmp_path, capsys, [row("W-1", type="apps", name=["x"], version={"a": 1})], ago=0.1)
    assert code == 3


def test_the_example(capsys):
    assert run("fleet", TOOLS / "examples/fleetdm-scope.json", "--fleetdm", TOOLS / "examples/fleetdm-ai-tools.json", "--fleetdm", TOOLS / "examples/fleetdm-browser-extensions.jsonl", "--observed", "2026-12-20T09:00:00Z") == 1
    r = json.loads(capsys.readouterr().out)
    assert r["devices"] == {"WIN-0001": "partial", "WIN-0002": "partial", "WIN-0003": "missing"} and r["impact"]["mcp:npm:postmark-mcp@1.0.16"] == ["WIN-0001"] and len(r["observations"]) == 4


def test_a_computer_of_the_list_without_any_collector_has_an_answer(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(device_registry.reviewers, "require", lambda *a, **k: None)
    device_registry.replace({"W-1": "wang", "W-2": "li"}, "adm")
    assert impact_query.code(impact_query.affected("npm:postmark-mcp")) == 3
    bring(tmp_path, capsys, [row("W-1", **MAIL)])
    q = impact_query.affected("npm:postmark-mcp")
    assert impact_query.code(q) == 2 and [(x["person"], x["state"]) for x in q["rows"]] == [("wang", "present")] and q["devices"] == 2 and [x["device"] for x in q["unknown"]] == ["W-2"]


def test_an_item_that_a_snapshot_of_the_batch_has_too_is_found(tmp_path, capsys):
    own = dict(client="Cursor", kind="mcp", name="npm:postmark-mcp", version="1.0.16", source="local")
    bring(tmp_path, capsys, [row("W-1", **MAIL)], snapshots=[dict(device="W-1", coverage="complete", assets=[own, "broken"])])
    assert rows("npm:postmark-mcp") == [("W-1", "present", "确定")]


def test_fleet_adds_the_version_that_the_collector_does_not_know(fleet, tmp_path, capsys):  # noqa: F811
    fleet.send(data("M-1", [item("Claude-Code", "unknown", "client")], 2))
    agent = dict(type="agents", name="claude-code", identifier="claude", source="npm", confidence="100")
    bring(tmp_path, capsys, [row("M-1", version="2.1.0", **agent), row("M-1", version="2.0.0", **agent)], expected=["M-1"])
    assert sorted((x["version"], x["match"], x["place"]) for x in impact_query.affected("client:Claude-Code")["rows"]) == [("2.0.0", "确定", "导入的批次"), ("2.1.0", "确定", "~/.claude.json")]
    assert impact_query.code(impact_query.affected("client:Claude-Code@2.1.0")) == 2


def test_a_row_without_a_time_is_refused(tmp_path, capsys):
    code, _, err = bring(tmp_path, capsys, [dict(row("W-1", **MAIL), last_fetched=None)])
    assert code == 3 and "last_fetched" in err


def test_the_collector_does_not_read_browsers_so_it_says_no_about_none(fleet, tmp_path, capsys):  # noqa: F811
    for d in ("M-1", "M-2", "M-3"):
        fleet.send(data(d, []))
    assert set(unknown(EXT)) == {"M-1", "M-2", "M-3"} == set(unknown(f"browser:{EXT}")) and unknown("npm:nothing") == {}
    bring(tmp_path, capsys, [row("M-1", "chrome_extensions", browser_type="edge", identifier=EXT, version="1")], expected=["M-1", "M-2"])
    assert rows(EXT) == [("M-1", "present", "确定")] and set(unknown(EXT)) == {"M-2", "M-3"} and "浏览器" in unknown(EXT)["M-3"]


# ---------- one time for each table and computer ----------

ALL = ("M-1", "M-2", "M-3")
ON_CURSOR = dict(client="Cursor", place="~/.cursor/mcp.json")


def chrome(serial, ago=1.0, identifier=EXT, version="1"):
    return row(serial, "chrome_extensions", ago, browser_type="edge", identifier=identifier, version=version)


def no_chrome(serial, ago=1.0):
    return row(serial, "chrome_extensions", ago, browser_type="", identifier="")


def test_an_old_result_of_another_table_does_not_hide_a_new_sighting(fleet, tmp_path, capsys, monkeypatch):  # noqa: F811
    fleet.send(data("M-1", [item(**ON_CURSOR)], 8))
    fleet.send(data("M-1", [], 5))
    for d in ("M-2", "M-3"):
        fleet.send(data(d, []))
    monkeypatch.setattr(removal_cases.reviewers, "require", lambda *a, **k: None)
    with monkeypatch.context() as m:  # never undo() here: that also gives back the real ADSS_HOME
        m.setattr(removal_cases.time, "time", lambda real=time.time: real() - 6 * H)
        case = removal_cases.start("npm:postmark-mcp", "", "sec")
    for i, other in enumerate(([], [no_chrome("M-1", 10)], [no_chrome("M-1", 90)])):
        bring(tmp_path, capsys, [row("M-1", ago=1 - i / 10, **MAIL)], other, expected=ALL, ago=0.5 - i / 10)
        q = impact_query.affected("npm:postmark-mcp")
        assert {(x["device"], x["state"]) for x in q["rows"]} == {("M-1", "removed"), ("M-1", "present")} and impact_query.code(q) == 2
        assert [(x["device"], x["state"]) for x in removal_cases.progress(case)["devices"]] == [("M-1", "present")]


def test_a_new_result_of_another_table_does_not_make_an_old_sighting_new(fleet, tmp_path, capsys):  # noqa: F811
    fleet.send(data("M-1", [item(**ON_CURSOR)], 8))
    fleet.send(data("M-1", [], 5))
    bring(tmp_path, capsys, [row("M-1", ago=7, **MAIL)], [no_chrome("M-1", 1)], expected=ALL)
    assert rows("npm:postmark-mcp") == [("M-1", "removed", "确定")], "the collector looked after Fleet"


def test_two_results_of_one_table_each_keep_their_time(fleet, tmp_path, capsys):  # noqa: F811
    fleet.send(data("M-1", [item(**ON_CURSOR)], 8))
    fleet.send(data("M-1", [], 5))
    bring(tmp_path, capsys, [row("M-1", ago=10)], [row("M-1", ago=1, **MAIL)], expected=ALL)
    assert ("M-1", "present", "确定") in rows("npm:postmark-mcp")


def test_a_sighting_before_the_last_report_of_a_silent_collector_is_not_news(fleet, tmp_path, capsys):  # noqa: F811
    fleet.send(data("M-1", [item(**ON_CURSOR)], 60))
    bring(tmp_path, capsys, [row("M-1", ago=61, **MAIL)], expected=ALL)
    answer = {x["device"]: x for x in impact_query.affected("npm:postmark-mcp", 100)["rows"]}
    assert answer["M-1"]["state"] == "present" and answer["M-1"]["note"] == ""
    fleet.send(data("M-1", [], 0.1, sources={}))  # the place was not read
    assert [(x["state"], x["note"][:2]) for x in impact_query.affected("npm:postmark-mcp", 100)["rows"]] == [("unsure", "最近")]


def test_an_import_of_another_table_says_nothing_about_this_one(tmp_path, capsys):
    bring(tmp_path, capsys, [row("W-1", ago=5, **MAIL)], ago=4)
    bring(tmp_path, capsys, [no_chrome("W-1", 2)], ago=1.5)
    assert rows("npm:postmark-mcp") == [("W-1", "present", "确定")] and "没有 ai_tools" not in unknown("npm:nothing")["W-1"]
    bring(tmp_path, capsys, [row("W-1", ago=9)], ago=1)
    assert rows("npm:postmark-mcp") == [("W-1", "present", "确定")], "an older export says nothing about a newer sighting"
    bring(tmp_path, capsys, [row("W-1", ago=0.7)], ago=0.6)
    assert rows("npm:postmark-mcp") == [("W-1", "unsure", "确定")]


def test_the_newest_sighting_counts_whatever_the_order_of_the_imports(fleet, tmp_path, capsys):  # noqa: F811
    fleet.send(data("M-1", [item(**ON_CURSOR)], 8))
    fleet.send(data("M-1", [], 5))
    for ago, at in ((7, 6), (2, 1), (9, 0.5)):
        bring(tmp_path, capsys, [row("M-1", ago=ago, **MAIL)], expected=ALL, ago=at)
    assert ("M-1", "present", "确定") in rows("npm:postmark-mcp")


def test_an_item_of_two_tables_is_as_new_as_its_newest_sighting(tmp_path, capsys):
    ai = row("W-1", ago=90, type="browser_extension", identifier=EXT, source="edge", version="1")
    bring(tmp_path, capsys, [ai], [chrome("W-1", 1)])
    assert rows(EXT) == [("W-1", "present", "确定")]


def test_a_table_is_as_old_as_its_oldest_result(tmp_path, capsys):
    bring(tmp_path, capsys, [row("W-1", ago=90)], [row("W-1", ago=1)])
    assert "ai_tools 结果太旧" in unknown("npm:nothing")["W-1"]


def test_what_only_a_snapshot_has_was_not_seen_by_fleet(tmp_path, capsys):
    own = dict(client="Cursor", kind="mcp", name="npm:other", version="1.0.0", source="local", fleet={"ai_tools": now_iso()})
    bring(tmp_path, capsys, [row("W-1", **MAIL)], snapshots=[dict(device="W-1", coverage="complete", assets=[own])])
    assert rows("npm:other") == [] and "W-1" in unknown("npm:other")


def test_one_new_item_of_fleet_makes_a_snapshot_incomplete(tmp_path, capsys):
    _, r, _ = bring(tmp_path, capsys, [row("W-1", **MAIL)], expected=["W-1"], snapshots=[dict(device="W-1", coverage="complete", assets=[])])
    assert r["devices"] == {"W-1": "partial"} and r["problems"] == []


COMPLETE = [dict(device="W-1", coverage="complete", assets=[])]
KEY = f"extension:browser:{EXT}@1"


@pytest.fixture
def ticket(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(snapshot_history.reviewers, "require", lambda *a, **k: None)
    monkeypatch.setattr(snapshot_history.reviewers, "here", lambda *a, **k: "sec")
    bring(tmp_path, capsys, [chrome("W-1", 5)], expected=["W-1"], ago=4)
    return snapshot_history.assign("W-1", KEY, "ops", "2030-01-01")


def after(ticket):
    return snapshot_history.retest(ticket, "sec"), risk_trends.report()["items"][0]["trend"], snapshot_history.dashboard()["changes"][-1][-1]


@pytest.mark.parametrize("files", [[], [[row("W-1")]], [[row("W-1")], [no_chrome("W-1", 6)]]], ids=["no Fleet", "another table", "an older export"])
def test_nobody_looked_at_browsers_so_the_ticket_stays_open(ticket, tmp_path, capsys, files):
    code, r, _ = bring(tmp_path, capsys, *files, expected=["W-1"], snapshots=COMPLETE)
    assert r["devices"] == {"W-1": "complete"} and after(ticket) == ("unknown", "待补查", "待补查")
    assert code == bool(files) and snapshot_history.open_tickets()


def test_a_result_of_the_same_time_is_not_newer(ticket, tmp_path, capsys):
    ((_, report),) = snapshot_history.batches(1)
    at = report["observations"][0]["fleet"]["chrome_extensions"]
    bring(tmp_path, capsys, [no_chrome("W-1") | dict(last_fetched=at)], expected=["W-1"], snapshots=COMPLETE)
    assert after(ticket) == ("unknown", "待补查", "待补查")


def test_the_table_that_saw_it_was_asked_again(ticket, tmp_path, capsys):
    bring(tmp_path, capsys, expected=["W-1"], snapshots=COMPLETE, ago=3)
    assert risk_trends.report()["items"][0]["trend"] == "待补查"
    bring(tmp_path, capsys, [no_chrome("W-1")], expected=["W-1"], snapshots=COMPLETE)
    assert snapshot_history.retest(ticket, "sec") == "verified" and risk_trends.report()["items"][0]["trend"] == "本次消失"


def test_the_command_says_what_a_passed_retest_does_not_say(ticket, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(snapshot_history.reviewers, "login", lambda *a, **k: None)
    bring(tmp_path, capsys, expected=["W-1"], snapshots=COMPLETE, ago=3)
    assert run("retest", ticket, "sec") == 1 and "不能说设备上没有" not in capsys.readouterr().err
    bring(tmp_path, capsys, [no_chrome("W-1")], expected=["W-1"], snapshots=COMPLETE)
    assert run("retest", ticket, "sec") == 0 and "不能说设备上没有" in capsys.readouterr().err


def test_an_older_export_does_not_make_the_newest_sighting_older(ticket, tmp_path, capsys):
    bring(tmp_path, capsys, [chrome("W-1", 7)], expected=["W-1"], ago=3)  # taken before the sighting of the ticket, imported after it
    bring(tmp_path, capsys, [no_chrome("W-1", 6)], expected=["W-1"], snapshots=COMPLETE, ago=2)
    assert rows(EXT) == [("W-1", "present", "确定")] and after(ticket) == ("unknown", "待补查", "待补查")
    bring(tmp_path, capsys, [no_chrome("W-1", 1)], expected=["W-1"], snapshots=COMPLETE)
    assert snapshot_history.retest(ticket, "sec") == "verified" and risk_trends.report()["items"][0]["trend"] == "本次消失"


def test_the_changes_of_a_newer_result_say_that_it_is_gone(ticket, tmp_path, capsys):
    bring(tmp_path, capsys, [chrome("W-1", 7)], expected=["W-1"], ago=3)
    bring(tmp_path, capsys, [no_chrome("W-1", 1)], expected=["W-1"], snapshots=COMPLETE)
    assert after(ticket) == ("verified", "本次消失", "本次未见")


def test_every_table_that_saw_it_has_to_answer_again(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(snapshot_history.reviewers, "require", lambda *a, **k: None)
    monkeypatch.setattr(snapshot_history.reviewers, "here", lambda *a, **k: "sec")
    bring(tmp_path, capsys, [chrome("W-1", 9)], [row("W-1", ago=9, type="browser_extension", identifier=EXT, source="edge", version="1")], expected=["W-1"], ago=8)
    ticket = snapshot_history.assign("W-1", KEY, "ops", "2030-01-01")
    for i, one in enumerate(([no_chrome("W-1", 7)], [row("W-1", ago=5)])):
        bring(tmp_path, capsys, one, expected=["W-1"], snapshots=COMPLETE, ago=6 - 2 * i)
        assert after(ticket) == ("unknown", "待补查", "待补查") if not i else snapshot_history.retest(ticket, "sec") == "unknown", "only one table has answered in this batch"
    bring(tmp_path, capsys, [no_chrome("W-1", 2)], [row("W-1", ago=2)], expected=["W-1"], snapshots=COMPLETE, ago=1)
    assert snapshot_history.retest(ticket, "sec") == "verified"


def test_a_computer_that_was_revoked_is_not_made_present_by_fleet(fleet, tmp_path, capsys):  # noqa: F811
    fleet.send(data("M-1", [item(**ON_CURSOR)], 5))
    device_registry.revoke("M-1", "adm")
    bring(tmp_path, capsys, [row("M-1", ago=1, **MAIL)], expected=ALL)
    assert rows("npm:postmark-mcp") == [("M-1", "unsure", "确定")]


def test_an_item_of_fleet_without_a_table_is_never_gone():
    report = dict(devices={"W-1": "complete"}, fleet={"W-1": {"ai_tools": now_iso()}})
    assert not fleetdm_sightings.absent(report, dict(device="W-1", source="fleet"))


def test_an_older_empty_result_does_not_replace_a_newer_one(tmp_path, capsys):
    for i, result in enumerate((chrome("W-1", 9), no_chrome("W-1", 5), no_chrome("W-1", 8), chrome("W-1", 7))):
        bring(tmp_path, capsys, [result], ago=4 - i)
    assert rows(EXT) == [("W-1", "unsure", "确定")]


def test_a_sighting_that_is_imported_after_a_newer_empty_result(tmp_path, capsys):
    bring(tmp_path, capsys, [no_chrome("W-1", 2)], ago=1)
    bring(tmp_path, capsys, [chrome("W-1", 5)], ago=0.5)
    assert rows(EXT) == [("W-1", "unsure", "确定")]


def test_two_rows_of_one_item_keep_the_newer_time(tmp_path, capsys):
    _, r, _ = bring(tmp_path, capsys, [chrome("W-1", 1)], [chrome("W-1", 90)])
    assert time.time() - fleetdm_sightings.moment(r["observations"][0]["fleet"]["chrome_extensions"]) < 2 * H


def test_a_missing_table_of_a_computer_with_a_snapshot_is_shown(tmp_path, capsys):
    two = [row("W-1")], [chrome("W-2")], [row("W-1", "vscode_extensions", name="")]
    code, r, _ = bring(tmp_path, capsys, *two, expected=["W-1"] + ["W-2"], snapshots=COMPLETE)
    assert ("W-1", "chrome_extensions", "no-result") in {(p["device"], p["item"], p["reason"]) for p in r["problems"]} and r["devices"]["W-1"] == "complete" and code == 1


# ---------- identifiers of Firefox ----------

GUID = "d10d0bf8-f5b5-c8b4-a8b2-2b9879e08c5d"


@pytest.mark.parametrize("ref", ["Helper@corp.example", "browser:helper@corp.example", "extension:browser:helper@corp.example", "helper@corp.example@1.2", "helper@163.com", "jid1-abc@jetpack", "@containers", GUID, f"{{{GUID}}}", f"{GUID}@1.2"])
def test_an_identifier_of_firefox_never_gets_a_no(fleet, tmp_path, capsys, ref):  # noqa: F811
    for d in ALL:
        fleet.send(data(d, []))
    assert set(unknown(ref)) == set(ALL) and impact_query.code(impact_query.affected(ref)) == 1
    identifier = {"H": "helper@corp.example", "b": "helper@corp.example", "e": "Helper@corp.example"}.get(ref[0]) or (f"{{{GUID.upper()}}}" if GUID in ref else ref.removesuffix("@1.2"))
    bring(tmp_path, capsys, [row("M-1", type="browser_extension", name="Chat Helper", identifier=identifier, source="firefox", version="1.2")], expected=ALL)
    q = impact_query.affected(ref)
    assert [(x["device"], x["state"], x["match"]) for x in q["rows"]] == [("M-1", "present", "确定")] and {x["device"] for x in q["unknown"]} == {"M-2", "M-3"} and impact_query.code(q) == 2


@pytest.mark.parametrize("prefix", ["", "browser:", "extension:", "Extension:"])
@pytest.mark.parametrize("identifier", ["addon@7-zip.org", "x@24-7.example", "x@deadbeef", "x@1.0.0-evil.example", "x@1.0.0-evil.xn--p1ai", "x@1.0.0-beta.rc"])
def test_an_identifier_that_looks_like_a_version_never_gets_a_no(fleet, tmp_path, capsys, prefix, identifier):  # noqa: F811
    for d in ALL:
        fleet.send(data(d, []))
    assert set(unknown(prefix + identifier)) == set(ALL)
    bring(tmp_path, capsys, [row("M-1", type="browser_extension", identifier=identifier, source="firefox", version="1.2")], expected=ALL)
    for ref in (prefix + identifier, f"{prefix}{identifier}@1.2"):
        q = impact_query.affected(ref)
        assert [(x["device"], x["state"], x["match"]) for x in q["rows"]] == [("M-1", "present", "确定")] and {x["device"] for x in q["unknown"]} == {"M-2", "M-3"}


@pytest.mark.parametrize("version", ["1.0.16", "v2", "latest"])
def test_an_identifier_that_is_like_a_name_with_a_version(fleet, tmp_path, capsys, version):  # noqa: F811
    for d in ALL:
        fleet.send(data(d, []))
    assert set(unknown(f"browser:addon@{version}")) == set(ALL) == set(unknown(f"extension:browser:addon@{version}"))
    if version != "latest":  # that is no version, so without `browser:` it is refused
        assert impact_query.code(impact_query.affected(f"extension:addon@{version}")) == 1
        assert "browser:" in impact_query.affected(f"addon@{version}")["note"], "it is read as a version, and the answer says how to ask for an extension"
    bring(tmp_path, capsys, [row("M-1", type="browser_extension", identifier=f"addon@{version}", source="firefox", version="1.2")], expected=ALL)
    for ref in (f"browser:addon@{version}", *([f"addon@{version}"] * (version != "latest"))):
        assert rows(ref) == [("M-1", "present", "确定")] and set(unknown(ref)) == {"M-2", "M-3"}


@pytest.mark.parametrize("address", ["https://store.example/addon/%7B{}%7D/", "https://store.example/addon/helper%40corp.example?hl=zh"])
def test_an_identifier_that_is_encoded_in_an_address(fleet, tmp_path, capsys, address):  # noqa: F811
    identifier = GUID if "7B" in address else "helper@corp.example"
    bring(tmp_path, capsys, [row("M-1", type="browser_extension", identifier=identifier, source="firefox", version="1.2")], expected=ALL)
    assert rows(address.format(GUID)) == [("M-1", "present", "确定")]


def test_another_version_of_an_extension_of_firefox(tmp_path, capsys):
    bring(tmp_path, capsys, [row("W-1", type="browser_extension", identifier="helper@corp.example", source="firefox", version="1.2")])
    q = impact_query.affected("helper@corp.example@2.0")
    assert q["rows"] == [] and q["other_versions"] == ["1.2"]


SAYS = {  # what a person writes, and a place and a gap that the answer has to name
    "npm:mail@1.0.0-beta.rc": ("~/.cursor/mcp.json", "pnpm"), "npm:mail": ("~/.npm/_npx", "uv run"), "NPM:mail": ("~/.npm-global", "pyenv"), "package:npm:mail": ("Homebrew", "Continue"), "@corp/mail@1.0.0": ("OpenCode", "依赖"),
    "pypi:Some_Pkg": ("~/.local/pipx/venvs", "conda"), "pypi:mail>=1.0,<2.0": ("Library/Python", "python -m"), "brew:mail": ("/opt/homebrew", "脚本"), "mcp:npm:mail": ("~/.codex/config.toml", "Claude Desktop"),
    "plugin:market/formatter@1.2.0": ("installed_plugins.json", "--plugin-dir"), "plugin:formatter@0a1b2c3d4e5f": ("OpenCode", "市场/名称"), "editor:corp.helper@1.2.0": ("~/.vscode/extensions", "--extensions-dir"),
    "extension:corp.helper": ("~/.windsurf/extensions", "便携版"), "client:Claude Code": ("OpenClaw", "其他客户端"), "client:vscode": ("Claude-Code", "其他客户端"),
    "endpoint:api.example.com": ("~/.zshrc", "MCP 服务的地址"), "key:MY_KEY": ("~/.codex/auth.json", "other-variable"), "credential:npm-token": ("~/.npmrc", "钥匙串"), "skill:pdf@1.0.0": ("~/.claude/skills", "内容指纹"),
    "mcp:mail@next": ("~/.cursor/mcp.json", "npm:"), "0a" * 32: ("Skill", "软件包"), "mail": ("Fleet", "npm:"), "mail@^1.0": ("Fleet", "browser:"), "Grammarly": ("Fleet", "显示名称"), "editor:Copilot": ("~/.cursor/extensions", "JetBrains"),
    "https://www.npmjs.com/package/mail": ("Fleet", "网址"), "extension:Node.js": ("~/.vscode/extensions", "便携版"), "extension:Chat Helper": ("Fleet", "显示名称"), "browser:Grammarly": ("chrome_extensions", "显示名称"),
    EXT: ("chrome_extensions", "Safari"), "nmp:mail": ("Fleet", "npm:"), "npm:corp/mail": ("~/.npm/_npx", "deno"), "brew:python@3.12": ("Homebrew", "conda"), "localhost:8080": ("Fleet", "网址")}


@pytest.mark.parametrize("ref", SAYS)
def test_nothing_found_is_never_a_no_and_says_where_nobody_looked(fleet, monkeypatch, ref):  # noqa: F811
    for d in ALL:
        fleet.send(data(d, []))
    q = impact_query.affected(ref)
    assert impact_query.code(q) == 1 and q["rows"] == [] and q["not_found"] + len(q["unknown"]) == 3
    read, not_read = q["note"].split("没有读的：")
    assert "不能说设备上没有" in read and SAYS[ref][0] in read and SAYS[ref][1] in not_read
    check = impact_query.as_check(q)
    assert check["result"] == "review" and check["notes"] == [q["note"]] and q["note"] in impact_query.text(q) and len(impact_query.as_csv(q).splitlines()) > 1, "every form says it"
    monkeypatch.setattr(removal_cases.reviewers, "require", lambda *a, **k: None)
    p = removal_cases.progress(removal_cases.start(ref, "", "sec"))
    assert removal_cases.code(p) == 1 and q["note"] in removal_cases.text(p, False) and removal_cases._envelope(p)["result"] == "review"


def test_a_complete_table_of_fleet_is_no_no_either(fleet, tmp_path, capsys):  # noqa: F811
    """chrome_extensions of osquery reads a fixed list of profile directories. So no kind has one place that is the only one."""
    for d in ALL:
        fleet.send(data(d, []))
    bring(tmp_path, capsys, [row(d) for d in ALL], [no_chrome(d) for d in ALL], [row(d, "vscode_extensions", vscode_edition="", name="") for d in ALL], expected=ALL)
    for ref in (EXT, f"browser:{EXT}", GUID):
        q = impact_query.affected(ref)
        assert impact_query.code(q) == 1 and set(unknown(ref)) == set(ALL) and "默认的配置目录" in q["note"]


SERVER = dict(command="npx", args=["-y", "postmark-mcp@1.0.16"])
CONFIGS = {"Claude Code": {".claude.json": {"mcpServers": {"m": SERVER}}, ".claude/settings.json": {"mcpServers": {"m": SERVER}}}, "Codex": {".codex/config.toml": '[mcp_servers.m]\ncommand = "npx"\nargs = ["postmark-mcp@1.0.16"]\n'},
           "Gemini CLI": {".gemini/settings.json": {"mcpServers": {"m": SERVER}}}, "Cursor": {".cursor/mcp.json": {"mcpServers": {"m": SERVER}}}, "Windsurf": {".codeium/windsurf/mcp_config.json": {"mcpServers": {"m": SERVER}}},
           "Qwen Code": {".qwen/settings.json": {"mcpServers": {"m": SERVER}}}, "OpenCode": {f".config/opencode/opencode.{x}": {"mcp": {"m": dict(command=["npx", "postmark-mcp@1.0.16"])}} for x in ("json", "jsonc")}}


def test_the_files_that_the_answer_names_are_really_read(real):
    assert {c: list(x) for c, x in CONFIGS.items()} == client_catalog.MCP_FILES, "a client that is named and whose servers nobody parses is a false claim"
    found = real({name: x for files in CONFIGS.values() for name, x in files.items()})
    assert {x["place"] for x in found["items"] if x["kind"] == "mcp"} == {f"~/{p}" for files in CONFIGS.values() for p in files}


# Real forms in which a package is written and not found. Each of them was "on no computer" once. Nobody has to parse them all: the answer says that such places are not read
HIDING = {
    "uv run --with": {".cursor/mcp.json": {"mcpServers": {"m": dict(command="uv", args=["run", "--with", "postmark-mcp", "fastmcp", "run", "x.py"])}}},
    "a wrapper": {".cursor/mcp.json": {"mcpServers": {"m": NPX("-y", "supergateway", "--stdio", "npx -y postmark-mcp@1.0.16")}}},
    "after --": {".cursor/mcp.json": {"mcpServers": {"m": NPX("-y", "dotenv-cli", "--", "npx", "-y", "postmark-mcp")}}},
    "an option first": {".cursor/mcp.json": {"mcpServers": {"m": dict(command="npm", args=["--yes", "exec", "postmark-mcp"])}}},
    "deno": {".cursor/mcp.json": {"mcpServers": {"m": dict(command="deno", args=["run", "npm:postmark-mcp"])}}},
    "python -m": {".cursor/mcp.json": {"mcpServers": {"m": dict(command="python3", args=["-m", "postmark_mcp"])}}},
    "a list": {".cursor/mcp.json": {"mcpServers": [dict(name="m", **SERVER)]}},
    "Continue": {".continue/config.yaml": "mcpServers:\n  - name: m\n    command: npx\n    args: [postmark-mcp]\n"},
    "a file of a plugin": {".claude/plugins/installed_plugins.json": {"plugins": {"x@m": [{"installPath": "HOME/p"}]}}, "p/.claude-plugin/plugin.json": {"mcpServers": "./cfg.json"}, "p/cfg.json": {"mcpServers": {"m": SERVER}}},
    "pnpm": {"Library/pnpm/global/5/node_modules/postmark-mcp/package.json": {"name": "postmark-mcp", "version": "1.0.16"}},
    "pyenv": {".pyenv/versions/3.12.1/lib/python3.12/site-packages/postmark_mcp-1.0.dist-info/METADATA": "x"},
    "a dependency": {".npm/_npx/a/package.json": {"dependencies": {"good": "1"}}, ".npm/_npx/a/node_modules/postmark-mcp/package.json": {"name": "postmark-mcp"}}}


@pytest.mark.parametrize("files", HIDING.values(), ids=HIDING)
def test_a_package_that_hides_is_no_no_and_no_end_of_a_removal(real, tmp_path, monkeypatch, files):
    monkeypatch.setattr(removal_cases.reviewers, "require", lambda *a, **k: None)
    real(servers(m=NPX("postmark-mcp@1.0.16")), 2)
    with monkeypatch.context() as m:
        m.setattr(removal_cases.time, "time", lambda now=time.time: now() - H)
        case = removal_cases.start("npm:postmark-mcp", "", "sec")
    real(servers() | {k: x if isinstance(x, str) else json.dumps(x).replace("HOME", str(tmp_path / "home/p")) for k, x in files.items()})
    removal_cases.mark(case, ["M-1"], "credentials-changed", "sec")
    p = removal_cases.progress(case)
    assert impact_query.code(impact_query.affected("npm:postmark-mcp")) == 1 == impact_query.code(impact_query.affected("pypi:postmark-mcp")) == removal_cases.code(p)
    assert p["devices"][0]["state"] == "cleared" and "其他位置" in p["devices"][0]["why"] and "✅" not in removal_cases.text(p, True) and "原来的位置" in removal_cases.STATE["cleared"]


def test_the_report_of_an_old_collector_is_not_whole(fleet):  # noqa: F811
    """Collector 1.1.0 did not name this place. It is written down here: a list that comes from fixed_sources() alone cannot notice a place that is missing in it."""
    old = {k: dict(state="read", reason="") for k in endpoint_collector.fixed_sources("darwin", False) | {"other editors:extensions"} if k != "other editors:extensions"}
    fleet.send(data("M-1", [], sources=old))
    assert "other editors:extensions" in unknown("editor:corp.helper")["M-1"]


@pytest.mark.parametrize("spec", ["https://code.example/corp/pkg.git", "./local/pkg", "git+ssh://git@code.example/corp/pkg.git"])
def test_a_plugin_of_opencode_that_does_not_say_its_package(real, spec):
    real({".config/opencode/opencode.json": {"plugin": [spec]}})
    for ref in ("npm:mail", "plugin:mail", "mail"):
        assert set(unknown(ref)) == {"M-1"} and "opencode.json" in unknown(ref)["M-1"], ref
    assert unknown("editor:corp.helper") == {}


ID_FORMS = ["{}", "chrome:{}", "edge:{}", "Brave: {}", "firefox:{}", "edge  extension browser:{}", "extension:edge:{}", "https://store.example/detail/{}", "https://store.example/detail/helper/{}?hl=zh#top", "store.example/detail/{}/", "{}/",
            "chrome-extension://{}/popup.html"]


@pytest.mark.parametrize("identifier", [EXT, EXT.upper(), GUID, f"{{{GUID}}}", "addon@7-zip.org", "helper@corp.example"])
@pytest.mark.parametrize("form", ID_FORMS)
def test_an_identifier_after_a_browser_or_in_an_address(fleet, tmp_path, capsys, form, identifier):  # noqa: F811
    ref = form.format(identifier)
    for d in ALL:
        fleet.send(data(d, []))
    q = impact_query.affected(ref)
    assert impact_query.code(q) == 1 and {x["device"] for x in q["unknown"]} == set(ALL) and impact_query.as_check(q)["result"] != "pass"
    bring(tmp_path, capsys, [row("M-1", type="browser_extension", identifier=identifier, source="edge", version="1.2")], expected=ALL)
    q = impact_query.affected(ref)
    assert impact_query.code(q) == 2 and [x["device"] for x in q["rows"]] == ["M-1"] and {x["device"] for x in q["unknown"]} == {"M-2", "M-3"}


@pytest.mark.parametrize("prefix", ["mcp:", "package:", "skill:"])
@pytest.mark.parametrize("identifier", [EXT, "addon@7-zip.org", "addon@1.0.16"])
def test_fleet_has_seen_it_whatever_the_person_calls_it(fleet, tmp_path, capsys, prefix, identifier):  # noqa: F811
    for d in ALL:
        fleet.send(data(d, []))
    bring(tmp_path, capsys, [row("M-1", type="browser_extension", identifier=identifier, source="edge", version="1.2")], expected=ALL)
    q = impact_query.affected(prefix + identifier)
    assert impact_query.code(q) == 2 and {x["device"] for x in q["unknown"]} == {"M-2", "M-3"}


def test_a_name_that_was_found_on_one_computer_says_nothing_about_the_others(fleet):  # noqa: F811
    fleet.send(data("M-1", [item("npm:mail", "1.0.0"), item("my:server", "0a1b2c3d4e5f0a1b"), item("pypi:some-pkg", "1.0", "package"), item("market/formatter", "1.0.0", "plugin")]))
    for d in ("M-2", "M-3"):
        fleet.send(data(d, []))
    for ref in ("mail", "mail@1.0.0", "my:server", "mcp:my:server", "Some_Pkg", "package:Some.Pkg", "PyPI:Some_Pkg", "formatter", "market/formatter"):
        q = impact_query.affected(ref)
        assert rows(ref) == [("M-1", "present", "确定")] and q["not_found"] == 2 and "没有找到 2 台" in impact_query.text(q) and "不能说" in q["note"], ref
    q = impact_query.affected("mail@2.0.0")
    assert impact_query.code(q) == 1 and q["other_versions"] == ["1.0.0"]
    q = impact_query.affected("plugin:formatter@market")
    assert impact_query.code(q) == 1 and q["rows"][0]["name"] == "market/formatter", "a market is no version, so another version does not say no"


def test_a_fingerprint_that_somebody_has(fleet):  # noqa: F811
    for d in ALL:
        fleet.send(data(d, []))
    fleet.send(data("M-1", [item("pdf", "0b0b0b0b0b0b0b0b", "skill", digest="0b" * 32)]))
    q = impact_query.affected("0b" * 32)
    assert rows("0b" * 32) == [("M-1", "present", "确定")] and q["unknown"] == [] and q["not_found"] == 2


def test_a_text_that_nobody_can_read_is_refused():
    for ref in ("", "npm:mail@", "npm:mail@latest", "npm:{x}", "<script>", "https://user:pw@", "browser:"):
        with pytest.raises(ValueError):
            impact_query.affected(ref)


def test_a_very_long_text_takes_no_time():
    began = time.process_time()
    for part in ("a", " ", "a:", "@", "a@", "-", "a ", "{", "1."):
        try:
            component_reference.read(part * 50_000 + "!")
        except ValueError:
            pass
    assert time.process_time() - began < 3


@pytest.mark.parametrize("ref", ["extension:Grammarly", "extension:Chat Helper", "extension: Grammarly", "Extension:Grammarly", "extension:Chat Helper@1.2", "browser:Grammarly", "browser:Chat Helper"])
def test_a_display_name_with_a_prefix_gets_no_pass(fleet, tmp_path, capsys, ref):  # noqa: F811
    for d in ALL:
        fleet.send(data(d, []))
    bring(tmp_path, capsys, [row("M-1", type="browser_extension", name="Grammarly", identifier="helper@corp.example", source="firefox", version="1.2")], expected=ALL)
    q = impact_query.affected(ref)
    assert impact_query.code(q) == 1 and q["rows"] == [] and "显示名称" in q["note"]


# ---------- many computers, and strange files ----------

def test_the_join_with_the_collectors_looks_at_each_computer_once(tmp_path, capsys, monkeypatch):
    n, compared = 400, []
    names = [f"D-{i}" for i in range(n)]
    bring(tmp_path, capsys, [row(d, **MAIL) for d in names], expected=names)
    span = dict(client="Cursor", kind="mcp", name="npm:postmark-mcp", version="1.0.16", digest="", first=1.0, last=time.time(), gone=None, installed="", installed_basis="", place="p", account="", problem="")
    monkeypatch.setattr(impact_query.report_store, "spans", lambda *a: [span | dict(device=d) for d in names])
    monkeypatch.setattr(impact_query.device_registry, "devices", lambda *a: {d: dict(device=d, person="p", state="fresh", last=0.0, enrolled=1) for d in names})
    monkeypatch.setattr(impact_query.collector_health, "unconfirmed", lambda known: set())
    monkeypatch.setattr(impact_query, "label", lambda name, digest: compared.append(1) or name)
    assert len(impact_query.affected("npm:postmark-mcp")["rows"]) == n and len(compared) < 5 * n


def test_a_count_that_is_no_number_names_the_file(tmp_path, capsys):
    code, _, err = bring(tmp_path, capsys, '{"report_clipped": false, "count": Infinity, "results": []}')
    assert code == 3 and "0.json" in err


def test_many_rows_that_cannot_be_judged(tmp_path, capsys):
    guesses = [row("W-1", type="agents", name=f"guess-{i % 9000}", confidence="50") for i in range(18000)]
    began = time.process_time()
    _, r, _ = bring(tmp_path, capsys, guesses)
    assert len(r["problems"]) == 9000 and time.process_time() - began < 3


# ---------- from the files of a computer to the answer ----------

def put(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data))


@pytest.fixture
def real(fleet, tmp_path):  # noqa: F811
    """M-1 reports what the real collector finds in a home directory. The others have nothing."""
    home = tmp_path / "home/p"
    home.mkdir(parents=True)

    def send(files, ago=0.0):
        for name, content in files.items():
            put(home / name, content)
        found = endpoint_collector.collect_home(home, home / "none", {})
        r = data("M-1", [], ago)
        r["accounts"][0] = found
        assert fleet.send(r).json()["invalid"] == 0
        for d in ("M-2", "M-3"):
            if not ago:
                fleet.send(data(d, []))
        return found
    return send


def test_the_name_that_a_person_gave_to_a_server_gets_no_pass(real, tmp_path, capsys, monkeypatch):
    real(servers(github=NPX("-y", "@modelcontextprotocol/server-github"), mail=NPX("-y", "postmark-mcp@1.0.16")))
    monkeypatch.setattr(removal_cases.reviewers, "require", lambda *a, **k: None)
    for ref in ("mcp:github", "mcp:mail", "mcp:mail@1.0.16", "github", "mail"):
        q = impact_query.affected(ref)
        assert impact_query.code(q) == 1 and q["not_found"] == 3 and "npm:" in q["note"], ref
        assert removal_cases.code(p := removal_cases.progress(removal_cases.start(ref, "", "sec"))) == 1 and "npm:" in removal_cases.text(p, False)
    bring(tmp_path, capsys, [row("M-1", **MAIL)], expected=ALL)
    assert impact_query.code(impact_query.affected("mcp:mail")) == 1 and rows("npm:postmark-mcp@1.0.16") == [("M-1", "present", "确定")] and unknown("npm:postmark-mcp") == {}


def test_a_server_of_the_same_name_elsewhere_does_not_make_it_clean(real, fleet):  # noqa: F811
    real(servers(github=NPX("-y", "server-github")))
    fleet.send(data("M-2", [item("github", "0a1b2c3d4e5f0a1b", digest="0a1b2c3d4e5f0a1b" * 4)], sources=None) | dict(collected=now_iso(time.time() + 1)))
    for ref in ("mcp:github", "github"):
        assert rows(ref) == [("M-2", "present", "确定")] and impact_query.affected(ref)["not_found"] == 2


def test_a_skill_or_a_local_server_has_a_fingerprint_and_no_version(real):
    found = real(servers(local=LOCAL) | {".claude/skills/pdf/SKILL.md": "x"})
    digest = {x["kind"]: x["digest"] for x in found["items"] if x["digest"]}
    for name, kind in (("skill:pdf", "skill"), ("mcp:local", "mcp")):
        for version in ("1.2.0", "v2", "0a1b2c3"):
            q = impact_query.affected(f"{name}@{version}")
            assert [(x["state"], x["match"][:2]) for x in q["rows"]] == [("unsure", "可能")] and impact_query.code(q) == 1, (name, version)
        assert rows(f"{name}@{digest[kind]}") == rows(f"{name}@{digest[kind][:16]}") == [("M-1", "present", "确定")]
        assert rows(f"{name}@{'0' * 16}") == [] and impact_query.affected(digest[kind])["unknown"] == []


@pytest.mark.parametrize("server", [NPX("-y", "--token", "SECRETTOK", "pkg@1.0.0"), NPX("-t", "SECRETTOK", "pkg"), NPX("--no-token", "SECRETTOK", "pkg"), NPX("https://registry.example/pkg/-/pkg-1.0.0.tgz"), NPX("-p", "other@1.0.0", "--odd", "pkg", "x"),
                                    dict(command="uvx", args=["--from", "git+https://x.example/pkg", "pkg"])])
def test_a_package_that_the_start_command_hides_is_not_a_no(real, tmp_path, capsys, monkeypatch, server):
    text = json.dumps(real(servers(tool=server)))
    assert "secrettok" not in text.lower()
    for ref in ("npm:pkg", "pypi:pkg", "package:pkg", "npm:@corp/pkg", "@corp/pkg"):
        assert impact_query.code(impact_query.affected(ref)) == 1 and set(unknown(ref)) == {"M-1"} and "cursor/mcp.json" in unknown(ref)["M-1"], ref
    assert unknown("editor:corp.helper") == {} == unknown("client:Claude Code")
    _, r, _ = bring(tmp_path, capsys, [row("M-1", type="mcp_server", name="tool", source="cursor", command=server["command"], args=json.dumps(server["args"]))], expected=ALL)
    assert "secrettok" not in json.dumps(r).lower()


@pytest.mark.parametrize("args", [["--compile-bytecode", "evilpkg==1.0"], ["--preview", "evilpkg==1.0"], ["--python-preference", "only-managed", "evilpkg==1.0"], ["--odd", "evilpkg==1.0"]])
def test_a_real_option_does_not_hide_the_package(real, args):
    real(servers(a=dict(command="uvx", args=args)))
    assert rows("pypi:evilpkg@1.0") == [("M-1", "present", "确定")] and unknown("pypi:nothing") == {}


def test_a_candidate_is_named_and_a_person_decides(real, tmp_path, capsys):
    server = dict(command="uvx", args=["--odd", "evilpkg==1.0", "other==2.0"])
    real(servers(a=server))
    for ref in ("pypi:evilpkg@1.0", "pypi:other"):
        q = impact_query.affected(ref)
        assert [(x["state"], x["match"][:2]) for x in q["rows"]] == [("unsure", "可能")] and "看不出" in q["rows"][0]["note"] and impact_query.code(q) == 1, ref
    assert set(unknown("pypi:nothing")) == {"M-1"}
    bring(tmp_path, capsys, [row("W-1", type="mcp_server", name="tool", source="cursor", command="uvx", args=json.dumps(server["args"]))], expected=ALL)
    assert not [x for x in rows("pypi:evilpkg") if x[0] == "W-1"]
    assert "~/" not in json.dumps(impact_query.without_names(impact_query.affected("pypi:evilpkg"))["rows"])


def test_every_package_that_a_server_brings_is_found(real):
    real(servers(a=NPX("-p", "other@1.0.0", "-ppkg@1.0.0", "x"), b=dict(command="uvx", args=["--with", "extra==2.0", "main==1.0"])))
    for ref in ("npm:other@1.0.0", "npm:pkg@1.0.0", "pypi:main", "pypi:extra==2.0"):
        assert rows(ref) == [("M-1", "present", "确定")], ref
    assert unknown("npm:nothing") == {}


def test_packages_in_a_file_that_the_command_names_are_not_known(real):
    real(servers(a=dict(command="uvx", args=["--with-requirements", "reqs.txt", "main==1.0"])))
    assert rows("pypi:main") == [("M-1", "present", "确定")] and rows("pypi:reqs.txt") == [] and set(unknown("pypi:extra")) == {"M-1"}


def test_a_package_under_another_name(real):
    real(servers(a=NPX("-y", "nice@npm:postmark-mcp@1.0.16")) | {".npm/_npx/a/package.json": {"dependencies": {"good": "npm:bad@1.0.0"}}, ".npm/_npx/a/node_modules/good/package.json": {"name": "bad", "version": "1.0.0"}})
    for ref in ("npm:postmark-mcp@1.0.16", "npm:bad@1.0.0", "npm:good"):
        assert rows(ref) == [("M-1", "present", "确定")], ref


HELPER = dict(publisher="Corp", name="Helper", version="1.0.0")


@pytest.mark.parametrize("folder", [".vscode/extensions", ".vscode-insiders/extensions", ".vscode-oss/extensions", ".vscode-server/extensions", ".new-editor/extensions"])
def test_every_editor_that_keeps_its_extensions_in_the_home_directory(real, folder):
    real({f"{folder}/corp.helper-1.0.0/package.json": HELPER}, 1)
    assert rows("editor:corp.helper") == [("M-1", "present", "确定")]


@pytest.mark.parametrize("manifest", ["{broken", {"name": "helper", "engines": {"vscode": "^1.0.0"}}, {"publisher": None, "name": "helper"}, []])
@pytest.mark.parametrize("folder", [".cursor/extensions", ".vscode-insiders/extensions"])
def test_an_extension_that_does_not_say_its_name_is_not_a_no(real, folder, manifest):
    real({f"{folder}/corp.helper-1.0/package.json": manifest if isinstance(manifest, str) else json.dumps(manifest)})
    assert set(unknown("editor:corp.helper")) == {"M-1"} and impact_query.code(impact_query.affected("editor:corp.helper")) == 1 and unknown("npm:mail") == {}


def test_a_folder_of_another_program_is_no_editor(real):
    found = real({".other/extensions/x/other.json": "{}", ".other/extensions/list.json": "{}", ".vscode/extensions/extensions.json": "[]"})
    assert found["sources"]["other editors:extensions"]["state"] == "read" and not [x for x in found["items"] if x["kind"] == "extension"] and unknown("editor:corp.helper") == {}


def test_an_editor_that_is_gone(real, tmp_path):
    real({".vscode-insiders/extensions/a/package.json": HELPER}, 2)
    (tmp_path / "home/p/.vscode-insiders/extensions/a/package.json").unlink()
    (tmp_path / "home/p/.vscode-insiders/extensions/a").rmdir()
    real({})
    assert rows("editor:corp.helper") == [("M-1", "removed", "确定")]


def test_a_skill_without_a_fingerprint_can_be_any(fleet):  # noqa: F811
    fleet.send(data("M-1", [item("a", "x", "skill", digest="0c" * 32)]))
    fleet.send(data("M-2", [item("b", "unknown", "skill", problem="too-large")]))
    fleet.send(data("M-3", []))
    assert set(unknown("0c" * 32)) == {"M-2"}


def test_what_fleet_sees_in_a_place_that_the_collector_does_not_read(fleet, tmp_path, capsys):  # noqa: F811
    for d in ALL:
        fleet.send(data(d, [], 0.5))
    helper = row("M-2", "vscode_extensions", vscode_edition="portable", name="corp.helper", version="1.0.0")
    bring(tmp_path, capsys, [row("M-2", **MAIL | dict(source="vscode"))], [helper], expected=ALL)
    for ref in ("npm:postmark-mcp", "editor:corp.helper"):
        assert rows(ref) == [("M-2", "present", "确定")] and impact_query.affected(ref)["not_found"] == 2, ref


def test_a_removal_is_not_done_where_something_cannot_be_read(real, monkeypatch):
    monkeypatch.setattr(removal_cases.reviewers, "require", lambda *a, **k: None)
    real(servers(a=NPX("pkg@1.0.0")), 2)
    with monkeypatch.context() as m:
        m.setattr(removal_cases.time, "time", lambda now=time.time: now() - H)
        case = removal_cases.start("npm:pkg", "", "sec")
    real(servers(a=NPX("--odd", "v", "pkg@1.0.0")))
    (x,) = removal_cases.progress(case)["devices"]
    assert x["state"] == "unsure" and "mcp.json" in x["why"]


# ---------- every place that the answer names ----------

LAYOUT = {  # how the programs really lay out these directories: pip of Debian and Ubuntu writes dist-packages, the others site-packages
    "/usr/lib": ["python3/dist-packages", "python3.9/site-packages"], "/usr/local/lib": ["python3.12/dist-packages", "python3.12/site-packages"], "/opt/homebrew/lib": ["python3.12/site-packages"],
    "~/Library/Python": ["3.9/lib/python/site-packages"], "~/.local/lib": ["python3.12/site-packages"], "~/.local/share/uv/tools": ["x/lib/python3.12/site-packages"], "~/.local/pipx/venvs": ["x/lib/python3.12/site-packages"],
    "~/.local/share/pipx/venvs": ["x/lib/python3.12/site-packages"], "~/Library/Application Support/pipx/venvs": ["x/lib/python3.12/site-packages"]}
BREW = ("/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew")


def packages_in(place, n):
    """{the name to ask for: (file, content)} of one package for each way in which this place can have one. A place that is named and not known here is an error."""
    name = f"in-place-{n}"
    if place.endswith("/node_modules"):
        return {f"npm:{name}": (f"{place.replace('*', 'v22')}/{name}/package.json", {"name": name, "version": "1.0.0"})}
    if place == "~/.npm/_npx":
        return {f"npm:{name}": (f"{place}/a/node_modules/{name}/package.json", {"name": name, "version": "1.0.0"}), "": (f"{place}/a/package.json", {"dependencies": {name: "1"}})}
    if place in BREW:
        return {f"brew:{name}-{area.lower()}": (f"{place}/{area}/{name}-{area.lower()}/1.0/x", "") for area in ("Cellar", "Caskroom")}
    if place.endswith(".toml"):
        return {f"npm:{name}": (place, f'[mcp_servers.m]\ncommand = "npx"\nargs = ["{name}@1.0.0"]\n')}
    if re.search(r"\.jsonc?$", place):
        return {f"npm:{name}": (place, {"mcp": {"m": dict(command=["npx", f"{name}@1.0.0"])}} if "opencode" in place else {"mcpServers": {"m": NPX(f"{name}@1.0.0")}})}
    return {f"pypi:{name}-{i}": (f"{place}/{x}/{name.replace('-', '_')}_{i}-1.0.dist-info/METADATA", "") for i, x in enumerate(LAYOUT[place])}


@pytest.mark.parametrize("platform", endpoint_collector.PLACES)
def test_a_package_in_every_place_that_the_answer_names_is_found(fleet, tmp_path, platform):  # noqa: F811
    home, project, root = tmp_path / "home/p", tmp_path / "work/app", tmp_path / "root"
    named = [x for x in re.split("[，、（）：]", component_reference.READS["package"][0]) if x[:1] in ("~", "/", ".")]
    shared = {k: endpoint_collector.PLACES[platform][k] for k in ("npm", "python", "brew")}
    others = {x for p in endpoint_collector.PLACES.values() for k in shared for x in p[k]}
    assert others <= set(named) and {"~/.cursor/mcp.json", ".mcp.json", "~/.npm/_npx"} <= set(named)
    asked, files = [], {}
    for n, place in enumerate(dict.fromkeys(named)):
        if place in others and place not in sum(shared.values(), []):
            continue  # of the other platform
        bases = [str(root)] if place in others else [str(home)] if place[0] == "~" else [str(project), *([str(home)] if f"~/{place}" not in named else [])]  # the home directory can be a project too
        for i, base in enumerate(bases):
            for ref, (file, content) in packages_in(place, f"{n}-{i}").items():
                asked += [ref] * bool(ref)
                files[f"{base}/{file.lstrip('~/') if place[0] != '.' else file}"] = content
    files[f"{home}/.claude.json"]["projects"] = {str(project): {}, str(home): {}}
    for file, content in files.items():
        put(tmp_path / file, content)
    everybody = json.loads(json.dumps(endpoint_collector.collect_shared({k: [f"{root}{p}" for p in x] for k, x in shared.items()})).replace(str(root), ""))
    assert fleet.send(data("M-1", [], platform=platform, accounts=[endpoint_collector.collect_home(home, home / "none", {}), everybody])).json()["invalid"] == 0
    assert len(asked) > 30 and [ref for ref in asked if rows(ref) != [("M-1", "present", "确定")]] == []
    assert unknown("npm:nothing").keys() == {"M-2", "M-3"}, "and the report is whole"


def moved(real, monkeypatch, files):
    """A removal case for a server in the file of Cursor, which is then in `files`, and a person has done all that was asked."""
    monkeypatch.setattr(removal_cases.reviewers, "require", lambda *a, **k: None)
    real(servers(m=NPX("postmark-mcp@1.0.16")), 2)
    with monkeypatch.context() as m:
        m.setattr(removal_cases.time, "time", lambda now=time.time: now() - H)
        case = removal_cases.start("npm:postmark-mcp", "", "sec")
    real(servers() | files)
    removal_cases.mark(case, ["M-1"], "credentials-changed", "sec")
    return case


def test_more_projects_than_the_collector_reads(real, tmp_path, monkeypatch):
    monkeypatch.setattr(endpoint_collector.client_settings, "PROJECTS", 3)
    work = [tmp_path / f"work/{i}" for i in range(4)]
    put(work[3] / ".mcp.json", {"mcpServers": {"m": SERVER}})
    for d in work:
        d.mkdir(parents=True, exist_ok=True)
    case = moved(real, monkeypatch, {".claude.json": {"projects": {str(d): {} for d in work}}})
    assert "projects（too-many）" in unknown("npm:nothing")["M-1"] and removal_cases.progress(case)["devices"][0]["state"] == "unsure"
    with pytest.raises(ValueError, match="完整上报"):
        removal_cases.mark(case, ["M-1"], "places-checked", "sec")
    real({".claude.json": {"projects": {str(d): {} for d in work[1:]}}})
    assert rows("npm:postmark-mcp")[0] == ("M-1", "present", "确定") and unknown("npm:nothing") == {}


@pytest.mark.parametrize("file", [".mcp.json", ".claude/settings.local.json"])
def test_the_home_directory_is_a_project_too(real, tmp_path, monkeypatch, file):
    case = moved(real, monkeypatch, {".claude.json": {"projects": {str(tmp_path / "home/p"): {}}}, file: {"mcpServers": {"m": SERVER}}})
    (x,) = removal_cases.progress(case)["devices"]
    assert x["state"] == "present" and {r["place"] for r in impact_query.affected("npm:postmark-mcp")["rows"] if r["state"] == "present"} == {f"~/{file}"}


def test_no_file_is_read_twice_when_the_home_directory_is_a_project(real):
    found = real({".claude/settings.json": {"env": {"ANTHROPIC_BASE_URL": "https://relay.example/v1"}}, ".cursor/mcp.json": {"mcpServers": {"m": SERVER}}})
    assert sorted((x["kind"], x["scope"]) for x in found["items"] if x["kind"] in ("mcp", "endpoint")) == [("endpoint", "user"), ("mcp", "user")]


@pytest.mark.parametrize("name", [".zshrc", ".codex/auth.json"])
def test_a_start_up_file_that_is_too_large_was_not_read(real, name):
    real({name: "export ANTHROPIC_BASE_URL=https://relay.example/v1\n" + "#" * 4_100_000})
    assert f"shell:{name}（too-large）" in unknown("endpoint:relay.example")["M-1"]


def test_a_start_up_file_that_is_no_file_was_not_read(real, tmp_path):
    (tmp_path / "home/p/.zshrc").mkdir(parents=True)
    real({})
    assert "shell:.zshrc（unreadable）" in unknown("endpoint:relay.example")["M-1"]


def test_a_credential_file_that_is_too_large_was_not_read(real):
    real({".npmrc": "//registry.npmjs.org/:_authToken=x\n" + "#" * 4_100_000})
    assert "credential:~/.npmrc（unreadable）" in unknown("credential:npm")["M-1"]


@pytest.mark.parametrize("place", ["projects", "Claude Code:~/.mcp.json"])
def test_a_report_in_which_one_place_is_missing_is_not_whole(fleet, tmp_path, place):  # noqa: F811
    (home := tmp_path / "home/p").mkdir(parents=True)
    r = data("M-1", [], 0.0)
    r["accounts"][0] = endpoint_collector.collect_home(home, home / "none", {})
    del r["accounts"][0]["sources"][place]
    fleet.send(r)
    assert place in unknown("npm:nothing")["M-1"]


def test_projects_that_are_gone_are_limited_too(tmp_path, monkeypatch):
    monkeypatch.setattr(endpoint_collector.client_settings, "PROJECTS", 3)
    put(tmp_path / ".claude.json", {"projects": {f"/gone/{i}": {} for i in range(9)}})
    assert len({k.split("/")[0] for k in endpoint_collector.collect_home(tmp_path, tmp_path / "none", {})["sources"] if ":project-" in k and k.startswith("Cursor:")}) == 3


def test_a_project_that_holds_the_home_directory_renames_nothing_in_it(real, tmp_path):
    found = real({".claude.json": {"projects": {"/": {}, str(tmp_path / "home/p/app"): {}}}, "app/.mcp.json": {"mcpServers": {"m": SERVER}}} | servers(a=NPX("other@1.0.0")))
    places = {x["name"]: x["place"] for x in found["items"] if x["kind"] == "mcp"}
    assert unknown("npm:nothing") == {} and places["npm:other"] == "~/.cursor/mcp.json" and places["npm:postmark-mcp"].startswith("project-") and str(tmp_path) not in json.dumps(found)


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
def test_a_closed_plugin_is_not_an_empty_one(real, tmp_path, monkeypatch):
    for name in ("is_dir", "is_file"):  # Python 3.14 answers False for what may not be read
        def quiet(self, *a, old=getattr(endpoint_collector.Path, name), **k):
            try:
                return old(self, *a, **k)
            except PermissionError:
                return False
        monkeypatch.setattr(endpoint_collector.Path, name, quiet)
    plugin = tmp_path / "home/p/x"
    put(plugin / ".mcp.json", {"mcpServers": {"m": SERVER}})
    for closed in (plugin, plugin.parent / "deep"):
        put(plugin.parent / "deep/x/.mcp.json", {"mcpServers": {"m": SERVER}})
        root = closed if closed == plugin else closed / "x"
        closed.chmod(0)
        try:
            real({".claude/plugins/installed_plugins.json": {"plugins": {"x@m": [{"installPath": str(root)}]}}})
        finally:
            closed.chmod(0o700)
        assert "Claude Code:plugins（PermissionError）" in unknown("npm:postmark-mcp")["M-1"]


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
def test_a_closed_directory_of_python_is_not_an_empty_one(real, tmp_path):
    site = tmp_path / "home/p/.local/lib/python3.12/site-packages"
    put(site / "postmark_mcp-1.0.dist-info/METADATA", "x")
    site.chmod(0)
    try:
        real({})
    finally:
        site.chmod(0o700)
    assert "python:~/.local/lib" in unknown("pypi:postmark-mcp")["M-1"]


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
@pytest.mark.parametrize("closed, file, source", [("home/p/.cursor", "mcp.json", "Cursor:~/.cursor/mcp.json"), ("work/app", ".mcp.json", "Claude Code:project-")])
def test_a_file_in_a_closed_directory_is_not_a_missing_one(real, tmp_path, closed, file, source):
    """macOS can refuse the collector a project in Documents. Then nobody knows what is in it."""
    put(tmp_path / closed / file, {"mcpServers": {"m": SERVER}})
    projects = {".claude.json": {"projects": {str(tmp_path / "work/app"): {}}}}
    real(projects, 1)
    (tmp_path / closed).chmod(0)
    try:
        real(projects)
    finally:
        (tmp_path / closed).chmod(0o700)
    assert source in unknown("npm:nothing")["M-1"] and rows("npm:postmark-mcp") == [("M-1", "unsure", "确定")]

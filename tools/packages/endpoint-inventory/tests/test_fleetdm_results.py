"""Exported results of Fleet (fleetdm.com). The files are made up after the public API reference; no real Fleet was used."""
import json
import time

import pytest

from endpoint_inventory import device_registry, impact_query, investigation_view, removal_cases, risk_trends, snapshot_history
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
    assert impact_query.code(impact_query.affected("npm:nothing")) == 0, "every collector has answered. That Fleet is there too makes nothing less known"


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

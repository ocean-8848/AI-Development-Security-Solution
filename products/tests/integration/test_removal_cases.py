"""From a notice to the last clean computer: who has it, telling them, and what closes a computer. Only a complete new report does."""
import json
import time

import pytest
import yaml

from endpoint_inventory import collector_health, collector_package, device_registry, endpoint_collector, impact_query, removal_cases
from human_approval import reviewers
from inspection_runtime.state_store import Audit, db
from tool_testing.people import signed_out
from tool_testing.scenes.endpoint_inventory import OURS, PLACE, READ, data, fleet, item, run  # noqa: F401 - a fixture

REF = "npm:postmark-mcp@>=1.0.0 <1.0.17"


@pytest.fixture(autouse=True)
def later(monkeypatch):
    """A case begins now; what a computer reports afterwards is newer."""
    real, add = time.time, [0.0]
    monkeypatch.setattr(time, "time", lambda: real() + add[0])
    return lambda minutes: add.__setitem__(0, add[0] + minutes * 60)


@pytest.fixture
def case(fleet):  # noqa: F811
    fleet.send(data("M-1", [item()], 1))
    fleet.send(data("M-2", [item(version="unpinned")], 1))
    fleet.send(data("M-3", [item(version="1.0.17")], 1))
    return removal_cases.start(REF, "", "adm")


def of(case):
    return {x["device"]: x for x in removal_cases.progress(case)["devices"]}


def test_a_range_of_versions_and_what_cannot_be_compared(case):
    r = impact_query.affected(REF)
    assert {(x["device"], x["state"], x["match"][:2]) for x in r["rows"]} == {("M-1", "present", "确定"), ("M-2", "unsure", "可能")} and r["other_versions"] == ["1.0.17"]
    assert impact_query.code(r) == 2 and impact_query.code(impact_query.affected("npm:postmark-mcp@^2.0.0")) == 1 and impact_query.code(impact_query.affected("npm:never")) == 1
    assert {x["device"] for x in impact_query.affected("postmark-mcp@^1.0.0")["rows"]} == {"M-1", "M-2", "M-3"}, "without the name of the registry"
    for bad in ("npm:postmark-mcp@latest", "npm:postmark-mcp@^", "pypi:x>=a b"):
        with pytest.raises(ValueError):
            impact_query.affected(bad)


def test_pypi_writes_its_ranges_without_an_at(fleet):  # noqa: F811
    fleet.send(data("M-1", [item("pypi:some-pkg", "1.4.2", "package")], 1))
    for ref, hit in (("pypi:Some_Pkg>=1.0,<2.0", True), ("pypi:some-pkg~=1.4", True), ("pypi:some-pkg==1.4.2", True), ("pypi:some-pkg@1.4.2", True), ("pypi:some-pkg<1.4", False), ("some-pkg@^1.4.0", True)):
        assert bool(impact_query.affected(ref)["rows"]) == hit, ref


def test_nothing_enrolled_is_no_answer(capsys):
    assert run("affected", "npm:x@1.0.0") == 3 and "还没有初始化" in (said := capsys.readouterr().out) and "expected-devices" in said
    assert run("affected", "npm:x@1.0.0", "--format", "json") == 3 and json.loads(capsys.readouterr().out)["result"] != "pass"


def test_only_a_complete_new_report_clears_a_computer(case, fleet, later):  # noqa: F811
    assert of(case)["M-1"]["state"] == "present"
    with pytest.raises(ValueError, match="完整上报"):
        removal_cases.mark(case, ["M-1"], "cleared", "adm")
    later(10)
    broken = {**READ, PLACE: {"state": "failed", "reason": "PermissionError"}}
    fleet.send(data("M-1", [], 0, broken))
    assert of(case)["M-1"]["state"] == "unsure"
    later(10)
    fleet.send(data("M-1", [], 0, {**READ, "npx": {"state": "failed", "reason": "x"}}))  # its own place was read, another one was not
    assert of(case)["M-1"]["state"] == "unsure" and "npx" in of(case)["M-1"]["why"]
    later(10)
    fleet.send(data("M-1", []))
    assert of(case)["M-1"]["state"] == "cleared"
    later(10)
    fleet.send(data("M-1", [item()]))
    assert of(case)["M-1"]["state"] == "present", "it came back"


def test_what_was_gone_before_the_case_needs_a_new_report_too(fleet, later):  # noqa: F811
    fleet.send(data("M-1", [item()], 2))
    fleet.send(data("M-1", [], 1))
    case = removal_cases.start("npm:postmark-mcp", "", "adm")
    assert of(case)["M-1"]["state"] == "unsure" and "还没有新的上报" in of(case)["M-1"]["why"]
    later(5)
    fleet.send(data("M-1", []))
    assert of(case)["M-1"]["state"] == "cleared" and removal_cases.is_open(of(case)["M-1"]), "its credentials were readable for the component"


def test_a_credential_that_was_changed_too_early_has_to_be_changed_again(case, fleet, later):  # noqa: F811
    later(5)
    removal_cases.mark(case, ["M-1"], "credentials-changed", "adm")
    later(5)
    fleet.send(data("M-1", [item()]))
    assert not of(case)["M-1"]["credentials_done"] and "再换一次" in of(case)["M-1"]["credentials"]
    later(5)
    fleet.send(data("M-1", []))
    removal_cases.mark(case, ["M-1"], "credentials-changed", "adm")
    removal_cases.mark(case, ["M-1"], "places-checked", "adm")
    assert not removal_cases.is_open(of(case)["M-1"]) and "M-1" not in removal_cases.as_csv(removal_cases.progress(case))


def test_a_person_looks_at_the_other_places_after_it_is_gone_from_its_own(case, fleet, later):  # noqa: F811
    with pytest.raises(ValueError, match="完整上报"):
        removal_cases.mark(case, ["M-1"], "places-checked", "adm")
    later(5)
    for d in ("M-1", "M-2", "M-3"):
        fleet.send(data(d, []))
    removal_cases.mark(case, ["M-1", "M-2"], "credentials-not-needed", "adm")
    assert removal_cases.code(removal_cases.progress(case)) == 1 and "还没有人检查" in of(case)["M-1"]["why"]
    removal_cases.mark(case, ["M-1", "M-2"], "places-checked", "adm")
    assert removal_cases.code(removal_cases.progress(case)) == 0
    later(5)
    fleet.send(data("M-1", [item()]))
    later(5)
    fleet.send(data("M-1", []))
    assert of(case)["M-1"]["state"] == "cleared" and not of(case)["M-1"]["places_checked"], "it was seen again after the person looked"


@pytest.mark.parametrize("name", ["unsure", "unconfirmed"])
def test_nobody_has_checked_the_other_places_before_the_own_one_is_known(case, fleet, later, name):  # noqa: F811
    """Such a mark would count later, when the place is clean, although the person did not know yet what to look for."""
    later(5)
    fleet.send(data("M-1", [], 0, {**READ, "npx": {"state": "failed", "reason": "x"}} if name == "unsure" else READ, collector=OURS if name == "unsure" else OURS | {"digest": "ab" * 32}))
    assert of(case)["M-1"]["state"] == name
    with pytest.raises(ValueError, match="完整上报"):
        removal_cases.mark(case, ["M-1"], "places-checked", "adm")
    later(5)
    fleet.send(data("M-1", []))
    assert of(case)["M-1"]["state"] == "cleared" and not of(case)["M-1"]["places_checked"]


def outlet(tmp_path, monkeypatch, **cfg):
    (f := tmp_path / "outlet.yaml").write_text(yaml.safe_dump(cfg))
    monkeypatch.setenv("RESULT_OUTLET", str(f))


def test_without_an_outlet_nothing_is_sent_and_it_says_so(case, capsys):
    assert run("removal", "notify", case, "--by", "adm") == 1
    r = capsys.readouterr()
    assert "没有送出任何通知" in r.err and "M-1" in r.out and not of(case)["M-1"]["notified"]


def test_the_list_has_the_contact_of_a_computer_that_did_not_answer(case):
    with db() as c:
        c.execute("DELETE FROM collector_state")  # nobody can say what M-3 has
    removal_cases.contacts("person,contact\nzhao,zhao@corp.example\n", "adm")
    p = removal_cases.progress(case)
    (x,) = p["unknown"]
    assert (x["device"], x["contact"]) == ("M-3", "zhao@corp.example") and "zhao@corp.example" in removal_cases.as_csv(p) and "zhao" not in str(removal_cases.without_names(p))


@pytest.mark.parametrize("what", ["notified", "places-checked"])
def test_an_unknown_device_cannot_be_marked(case, what):
    with db() as c:
        c.execute("DELETE FROM collector_state")  # nobody can say what M-3 has
    with pytest.raises(ValueError, match="未知.*完整上报一次：M-3"):
        removal_cases.mark(case, ["M-3"], what, "adm")


def test_the_notice_goes_to_the_person(case, tmp_path, monkeypatch, capsys):
    outlet(tmp_path, monkeypatch, file=str(tmp_path / "out.jsonl"))
    removal_cases.contacts("person,contact\nwang,wang@corp.example\n", "adm")
    assert run("removal", "notify", case, "--by", "adm") == 1 and "M-2" in capsys.readouterr().err, "li has no contact"
    (sent,) = [json.loads(x) for x in (tmp_path / "out.jsonl").read_text().splitlines()]
    first = next(x for x in sent["findings"] if x["file"] == "M-1")
    assert first["owner"] == "wang@corp.example" and all(x in first["title"] for x in ("wang", "M-1", "npm:postmark-mcp@1.0.16", "卸载"))
    assert of(case)["M-1"]["notified"] and not of(case)["M-2"]["notified"]


def test_the_notice_names_a_computer_that_nobody_has_checked(case, fleet, later, tmp_path, monkeypatch):  # noqa: F811
    outlet(tmp_path, monkeypatch, file=str(tmp_path / "out.jsonl"))
    removal_cases.contacts("person,contact\nwang,w@corp.example\nli,l@corp.example\n", "adm")
    later(5)
    for d in ("M-1", "M-2", "M-3"):
        fleet.send(data(d, []))
    removal_cases.mark(case, ["M-1", "M-2"], "credentials-not-needed", "adm")
    removal_cases.mark(case, ["M-2"], "places-checked", "adm")
    removal_cases.notify(case, "adm")
    (sent,) = [json.loads(x) for x in (tmp_path / "out.jsonl").read_text().splitlines()]
    assert [x["file"] for x in sent["findings"]] == ["M-1"] and "原来的位置没有再读到" in sent["findings"][0]["title"] and sent["result"] == "reject"


def test_a_receiver_that_is_down_is_no_notice(case, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOOK_SECRET", "s" * 20)
    outlet(tmp_path, monkeypatch, webhook={"url": "http://127.0.0.1:9/x", "secret_env": "HOOK_SECRET"}, internal_hosts=["127.0.0.1"])
    removal_cases.contacts("person,contact\nwang,w@corp.example\nli,l@corp.example\n", "adm")
    assert run("removal", "notify", case, "--by", "adm") == 1 and "没有送达" in capsys.readouterr().out and not of(case)["M-1"]["notified"]


def test_the_whole_way_at_the_command_line(case, fleet, later, tmp_path, capsys):  # noqa: F811
    assert run("removal", "show", case) == 2
    out = capsys.readouterr().out
    assert "涉及 2 台" in out and "M-1" not in out and "wang" not in out
    assert run("removal", "show", case, "--names", "--by", "adm") == 2 and "wang  M-1" in capsys.readouterr().out
    assert run("removal", "export", case, "--by", "adm", "--out", tmp_path / "open.csv") == 2
    assert (tmp_path / "open.csv").stat().st_mode & 0o777 == 0o600 and "M-2" in (tmp_path / "open.csv").read_text()
    later(5)
    for d in ("M-1", "M-2", "M-3"):
        fleet.send(data(d, []))
    assert run("removal", "mark", case, "acknowledged", "M-1", "M-2", "--by", "adm") == 0 and run("removal", "show", case) == 1
    assert run("removal", "mark", case, "credentials-not-needed", "M-1", "M-2", "--by", "adm") == 0 and run("removal", "show", case) == 1
    assert "还没有人检查" in removal_cases.as_csv(removal_cases.progress(case)), "the list of what is open says what is missing"
    assert run("removal", "mark", case, "places-checked", "M-1", "M-2", "--by", "adm") == 0 and run("removal", "show", case) == 0
    capsys.readouterr()
    assert run("removal", "show", case, "--names", "--by", "adm") == 0 and "✅ 原来的位置没有再读到" in (out := capsys.readouterr().out) and "不能说设备上没有" in out
    assert {e["event"] for e in Audit().read()} >= {"removal_started", "removal_mark", "inventory_read"}


def test_who_may(case, monkeypatch):
    for step in (lambda w: removal_cases.start(REF, "", w), lambda w: removal_cases.mark(case, ["M-1"], "notified", w), lambda w: removal_cases.notify(case, w), lambda w: removal_cases.contacts("person,contact\na,b\n", w)):
        for who in ("ann", "nobody", None):
            with pytest.raises(reviewers.PeopleError):
                step(who)
    signed_out(monkeypatch)
    with pytest.raises(reviewers.PeopleError):
        removal_cases.notify(case, "adm")


# ---------- a collector that nobody registered ----------

def test_a_collector_that_nobody_registered_proves_no_absence(case, fleet, later, tmp_path, capsys):  # noqa: F811
    digest = collector_package.build(tmp_path / "c.pyz")
    ours = {"version": endpoint_collector.COLLECTOR_VERSION, "digest": digest}
    assert collector_health.approve(tmp_path / "c.pyz", "adm") == ours
    later(5)
    fleet.send(data("M-1", [], collector=ours | {"digest": "ab" * 32}))
    assert of(case)["M-1"]["state"] == "unconfirmed" and "M-1" in {x["device"] for x in impact_query.affected("npm:never")["unknown"]}
    run("coverage")
    assert "来源未确认" in capsys.readouterr().out
    with db() as c:  # the last report is from before this service kept the version
        c.execute("DELETE FROM collector_state")
    assert "M-1" in {x["device"] for x in impact_query.affected("npm:never")["unknown"]}
    later(5)
    for d in ("M-1", "M-2", "M-3"):
        fleet.send(data(d, [], collector=ours))
    assert of(case)["M-1"]["state"] == "cleared" and impact_query.affected("npm:never")["unknown"] == []
    run("coverage")
    assert f"采集器 {ours['version']}（已登记）：3 台" in capsys.readouterr().out
    collector_health.remove(digest[:12], "adm")
    (tmp_path / "x.pyz").write_bytes(b"x")
    with pytest.raises(ValueError, match="不是"):
        collector_health.approve(tmp_path / "x.pyz", "adm")


OTHER = OURS | {"digest": "ab" * 32}
SOURCES = {  # what the last report is like: (registered collectors, the collector, its places) -> the state
    "registered": ({OURS["digest"]}, OURS, READ, "cleared"), "nobody registered one": (set(), OURS, READ, "unconfirmed"), "another digest": ({OURS["digest"]}, OTHER, READ, "unconfirmed"),
    "no digest": ({OURS["digest"]}, None, READ, "unconfirmed"), "failed": ({OURS["digest"]}, OURS, {**READ, "npx": {"state": "failed", "reason": "x"}}, "unsure"),
    "missing": ({OURS["digest"]}, OURS, {k: v for k, v in READ.items() if k != "npx"}, "unsure"), "failed, and nobody registered one": (set(), OURS, {**READ, "npx": {"state": "failed", "reason": "x"}}, "unsure")}


@pytest.mark.parametrize("name", SOURCES)
def test_only_a_confirmed_source_clears_a_computer(case, fleet, later, name):  # noqa: F811
    known, collector, places, want = SOURCES[name]
    if not known:
        collector_health.remove(OURS["digest"], "adm")
    later(5)
    fleet.send(data("M-1", [], 0, places, collector=collector))
    assert of(case)["M-1"]["state"] == want
    row = next(x for x in impact_query.affected("npm:postmark-mcp@1.0.16")["rows"] if x["device"] == "M-1")
    assert row["state"] == ("unsure" if want == "unconfirmed" or not known else "removed")


def test_a_collector_that_is_not_registered_any_more_clears_nothing(case, fleet, later):  # noqa: F811
    later(5)
    fleet.send(data("M-1", []))
    assert of(case)["M-1"]["state"] == "cleared"
    collector_health.remove(OURS["digest"], "adm")
    assert of(case)["M-1"]["state"] == "unconfirmed"


def test_a_new_service_says_that_no_source_is_confirmed_and_what_to_do(case, fleet, later, capsys):  # noqa: F811
    collector_health.remove(OURS["digest"], "adm")
    later(5)
    for d in ("M-1", "M-2", "M-3"):
        fleet.send(data(d, []))
    removal_cases.mark(case, ["M-1", "M-2"], "credentials-not-needed", "adm")
    capsys.readouterr()
    todo = "endpoint-inventory approved-collector <采集器文件> --by <管理员>"
    assert run("removal", "show", case) == 1 and "没有再读到，但来源未确认 2" in (out := capsys.readouterr().out) and "原来的位置没有再读到 0" in out and todo in out
    assert run("removal", "show", case, "--format", "json") == 1 and todo in capsys.readouterr().out
    assert run("removal", "export", case, "--by", "adm") == 1 and (out := capsys.readouterr().out).count("没有再读到，但来源未确认") == 2 and todo in out
    nowhere = removal_cases.progress(removal_cases.start("npm:never", "", "adm"))
    assert removal_cases.code(nowhere) == 1 and removal_cases.as_csv(nowhere).count(todo) == 3 and todo in removal_cases.text(nowhere, False), "nobody has it, and nobody can be sure of that"
    assert run("affected", "npm:never") == 1 and todo in capsys.readouterr().out
    assert run("coverage") == 1 and "（来源未确认）：3 台" in (out := capsys.readouterr().out) and "采集器来源未确认：3 台" in out and todo in out
    with db(collector_health.SCHEMA) as c:  # registering the file makes the reports count that it has sent already
        c.execute("INSERT INTO approved_collectors VALUES(?,?,'adm',0)", (OURS["digest"], OURS["version"]))
    removal_cases.mark(case, ["M-1", "M-2"], "places-checked", "adm")
    assert run("removal", "show", case) == 0 and "原来的位置没有再读到 2" in (out := capsys.readouterr().out) and todo not in out


def test_the_message_of_a_failure_does_not_confirm_the_report_before_it(case, fleet, later):  # noqa: F811
    later(5)
    fleet.send(data("M-1", [], collector=OTHER))
    assert fleet.send({"device": "M-1", "at": endpoint_collector.now(), "error": "PermissionError", "collector": OURS}, "/v1/problems").status_code == 200
    assert of(case)["M-1"]["state"] == "unconfirmed"


# ---------- why a computer does not tell what it has ----------

def kinds():
    return {(x["device"], x["kind"]) for x in collector_health.troubles(device_registry.devices())}


def test_the_reasons_for_silence_are_told_apart(fleet, later):  # noqa: F811
    old = fleet.config["M-1"]
    fleet.enroll("M-1", "wang")
    new, fleet.config["M-1"] = fleet.config["M-1"], old
    assert fleet.send(data("M-1", [])).status_code == 401
    problem = {"device": "M-2", "at": endpoint_collector.now(), "error": "PermissionError", "collector": {"version": "1.1.0", "digest": ""}}
    assert fleet.send(problem, "/v1/problems").status_code == 200 and fleet.send(problem | {"error": "/Users/li/x"}, "/v1/problems").status_code == 422
    assert fleet.send(problem, "/v1/problems", sign_as="M-3").status_code == 401
    assert kinds() == {("M-1", "credential"), ("M-2", "error"), ("M-2", "credential"), ("M-3", "never")}
    fleet.config["M-1"] = new
    for d in ("M-1", "M-2", "M-3"):
        fleet.send(data(d, []))
    assert kinds() == set()


def test_a_place_that_is_never_read_is_an_alert_after_some_reports(fleet, later):  # noqa: F811
    bad = {**READ, "npx": {"state": "failed", "reason": "PermissionError"}}

    def send(sources):
        later(5)
        fleet.send(data("M-1", [], 0, sources))
        run("coverage", "--alert", "--unread-times", "3")
        return len([e for e in Audit().read() if e["event"] == "endpoint_unread"])
    assert [send(bad), send(bad), send(READ), send(bad), send(bad), send(bad), send(bad)] == [0, 0, 0, 0, 0, 1, 1]


# ---------- a computer fetches its own credential ----------

@pytest.fixture
def listed(fleet):  # noqa: F811
    device_registry.expect("device,person\nM-1,wang\nC-1,sun\nC-2,qian\n", "adm")
    return lambda device, token: fleet.web.post("/v1/enroll", content=json.dumps({"device": device, "token": token}))


def test_a_batch_passphrase(listed, fleet, later):  # noqa: F811
    token = device_registry.issue_batch("spring", 2, 1, "adm")
    assert [listed(d, t).status_code for d, t in (("C-1", "enr_wrong"), ("X-9", token), ("M-1", token))] == [401, 401, 401], "wrong, not in the list, enrolled before"
    r = listed("C-1", token).json()
    fleet.config["C-1"] = r
    assert fleet.send(data("C-1", [])).status_code == 200 and device_registry.devices()["C-1"]["person"] == "sun"
    assert listed("C-1", token).status_code == 401, "nobody takes over a computer that is enrolled"
    later(25 * 60)
    assert listed("C-2", token).status_code == 401, "expired"
    token = device_registry.issue_batch("summer", 1, 1, "adm")
    assert listed("C-2", token).status_code == 200 and device_registry.batches()[0]["left_uses"] == 0
    assert {e["reason"] for e in Audit().read() if e["event"] == "endpoint_enroll_refused"} == {"令牌无效、已用完或已到期", "不在设备总表中", "以前登记过"}
    assert token not in json.dumps(Audit().read())
    token = device_registry.issue_batch("autumn", 5, 1, "adm")
    device_registry.end_batch("autumn")
    assert listed("C-2", token).status_code == 401


def test_a_token_is_for_one_computer_once(listed, fleet, tmp_path):  # noqa: F811
    assert device_registry.issue_tokens(tmp_path / "t.csv", 24, "adm") == 2
    t = dict(x.split(",") for x in (tmp_path / "t.csv").read_text().splitlines()[1:])
    assert set(t) == {"C-1", "C-2"} and (tmp_path / "t.csv").stat().st_mode & 0o777 == 0o600
    assert [listed("C-2", t["C-1"]).status_code, listed("C-1", t["C-1"]).status_code, listed("C-1", t["C-1"]).status_code] == [401, 200, 401]
    device_registry.issue_tokens(tmp_path / "again.csv", 24, "adm", ("M-1",))  # a repaired computer
    old = fleet.config["M-1"]
    assert listed("M-1", (tmp_path / "again.csv").read_text().split(",")[-1].strip()).status_code == 200 and fleet.config["M-1"] == old and fleet.send(data("M-1", [])).status_code == 401

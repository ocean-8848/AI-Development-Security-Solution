"""The way of a report: a computer collects and signs, the service keeps it, and one question finds everybody who has a component."""
import json
import re
import socket
import subprocess
import sys
import time

import pytest

from component_trust import package_check
from conversation_records import gateway_log_import
from endpoint_inventory import collector_package, device_registry, endpoint_collector, impact_query, inventory_command, report_service, report_store, usage_reconciliation
from human_approval import reviewers
from incident_response import containment, event_detection
from inspection_runtime.data_types import home
from inspection_runtime.state_store import Audit, emit, now_iso
from tool_testing.people import somebody
from tool_testing.scenes.endpoint_inventory import H, OK, PLACE, READ, SHARED, data, fleet, item, run  # noqa: F401 - a fixture


def states(ref):
    r = impact_query.affected(ref)
    return {(x["device"], x["person"], x["state"]) for x in r["rows"]}, [x["device"] for x in r["unknown"]]


def test_who_has_it_and_who_had_it(fleet):
    assert fleet.send(data("M-1", [item()], 2)).json() == {"items": 1, "added": 1, "removed": 0, "invalid": 0}
    fleet.send(data("M-2", [item(), item("npm:other", "2.0.0")], 2))
    assert fleet.send(data("M-2", [item("npm:other", "2.0.0")], 1)).json()["removed"] == 1
    assert states("npm:postmark-mcp@1.0.16") == ({("M-1", "wang", "present"), ("M-2", "li", "removed")}, ["M-3"])
    r = impact_query.affected("postmark-mcp")
    assert r["rows"][0]["installed"] == "2026-12-01 08:00" and r["rows"][1]["removed"] and impact_query.code(r) == 2
    assert impact_query.affected("npm:postmark-mcp@1.0.17")["other_versions"] == ["1.0.16"]
    assert impact_query.code(impact_query.affected("npm:nothing")) == 1, "one computer has not reported, so nobody can say no"
    fleet.send(data("M-3", []))
    q = impact_query.affected("npm:nothing")
    assert q["unknown"] == [] and q["not_found"] == 3 and impact_query.code(q) == 1, "all have reported, and still not every place is read"


def test_capitals_in_a_name_do_not_hide_it(fleet):
    fleet.send(data("M-1", [item("npm:@scope/mail")], 1))
    for ref in ("npm:@Scope/Mail@1.0.16", "@SCOPE/mail", "Mail"):
        assert states(ref)[0] == {("M-1", "wang", "present")}


def test_a_name_without_a_version_is_a_maybe(fleet):
    fleet.send(data("M-1", [item(version="unpinned")]))
    (x,) = impact_query.affected("npm:postmark-mcp@1.0.16")["rows"]
    assert x["match"].startswith("可能") and impact_query.code(impact_query.affected("npm:postmark-mcp@1.0.16")) == 1


def test_a_fingerprint_finds_every_copy(fleet):
    d = "ab" * 32
    fleet.send(data("M-1", [item("report", "x", "skill", digest=d)]))
    fleet.send(data("M-2", [item("renamed", "y", "skill", digest=d)]))
    assert {x[0] for x in states(d[:12])[0]} == {"M-1", "M-2"}


def test_a_place_that_was_not_read_is_no_removal(fleet):
    fleet.send(data("M-1", [item()], 2))
    fleet.send(data("M-1", [], 1, {"Claude Code:~/.claude.json": {"state": "failed", "reason": "PermissionError"}}))
    assert states("npm:postmark-mcp") == ({("M-1", "wang", "unsure")}, ["M-1", "M-2", "M-3"])
    fleet.send(data("M-1", [], 0.5, {}))  # the place is not mentioned any more, and nothing failed
    assert states("npm:postmark-mcp") == ({("M-1", "wang", "unsure")}, ["M-1", "M-2", "M-3"])
    fleet.send(data("M-1", []))
    assert states("npm:postmark-mcp") == ({("M-1", "wang", "removed")}, ["M-2", "M-3"]), "read to the end, and it is not there"


BROKEN = item() | {"prompt": "x"}
UNREAD = {
    "no account": dict(accounts=[]), "only the shared packages": dict(accounts=[SHARED]), "no source": dict(accounts=[dict(account="a1", items=[], sources={}, standard=None), SHARED]),
    "one source is missing": dict(accounts=[dict(account="a1", items=[], sources={k: v for k, v in READ.items() if k != PLACE}, standard=None), SHARED]),
    "a broken item": dict(accounts=[dict(account="a1", items=[BROKEN], sources=READ, standard=None), SHARED]),
    "a broken item without a place": dict(accounts=[dict(account="a1", items=["x"], sources=READ, standard=None), SHARED]),
    "a broken item of an unknown place": dict(accounts=[dict(account="a1", items=[BROKEN | {"from": "elsewhere"}], sources=READ, standard=None), SHARED]),
    "another account": dict(accounts=[dict(account="b2", items=[], sources=READ, standard=None), SHARED]),
    "without the shared packages": dict(accounts=[dict(account="a1", items=[], sources=READ, standard=None)])}


@pytest.mark.parametrize("name", UNREAD)
def test_what_was_not_read_is_never_a_no(fleet, name):
    for d in ("M-2", "M-3"):
        fleet.send(data(d, []))
    fleet.send(data("M-1", [item()], 2))
    r = fleet.send(data("M-1", [], 1, **UNREAD[name])).json()
    known = name == "without the shared packages"
    assert r["removed"] == (1 if known else 0)
    q = impact_query.affected("npm:postmark-mcp@1.0.16")
    assert [x["state"] for x in q["rows"]] == ["removed" if known else "unsure"] and [x["device"] for x in q["unknown"]] == ["M-1"] and impact_query.code(q) == 1
    assert impact_query.code(impact_query.affected("npm:never-seen")) == 1, "nobody can say that it is not on M-1"
    assert run("coverage") == 1


def test_an_account_that_is_gone_from_the_computer(fleet):
    """The daemon reads the list of home directories. Only then a missing account is a removed one."""
    fleet.send(data("M-1", [item()], 2))
    other = dict(account="b2", items=[], sources=READ, standard=None)
    fleet.send(data("M-1", [], 1, accounts=[other, SHARED | {"sources": SHARED["sources"] | {endpoint_collector.HOMES: OK}}]))
    assert states("npm:postmark-mcp") == ({("M-1", "wang", "removed")}, ["M-2", "M-3"])


def test_a_silent_computer_is_not_sure(fleet):
    fleet.send(data("M-1", [item()], 72))
    assert states("npm:postmark-mcp") == ({("M-1", "wang", "unsure")}, ["M-1", "M-2", "M-3"])


def test_one_invalid_item_is_counted_and_the_rest_stays(fleet):
    fleet.send(data("M-1", [item()], 2))
    r = fleet.send(data("M-1", [item() | {"prompt": "text-of-a-person"}, item("npm:other", "1.0.0")], 1)).json()
    assert (r["invalid"], r["items"], r["removed"]) == (1, 1, 0), "the item that could not be read is not a removed one"


def test_only_the_computer_itself_reports(fleet):
    d = data("M-1", [item()], 1)
    assert fleet.send(d, sign_as="M-2").status_code == 401
    assert fleet.send(d).status_code == 200
    assert fleet.send(d).status_code == 422, "a copy of the same report"
    assert fleet.send(data("M-1", [], 5)).status_code == 422, "an older one"
    assert fleet.send(data("M-1", [], -2)).status_code == 422, "one from the future"
    old = fleet.config["M-1"]
    fleet.enroll("M-1", "wang")
    fleet.config["M-1"], new = old, fleet.config["M-1"]
    assert fleet.send(data("M-1", [])).status_code == 401, "the credential from before the second enrollment"
    fleet.config["M-1"] = new
    device_registry.revoke("M-1", "adm")
    assert fleet.send(data("M-1", [])).status_code == 401
    assert fleet.web.post("/v1/reports", content=b"{}", headers={"X-Device": "nobody", "X-Signature": ""}).status_code == 401
    assert states("npm:postmark-mcp")[0] == {("M-1", "wang", "unsure")}


def test_a_large_or_broken_body(fleet, monkeypatch):
    assert fleet.send({"device": "M-1"}).status_code == 422
    monkeypatch.setattr(report_store, "MAX_BODY", 10)
    assert fleet.send(data("M-1", [])).status_code == 413


def test_reading_needs_a_token_and_leaves_a_trace(fleet):
    fleet.send(data("M-1", [item()]))
    get = lambda t, path="/v1/affected?ref=npm:postmark-mcp": fleet.web.get(path, headers={"Authorization": f"Bearer {t}"})
    token = device_registry.add_reader("soc", 1, "adm", ("affected", "coverage", "names"))
    assert get("inv_wrong").status_code == 401 and fleet.web.get("/v1/coverage").status_code == 401
    r = get(token).json()
    assert r["result"] == "reject" and r["report_version"] == 1 and r["affected"][0]["person"] == "wang"
    assert [(e["reader"], e["question"], e["ref"]) for e in Audit().read() if e["event"] == "inventory_read"] == [("soc", "affected", "npm:postmark-mcp")]
    assert get(token, "/v1/affected?ref=npm:postmark-mcp&format=csv").text.splitlines()[1].startswith("仍在,确定,wang,M-1")
    assert get(token, "/v1/coverage").json()["expected"] == 0 and token not in json.dumps(Audit().read())
    device_registry.remove_reader("soc", "adm")
    assert get(token).status_code == 401


NAMED = re.compile(r"wang|zhao|\bli\b|(?<![A-Z])M-\d")


def test_a_token_answers_only_what_it_is_for(fleet):
    """Who has what installed is a map for an attacker too: a token says which question, and names only when it says so."""
    fleet.send(data("M-1", [item(place="~/work/wang-notes/.mcp.json", source="wang/tools")], 1, {"Claude Code:~/.claude.json": OK}))
    get = lambda t, path: fleet.web.get(path, headers={"Authorization": f"Bearer {t}"})
    a, c = "/v1/affected?ref=npm:postmark-mcp", "/v1/coverage"
    statistic, impact = (device_registry.add_reader(n, 1, "adm", (s,)) for n, s in (("dash", "coverage"), ("tickets", "affected")))
    assert [get(statistic, a).status_code, get(impact, c).status_code] == [403, 403]
    for t, path in ((impact, a), (impact, a + "&format=csv"), (statistic, c)):
        r = get(t, path)
        assert r.status_code == 200 and not NAMED.search(r.text), r.text
    assert get(impact, a).json()["affected"][0]["device"].startswith("设备-") and get(statistic, c).json()["failed"] == 1
    reads = [(e["reader"], e["question"], e["ref"], e["names"], e["allowed"]) for e in Audit().read() if e["event"] == "inventory_read"]
    assert reads[:2] == [("dash", "affected", "npm:postmark-mcp", False, False), ("tickets", "coverage", "", False, False)] and len(reads) == 7
    for scopes in ((), ("names",), ("all",), ("coverage", "all")):
        with pytest.raises(ValueError, match="范围"):
            device_registry.add_reader("x", 1, "adm", scopes)
    with device_registry.db(device_registry.SCHEMA) as con:
        con.execute("DELETE FROM inventory_reader_scopes")
    assert [get(t, p).status_code for t, p in ((statistic, c), (impact, a))] == [403, 403], "a token of the version before has no scope"


def test_the_command_line_names_nobody_without_a_login(fleet, capsys):
    fleet.send(data("M-1", [item()], 1))
    for argv in (["affected", "npm:postmark-mcp"], ["affected", "npm:postmark-mcp", "--format", "csv"], ["affected", "npm:postmark-mcp", "--format", "json"], ["coverage"], ["coverage", "--format", "json"]):
        run(*argv)
        out = capsys.readouterr().out
        assert out and not NAMED.search(out), out
        for who in ("ann", "nobody"):
            with pytest.raises(reviewers.PeopleError):
                run(*argv, "--names", "--by", who)
        run(*argv, "--names", "--by", "adm")
        assert NAMED.search(capsys.readouterr().out)
    assert {(e["reader"], e["names"]) for e in Audit().read() if e["event"] == "inventory_read"} >= {("adm", True)}


def test_coverage_counts_the_computers_of_the_company(fleet, tmp_path, capsys):
    f = tmp_path / "mdm.csv"
    f.write_text("device,person\nM-1,wang\nM-2,li\nM-9,sun\n")
    assert run("expected-devices", f, "--by", "adm") == 0
    fleet.send(data("M-1", []))
    fleet.send(data("M-2", [], 100))
    assert run("coverage", "--alert", "--names", "--by", "adm") == 1
    out = capsys.readouterr().out
    assert "覆盖率 33.3%：1/3" in out and "M-9  sun  从来没有上报" in out and "M-3  已登记，但不在" in out
    assert {a["rule"] for a in event_detection.run()} == {"UC-35"} and len([e for e in Audit().read() if e["event"] == "endpoint_silent"]) == 3
    run("coverage", "--alert")
    assert len([e for e in Audit().read() if e["event"] == "endpoint_silent"]) == 3, "the same silence is one event"


def test_the_list_for_the_ticket_system(fleet, capsys):
    fleet.send(data("M-2", [item()]))
    assert run("affected", "npm:postmark-mcp@1.0.16", "--format", "csv", "--alert", "--names", "--by", "adm") == 2
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("状态,匹配,使用者,设备") and lines[1].startswith("仍在,确定,li,M-2") and [x.split(",")[2:4] for x in lines[2:]] == [["wang", "M-1"], ["zhao", "M-3"]]
    (a,) = event_detection.run()
    assert (a["rule"], a["severity"]) == ("UC-33", "high") and "M-2" in a["group"]


def test_a_cell_is_no_formula(fleet):
    fleet.send(data("M-1", [item(source="x", place="=HYPERLINK(1)")]))
    assert ",'=HYPERLINK(1)," in impact_query.as_csv(impact_query.affected("npm:postmark-mcp"))


def test_a_refused_package_on_a_computer_is_an_alert(fleet):
    package_check.refuse("npm", "postmark-mcp", "1.0.16", "GHSA-test", "adm")
    fleet.send(data("M-1", [item()], 1))
    fleet.send(data("M-1", [item()]))
    (e,) = [e for e in Audit().read() if e["event"] == "endpoint_risk"]
    assert (e["device"], e["user"], e["asset"]) == ("M-1", "wang", "mcp:npm:postmark-mcp@1.0.16")
    assert [a["rule"] for a in event_detection.run()] == ["UC-33"]


# ---------- the gateway and the computers ----------

GW = "https://ai-gw.corp.example"


def reconcile(used=None):
    got, _, strangers = usage_reconciliation.usage(14)
    f, _, flags = usage_reconciliation.check([GW], got if used is None else used, "test", strangers=strangers)
    return {(x.rule, x.file) for x in f}, flags


def client(name="Claude Code"):
    return item(name.replace(" ", "-"), "unknown", "client", client=name)


def test_reconciliation(fleet):
    fleet.send(data("M-1", [client(), item("ai-gw.corp.example", "https-443", "endpoint")]))
    fleet.send(data("M-2", [client("Codex"), item("relay.example.net", "https-443", "endpoint", client="Codex"), item("OPENAI_API_KEY", "unknown", "key", client="shell")]))
    fleet.send(data("M-3", [client("Ollama"), item("localhost", "http-11434", "endpoint", client="Ollama")]))
    emit("model_call", "modelgw", user="Wang", decision="allow")
    found, flags = reconcile()
    assert found == {("B001", "M-2"), ("B002", "M-2"), ("B003", "M-2")}
    assert usage_reconciliation.alert(flags) == 3 and usage_reconciliation.alert(flags) == 0
    assert {(a["rule"], a["severity"]) for a in event_detection.run()} == {("UC-34", "high"), ("UC-34", "medium")}
    assert usage_reconciliation.alert([]) == 0 and usage_reconciliation.alert(flags) == 3, "it was fixed and came back"


def test_reconciliation_reads_the_records_of_litellm_too(fleet):
    """They have a pseudonym. Whose it is can be told for the people of the list; as long as another one is left, nobody is said not to use the gateway."""
    for d in ("M-1", "M-2"):
        fleet.send(data(d, [client()]))
    use = lambda user, ago=0.0: gateway_log_import.take(None, [{"usage": {"startTime": time.time() - ago * H, "prompt_tokens": 5, "metadata": {"user_api_key_user_id": user, "user_api_key_hash": "ab" * 8}}}])
    use("li", 24 * 30)
    assert reconcile()[0] == {("B003", "M-1"), ("B003", "M-2")}, "a month ago is no use of these two weeks"
    use("Wang")
    assert reconcile()[0] == {("B005", "M-1"), ("B005", "M-2")}, "written in another way, so it is nobody that we know"
    use("wang")
    found, flags = reconcile()
    assert found == {("B005", "M-2")} and flags == [], "not known is no alert"


def test_a_person_without_records_when_all_records_have_an_owner(fleet, capsys):
    for d in ("M-1", "M-2"):
        fleet.send(data(d, [client()]))
    gateway_log_import.take(None, [{"usage": {"prompt_tokens": 5, "metadata": {"user_api_key_user_id": "wang"}}}])
    assert reconcile()[0] == {("B003", "M-2")}
    assert run("reconcile", "--gateway", GW) == 1 and "LiteLLM" in capsys.readouterr().out


def test_reconciliation_with_the_export_of_another_gateway(fleet, tmp_path, capsys):
    fleet.send(data("M-1", [client()]))
    f = tmp_path / "usage.csv"
    f.write_text("user,requests\nwang,0\nghost,4\n")
    assert run("reconcile", "--gateway", GW, "--usage", f, "--format", "json") == 1
    r = json.loads(capsys.readouterr().out)
    assert {x["rule"] for x in r["findings"]} == {"B003", "B004"}
    f.write_text("user,requests\nwang,3\n")
    assert run("reconcile", "--gateway", GW, "--usage", f) == 0


# ---------- the inbox for the next stage ----------

def batch(n=1, sent=0.0, **more):
    e = dict(at=now_iso(), event="tool_call", session="s-1", tool="Bash", decision="ask", component="mcp:npm:postmark-mcp@1.0.16", digest="ab" * 32)
    return dict(device="M-1", source="hook", batch=f"batch-{n:04}", sent=now_iso(time.time() + sent), events=[e | more])


def test_events_of_agents_are_stored_without_text(fleet):
    """Nobody asked for what a person said. It is dropped at the door and counted, and the rest of the event counts."""
    mark = "zq7MARKERzq7"
    b = batch(prompt=mark, tool_output={"text": [mark]}, tool=f"Bash {mark}", messages=[mark]) | {"transcript": mark}
    b["events"] += [mark, {"event": f"say {mark}", "at": now_iso()}, {"event": "tool_call", "at": mark}]
    r = fleet.send(b, "/v1/telemetry")
    assert r.json() == {"events": 4, "stored": 1, "dropped_fields": 5, "invalid": 3, "outside_window": 0}
    for bad in ({"source": mark}, {"sent": mark}, {"batch": f"{mark} x"}):
        x = fleet.send(batch(9) | bad, "/v1/telemetry")
        assert x.status_code == 422 and mark not in x.text
    with report_store.db(report_store.SCHEMA) as con:
        assert mark not in "\n".join(con.iterdump()) and "postmark-mcp" in "\n".join(con.iterdump())
    assert mark not in json.dumps(list(Audit().read())) and mark not in r.text
    assert not [p for p in home().rglob("*") if p.is_file() and mark.encode() in p.read_bytes()]


def test_a_batch_of_events_counts_once_and_only_now(fleet):
    assert fleet.send(batch(), "/v1/telemetry").json()["stored"] == 1
    assert fleet.send(batch(tool="Read"), "/v1/telemetry").json() == {"events": 1, "stored": 0, "repeated": True}
    assert fleet.send(batch(2, tool="Read"), "/v1/telemetry").json()["stored"] == 1
    for sent in (-H, H):
        assert fleet.send(batch(3, sent), "/v1/telemetry").status_code == 422
    old = [now_iso(time.time() - 8 * 24 * H), now_iso(time.time() + H), "2000-01-01T00:00:00+00:00"]
    assert [fleet.send(batch(4 + i, at=x), "/v1/telemetry").json()["outside_window"] for i, x in enumerate(old)] == [1, 1, 1]
    assert fleet.send(batch(8), "/v1/telemetry", sign_as="M-2").status_code == 401


def test_the_service_listens_outside_only_with_a_certificate():
    with pytest.raises(ValueError, match="tls"):
        run("serve", "--host", "0.0.0.0")


def test_the_alert_leads_to_a_playbook_for_this_component(fleet):
    fleet.send(data("M-2", [item()]))
    impact_query.announce(impact_query.affected("npm:postmark-mcp"))
    a = event_detection.get(event_detection.run()[0]["id"])
    steps = containment.plan(a["playbook"], containment.params_of(a))
    assert a["playbook"] == "remove-component" and any("mcp:npm:postmark-mcp@1.0.16" in s.get("manual", "") for s in steps)


def test_the_whole_way_with_the_delivered_file(tmp_path):
    """The real service in a process of its own, and the collector as MDM delivers it: one file, one configuration, no installed package."""
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    (home / ".cursor/mcp.json").write_text(json.dumps({"mcpServers": {"mail": {"command": "npx", "args": ["-y", "postmark-mcp@1.0.16"]}}}))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    config = device_registry.enroll("M-7", "wang", f"http://127.0.0.1:{port}", tmp_path / "out", somebody("admin"))
    collector_package.build(tmp_path / "c.pyz")
    collector = [sys.executable, "-I", "-S", str(tmp_path / "c.pyz"), "--home", str(home), "--config", str(config), "--status", str(tmp_path / "status.json"), "--send"]
    down = subprocess.run(collector, capture_output=True, text=True, env={})
    assert down.returncode == 3 and "连不上服务" in down.stderr and not (tmp_path / "status.json").exists()
    server = subprocess.Popen([sys.executable, "-c", "from endpoint_inventory.cli import main; main()", "serve", "--port", str(port)],
                              stdout=subprocess.PIPE, text=True)
    try:
        assert f":{port}" in server.stdout.readline()
        for _ in range(100):
            sent = subprocess.run(collector, capture_output=True, text=True, env={})
            if sent.returncode == 0:
                break
            time.sleep(0.1)
        assert json.loads(sent.stdout)["added"] >= 2 and json.loads((tmp_path / "status.json").read_text())["hosts"] == [], sent.stderr
    finally:
        server.terminate()
        server.wait(10)
    assert states("npm:postmark-mcp@1.0.16") == ({("M-7", "wang", "present")}, [])
    config.chmod(0o644)
    assert "其他用户不能读取" in subprocess.run(collector, capture_output=True, text=True, env={}).stderr


def test_where_the_coding_standard_is_missing(fleet, tmp_path, capsys):
    f = tmp_path / "mdm.csv"
    f.write_text("device,person\nM-1,wang\nM-2,li\nM-3,zhao\n")
    run("expected-devices", f, "--by", "adm")

    def approve(version):
        for name, text in (("secure_coding_standard.yaml", f"version: {version}\nowner: 安全团队\n"), ("claude/CLAUDE.md", f"text {version}"),
                           ("codex/AGENTS.md", f"<!-- adss:code-standard begin -->{version}<!-- adss:code-standard end -->")):
            (tmp_path / "std" / name).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / "std" / name).write_text(text)
        assert run("approved-standard", tmp_path / "std", "--by", "adm") == 0

    def look():
        capsys.readouterr()
        return run("coverage", "--names", "--by", "adm"), capsys.readouterr().out
    # M-3 says itself that its copy is current, as collectors did before. The service goes by the fingerprint
    for d, state, text in (("M-1", "installed", "text 2026.12"), ("M-2", "missing", ""), ("M-3", "current", "text of somebody else")):
        r = data(d, [])
        r["accounts"][0]["standard"] = {"version": "2026.12" if text else "", "sha256": "ab" * 32 if text else "", "owner": "安全团队" if text else "", "origin": "managed" if text else "example",
                                        "places": [{"client": "claude", "state": state, "version": "2026.12" if text else "", "digest": endpoint_collector.standard_digest("claude", text)}]}
        assert fleet.send(r).status_code == 200
    code, out = look()
    assert code == 1 and "没有登记批准的编码规范" in out and "M-2  claude 的公司编码规范：没有安装" in out and "规则文件 2026.12（哈希 abababababab）：2 份" in out and "覆盖率 100.0%" in out
    approve("2026.12")
    code, out = look()
    assert code == 1 and "M-3  claude 的公司编码规范：内容不是批准的规范" in out and "M-1" not in out
    approve("2027.01")
    assert "M-1  claude 的公司编码规范：是以前批准的版本" in look()[1]


def test_twenty_computers_and_three_lists(fleet, tmp_path):
    """The collector itself reads made-up home directories. The same MCP server has another token on each computer, and that must not hide it."""
    def collected(device, version, ago):
        home = tmp_path / device
        (home / ".claude/skills/fmt").mkdir(parents=True, exist_ok=True)
        (home / ".claude/skills/fmt/SKILL.md").write_text("format")
        (home / ".claude/skills/fmt/run.sh").write_text("echo changed" if version == "1.0.16" else "echo ok")  # only the script differs
        package = "postmark-mcp" + ("" if version == "unpinned" else f"@{version}")
        servers = {"mail": {"command": "npx", "args": ["-y", package], "env": {"TOKEN": device}}} if version else {}
        (home / ".claude.json").write_text(json.dumps({"mcpServers": servers}))
        account = endpoint_collector.collect_home(home, home / "no-managed", {})
        return data(device, [], ago, accounts=[account, SHARED])
    has = {f"D{i:02}": "1.0.16" for i in range(6)} | {"D06": "1.0.17", "D07": "unpinned"} | {f"D{i:02}": "" for i in range(8, 17)}
    for d in [*has, "D17", "D18", "D19"]:
        fleet.enroll(d, f"p{d}")
    for d in ("M-1", "M-2", "M-3"):
        device_registry.revoke(d, "adm")
    assert fleet.send(collected("D17", "1.0.16", 5)).status_code == 200
    for d, version in (has | {"D17": ""}).items():
        assert fleet.send(collected(d, version, 1)).status_code == 200
    r = impact_query.affected("npm:postmark-mcp@1.0.16")
    lists = {s: {x["device"] for x in r["rows"] if x["state"] == s} for s in ("present", "removed", "unsure")}
    assert lists == {"present": {f"D{i:02}" for i in range(6)}, "removed": {"D17"}, "unsure": {"D07"}}
    assert {x["device"] for x in r["unknown"]} == {"D18", "D19"} and r["other_versions"] == ["1.0.17"]
    skills = [x for x in report_store.spans("name", "fmt") if x["gone"] is None]
    changed = next(x["digest"] for x in skills if x["device"] == "D00")
    assert {x["device"] for x in skills if x["digest"] == changed} == {f"D{i:02}" for i in range(6)}, "a skill with another script is another skill"

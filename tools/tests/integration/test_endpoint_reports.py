"""The way of a report: a computer collects and signs, the service keeps it, and one question finds everybody who has a component."""
import json
import socket
import subprocess
import sys
import time
from argparse import ArgumentParser

import pytest
from starlette.testclient import TestClient

from component_trust import package_check
from endpoint_inventory import collector_package, device_registry, endpoint_collector, impact_query, inventory_command, report_service, report_store, usage_reconciliation
from incident_response import containment, event_detection
from inspection_runtime.state_store import Audit, emit, now_iso

H = 3600
READ = {"Claude Code:~/.claude.json": {"state": "read", "reason": ""}}


def item(name="npm:postmark-mcp", version="1.0.16", kind="mcp", **more):
    return dict(account="a1", client="Claude Code", kind=kind, name=name, version=version, digest="", config="", scope="user", place="~/.claude.json", source="", installed="2026-12-01T08:00:00Z",
                installed_basis="file", modified="", problem="") | {"from": "Claude Code:~/.claude.json"} | more


def data(device, items, ago=0.0, sources=None, **more):
    return dict(report_version=1, device=device, collected=now_iso(time.time() - ago * H), platform="darwin",
                accounts=[dict(account="a1", items=items, sources=READ if sources is None else sources, standard=None)]) | more


@pytest.fixture
def fleet(tmp_path):
    class F:
        web = TestClient(report_service.app())
        config = {}

        def enroll(self, device, person):
            self.config[device] = json.loads(device_registry.enroll(device, person, "https://inv.corp.example", tmp_path / "out").read_text())

        def send(self, d, path="/v1/reports", sign_as=None):
            body = endpoint_collector.canonical(d).encode()
            c = self.config[sign_as or d["device"]]
            return self.web.post(path, content=body, headers={"X-Device": d["device"], "X-Signature": endpoint_collector.signature(c["credential"], body)})
    f = F()
    for d, p in (("M-1", "wang"), ("M-2", "li"), ("M-3", "zhao")):
        f.enroll(d, p)
    return f


def run(*argv):
    p = ArgumentParser()
    inventory_command.arguments(p)
    a = p.parse_args([str(x) for x in argv])
    return a.fn(a)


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
    assert impact_query.code(impact_query.affected("npm:nothing")) == 0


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
    assert states("npm:postmark-mcp")[0] == {("M-1", "wang", "removed")}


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
    device_registry.revoke("M-1")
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
    token = device_registry.add_reader("soc", 1)
    assert get("inv_wrong").status_code == 401 and fleet.web.get("/v1/coverage").status_code == 401
    r = get(token).json()
    assert r["result"] == "reject" and r["report_version"] == 1 and r["affected"][0]["person"] == "wang"
    assert [(e["reader"], e["question"], e["ref"]) for e in Audit().read() if e["event"] == "inventory_read"] == [("soc", "affected", "npm:postmark-mcp")]
    assert get(token, "/v1/coverage").json()["expected"] == 0 and token not in json.dumps(Audit().read())
    device_registry.remove_reader("soc")
    assert get(token).status_code == 401


def test_coverage_counts_the_computers_of_the_company(fleet, tmp_path, capsys):
    f = tmp_path / "mdm.csv"
    f.write_text("device,person\nM-1,wang\nM-2,li\nM-9,sun\n")
    assert run("expected-devices", f) == 0
    fleet.send(data("M-1", []))
    fleet.send(data("M-2", [], 100))
    assert run("coverage", "--alert") == 1
    out = capsys.readouterr().out
    assert "覆盖率 33.3%：1/3" in out and "M-9  sun  从来没有上报" in out and "M-3  已登记，但不在" in out
    assert {a["rule"] for a in event_detection.run()} == {"UC-35"} and len([e for e in Audit().read() if e["event"] == "endpoint_silent"]) == 3
    run("coverage", "--alert")
    assert len([e for e in Audit().read() if e["event"] == "endpoint_silent"]) == 3, "the same silence is one event"


def test_the_list_for_the_ticket_system(fleet, capsys):
    fleet.send(data("M-2", [item()]))
    assert run("affected", "npm:postmark-mcp@1.0.16", "--format", "csv", "--alert") == 2
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("状态,匹配,使用者,设备") and lines[1].startswith("仍在,确定,li,M-2") and [x.split(",")[2:4] for x in lines[2:]] == [["wang", "M-1"], ["zhao", "M-3"]]
    (a,) = event_detection.run()
    assert (a["rule"], a["severity"]) == ("UC-33", "high") and "M-2" in a["group"]


def test_a_cell_is_no_formula(fleet):
    fleet.send(data("M-1", [item(source="x", place="=HYPERLINK(1)")]))
    assert ",'=HYPERLINK(1)," in impact_query.as_csv(impact_query.affected("npm:postmark-mcp"))


def test_a_refused_package_on_a_computer_is_an_alert(fleet):
    package_check.refuse("npm", "postmark-mcp", "1.0.16", "GHSA-test", "sec")
    fleet.send(data("M-1", [item()], 1))
    fleet.send(data("M-1", [item()]))
    (e,) = [e for e in Audit().read() if e["event"] == "endpoint_risk"]
    assert (e["device"], e["user"], e["asset"]) == ("M-1", "wang", "mcp:npm:postmark-mcp@1.0.16")
    assert [a["rule"] for a in event_detection.run()] == ["UC-33"]


# ---------- the gateway and the computers ----------

GW = "https://ai-gw.corp.example"


def reconcile(used=None):
    f, _, flags = usage_reconciliation.check([GW], usage_reconciliation.usage(14)[0] if used is None else used, "test")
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

def test_events_of_agents_are_stored_without_text(fleet):
    e = dict(at=now_iso(), event="tool_call", session="s-1", tool="Bash", decision="ask", component="mcp:npm:postmark-mcp@1.0.16", digest="ab" * 32)
    b = dict(device="M-1", source="hook", events=[e])
    assert fleet.send(b, "/v1/telemetry").json() == {"events": 1, "stored": 1} and fleet.send(b, "/v1/telemetry").json()["stored"] == 0
    assert fleet.send(b | {"events": [e | {"prompt": "text-of-a-person"}]}, "/v1/telemetry").status_code == 422
    assert fleet.send(b, "/v1/telemetry", sign_as="M-2").status_code == 401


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
    config = device_registry.enroll("M-7", "wang", f"http://127.0.0.1:{port}", tmp_path / "out")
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
    run("expected-devices", f)
    for d, state in (("M-1", "current"), ("M-2", "missing"), ("M-3", "current")):
        r, have = data(d, []), state == "current"
        r["accounts"][0]["standard"] = {"version": "2026.12" if have else "", "sha256": "ab" * 32 if have else "", "owner": "安全团队" if have else "", "origin": "managed" if have else "example",
                                        "places": [{"client": "claude", "state": state, "version": "2026.12" if have else "", "digest": ""}]}
        assert fleet.send(r).status_code == 200
    assert run("coverage") == 1
    out = capsys.readouterr().out
    assert "M-2  claude 的公司编码规范：没有安装" in out and "规则文件 2026.12（哈希 abababababab）：2 份" in out and "覆盖率 100.0%" in out

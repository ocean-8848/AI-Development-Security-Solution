"""The list of computers from a simulated Jamf Pro, and the examples that run on the computer. No real Jamf was used."""
import json
import subprocess
import sys
import threading
import time
from argparse import ArgumentParser
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from endpoint_inventory import device_directory, device_registry, endpoint_collector, inventory_command
from human_approval import reviewers
from inspection_runtime.state_store import now_iso
from tool_testing.people import somebody
from tool_testing.places import TOOLS

SECRET = "value-of-the-client-secret"


def computer(n, serial=None, user="wang", managed=True):
    return {"id": str(n), "general": {"remoteManagement": {"managed": managed}}, "hardware": {"serialNumber": f"SER{n}" if serial is None else serial}, "userAndLocation": {"username": user}}


@pytest.fixture
def mdm():
    """Answers like the public reference of the API says."""
    class H(BaseHTTPRequestHandler):
        rows, total, seen, page_code = [computer(1)], None, [], 200

        def answer(self, code, d):
            body = json.dumps(d).encode()
            self.send_response(code)
            self.send_header("Location", "http://127.0.0.1:1/") if code == 302 else None
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            q = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
            ok = self.path == device_directory.TOKEN_PATH and q == {"grant_type": ["client_credentials"], "client_id": ["id"], "client_secret": [SECRET]}
            self.answer(200 if ok else 401, {"access_token": "tok", "expires_in": 60} if ok else {"error": SECRET})

        def do_GET(self):
            u = urlsplit(self.path)
            q = parse_qs(u.query)
            H.seen.append(u.path)
            assert self.headers["Authorization"] == "Bearer tok" and q["section"] == ["GENERAL", "HARDWARE", "USER_AND_LOCATION"]
            at, size = int(q["page"][0]), int(q["page-size"][0])
            self.answer(H.page_code, {"totalCount": H.total if H.total is not None else len(H.rows), "results": H.rows[at * size:(at + 1) * size]})

        def log_message(self, *a):
            pass
    s = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    H.url = f"http://127.0.0.1:{s.server_port}"
    yield H
    s.shutdown()


def run(*argv):
    p = ArgumentParser()
    inventory_command.arguments(p)
    a = p.parse_args([str(x) for x in argv])
    return a.fn(a)


def test_every_page_is_read(mdm):
    mdm.rows = [computer(n) for n in range(250)]
    found, notes = device_directory.jamf(mdm.url, "id", SECRET)
    assert len(found) == 250 and not notes and mdm.seen[-3:] == [device_directory.INVENTORY_PATH] * 3


def test_what_does_not_count_is_said(mdm):
    mdm.rows = [computer(1), computer(2, managed=False), computer(3, serial=""), computer(4, user=""), computer(5, user="li@corp.example")]
    found, notes = device_directory.jamf(mdm.url, "id", SECRET)
    assert found == {"SER1": "wang", "SER4": "unassigned", "SER5": "li"} and len(notes) == 3


def test_an_incomplete_list_is_not_used(mdm):
    device_registry.replace({"OLD": "wang"}, somebody("admin"))
    mdm.total = 9
    with pytest.raises(RuntimeError, match="不完整"):
        device_directory.jamf(mdm.url, "id", SECRET)
    assert list(device_registry.devices()) == ["OLD"]


def test_errors_do_not_show_the_secret(mdm):
    with pytest.raises(RuntimeError) as e:
        device_directory.jamf(mdm.url, "id", SECRET + "x")
    assert "401" in str(e.value) and SECRET not in str(e.value)
    mdm.page_code = 302
    with pytest.raises(RuntimeError, match="302"):  # the token does not go to another address
        device_directory.jamf(mdm.url, "id", SECRET)
    with pytest.raises(ValueError, match="https"):
        device_directory.jamf("http://jamf.example", "id", SECRET)


def test_the_command(mdm, monkeypatch, capsys):
    with pytest.raises(reviewers.PeopleError, match="终端"):
        run("expected-devices", "--by", somebody("admin"), "--jamf", mdm.url)
    monkeypatch.setattr(reviewers, "login", reviewers.get)
    with pytest.raises(ValueError, match="JAMF_CLIENT_ID"):
        run("expected-devices", "--by", somebody("admin"), "--jamf", mdm.url)
    monkeypatch.setenv("JAMF_CLIENT_ID", "id"), monkeypatch.setenv("JAMF_CLIENT_SECRET", SECRET)
    assert run("expected-devices", "--by", somebody("admin"), "--jamf", mdm.url) == 0 and device_registry.devices()["SER1"]["expected"]
    assert SECRET not in "".join(capsys.readouterr())
    with pytest.raises(RuntimeError, match="API 路径"):
        run("expected-devices", "--by", somebody("admin"), "--jamf", mdm.url, "--token-path", "/api/oauth/token")
    with pytest.raises(ValueError):
        run("expected-devices", "--by", somebody("admin"))


# ---------- on the computer ----------

def test_the_status_file_holds_times_and_hosts_only(tmp_path):
    d = {"collected": now_iso(), "accounts": [{"items": [{"kind": "endpoint", "name": n} for n in ("localhost", "relay.example.net")] + [{"kind": "skill", "name": "private"}]}]}
    endpoint_collector.note(tmp_path / "status.json", d)
    s = json.loads((tmp_path / "status.json").read_text())
    assert set(s) == {"sent", "hosts"} and s["hosts"] == ["relay.example.net"] and not list(tmp_path.glob("*.new"))


@pytest.mark.skipif(sys.platform != "darwin", reason="the scripts use plutil of macOS")
def test_the_extension_attributes(tmp_path):
    f = tmp_path / "status.json"

    def ask(name, **env):
        r = subprocess.run([str(TOOLS / f"deploy/workstation/jamf/extension-attribute-{name}.sh")], capture_output=True, text=True, env={"INVENTORY_STATUS": str(f), "LC_ALL": "en_US.UTF-8", **env})
        assert r.returncode == 0 and r.stdout.startswith("<result>") and r.stdout.endswith("</result>\n"), r
        return r.stdout[8:-10]
    assert (ask("report-age"), ask("model-address")) == ("-1", "未知")
    f.write_text("{ broken")
    assert (ask("report-age"), ask("model-address")) == ("-1", "未知")

    def write(hosts, ago):
        endpoint_collector.note(f, {"collected": now_iso(time.time() - ago * 3600), "accounts": [{"items": [{"kind": "endpoint", "name": h} for h in hosts]}]})
    write([], 0)
    assert (ask("report-age"), ask("model-address")) == ("0", "正常")
    write(["ai-gw.corp.example", "relay.example.net", "x.example"], 50.5)
    assert (ask("report-age"), ask("model-address")) == ("50", "外部地址：relay.example.net、x.example")
    assert ask("model-address", INVENTORY_GATEWAYS="ai-gw.corp.example relay.example.net x.example") == "正常"


def test_the_policy_script_needs_the_python_of_the_company(tmp_path):
    script = str(TOOLS / "deploy/workstation/jamf/run-collector.sh")
    assert subprocess.run([script, "/", "mac", "wang"], capture_output=True).returncode == 1
    (tmp_path / "endpoint-collector.pyz").write_text("import sys; print(sys.argv[1:])")
    r = subprocess.run([script, "/", "mac", "wang", sys.executable], capture_output=True, text=True, env={"INVENTORY_TEST_DIR": str(tmp_path)})
    assert "--send" in r.stdout and "--status" in r.stdout, r

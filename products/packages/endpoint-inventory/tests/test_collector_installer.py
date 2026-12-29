"""The example for MDM, run against a directory in place of the real root. Nothing is started, and no real MDM was used."""
import json
import os
import plistlib
import shutil
import socket
import subprocess
import sys
import time
import urllib.request

import pytest

from endpoint_inventory import collector_health, collector_package, device_registry
from tool_testing.people import somebody
from tool_testing.places import TOOLS

TOOL = TOOLS / "deploy/workstation/collector/install-collector.sh"


@pytest.fixture
def install(tmp_path):
    collector_package.build(tmp_path / "c.pyz")
    conf = device_registry.enroll("M-1", "wang", "https://inv.corp.example", tmp_path / "out", somebody("admin"))
    root = tmp_path / "root"
    return root, lambda py=sys.executable: subprocess.run(["sh", str(TOOL), str(tmp_path / "c.pyz"), str(conf), py], env={**os.environ, "INVENTORY_TEST_ROOT": str(root)}, capture_output=True, text=True)


def test_the_files_and_their_rights(install):
    root, run = install
    for _ in range(2):
        r = run()
        assert r.returncode == 0, r.stderr
    base = root / "Library/Application Support/EndpointInventory"
    assert (base / "device.json").stat().st_mode & 0o777 == 0o600 and (base / "endpoint-collector.pyz").stat().st_mode & 0o777 == 0o644
    p = plistlib.loads((root / "Library/LaunchDaemons/com.example.endpoint-collector.plist").read_bytes())
    assert p["ProgramArguments"][:3] == [sys.executable, "-I", "-S"] and p["ProgramArguments"][-1] == "--send" and p["StartInterval"] == 21600
    for path in p["ProgramArguments"][3:6:2]:
        assert not path.startswith("/") or (root / path.lstrip("/")).is_file()


def test_a_relative_or_missing_python_is_refused(install):
    root, run = install
    assert run("python3").returncode == 1 and run("/nonexistent/python3").returncode == 1 and not root.exists()


# ---------- the policy of Jamf: a new computer enrolls itself ----------

@pytest.fixture
def center():
    """The real service in a process of its own."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = subprocess.Popen([sys.executable, "-c", "from endpoint_inventory.cli import main; main()", "serve", "--port", str(port)], stdout=subprocess.PIPE, text=True)
    server.stdout.readline()
    for _ in range(100):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5).close()
            break
        except OSError:
            time.sleep(0.1)
    yield f"http://127.0.0.1:{port}"
    server.terminate()
    server.wait(10)


@pytest.fixture
def policy(tmp_path, center):
    root = tmp_path / "root"
    folder = root / "Library/Application Support/EndpointInventoryInstall"
    folder.mkdir(parents=True)
    collector_package.build(folder / "endpoint-collector.pyz")
    for x in ("install-collector.sh", "endpoint-collector.plist"):
        shutil.copy(TOOL.parent / x, folder)
    device_registry.expect("device,person\nSER1,wang\n", somebody("admin"))
    env = {**os.environ, "ADSS_ROOT": str(root), "INVENTORY_TEST_ROOT": str(root), "INVENTORY_TEST_SERIAL": "SER1"}

    def run(token, mode="", **more):
        return subprocess.run(["sh", str(TOOLS / "deploy/workstation/jamf/install-collector-policy.sh"), "/", "mac", "wang", center, token, sys.executable, mode], env=env | more, capture_output=True, text=True)
    return root, run


def send(root):
    base, home = root / "Library/Application Support/EndpointInventory", root / "home"
    home.mkdir(exist_ok=True)
    return subprocess.run([sys.executable, "-I", "-S", str(base / "endpoint-collector.pyz"), "--config", str(base / "device.json"), "--home", str(home), "--send"], capture_output=True, text=True, env={})


def test_from_a_new_computer_to_its_first_report(policy):
    root, run = policy
    conf = root / "Library/Application Support/EndpointInventory/device.json"
    assert run("enr_wrong").returncode == 1 and not conf.exists() and not list((root / "Library").glob("LaunchDaemons/*.plist"))
    token = device_registry.issue_batch("first", 10, 1, somebody("admin"))
    assert run(token, INVENTORY_TEST_SERIAL="STRANGE").returncode == 1, "not a computer of the company"
    r = run(token)
    assert r.returncode == 0 and token not in r.stdout + r.stderr, r.stderr
    assert conf.stat().st_mode & 0o777 == 0o600 and send(root).returncode == 0 and device_registry.devices()["SER1"]["state"] == "fresh"
    said = lambda: (collector_health.unconfirmed(device_registry.devices()), {x["source"] for x in collector_health.versions(device_registry.devices())})
    assert said() == ({"SER1"}, {"unconfirmed"}), "nobody has registered the collector yet"
    collector_health.approve(root / "Library/Application Support/EndpointInventoryInstall/endpoint-collector.pyz", somebody("admin"))
    assert send(root).returncode == 0 and said() == (set(), {"confirmed"})
    before = conf.read_bytes()
    assert run("").returncode == 0 and conf.read_bytes() == before, "an upgrade needs no token and keeps the credential"


def test_a_credential_that_does_not_work_any_more_is_renewed(policy, tmp_path):
    root, run = policy
    assert run(device_registry.issue_batch("first", 10, 1, somebody("admin"))).returncode == 0
    device_registry.revoke("SER1", somebody("admin"))
    assert send(root).returncode == 3
    conf = root / "Library/Application Support/EndpointInventory/device.json"
    before = conf.read_bytes()
    assert run("enr_wrong", "renew").returncode == 1 and conf.read_bytes() == before
    device_registry.issue_tokens(tmp_path / "t.csv", 1, somebody("admin"), ("SER1",))
    assert run((tmp_path / "t.csv").read_text().strip().rpartition(",")[2], "renew").returncode == 0 and send(root).returncode == 0


def test_a_failure_of_the_collector_is_seen_in_the_center(policy):
    root, run = policy
    assert run(device_registry.issue_batch("first", 10, 1, somebody("admin"))).returncode == 0
    base = root / "Library/Application Support/EndpointInventory"
    code = f"import sys; sys.path.insert(0, {str(base / 'endpoint-collector.pyz')!r}); from endpoint_inventory import endpoint_collector as c\ndef broken(*a): raise PermissionError('/Users/wang/secret')\nc.report = broken; sys.exit(c.main(['--config', {str(base / 'device.json')!r}, '--send']))"
    assert subprocess.run([sys.executable, "-I", "-S", "-c", code], capture_output=True, env={}).returncode == 3
    (x,) = collector_health.troubles(device_registry.devices())
    assert x["kind"] == "error" and x["note"].startswith("PermissionError") and "secret" not in str(x)


def test_nothing_that_another_user_can_change_is_run(policy):
    root, run = policy
    (root / "Library/Application Support/EndpointInventoryInstall/install-collector.sh").chmod(0o777)
    r = run("x")
    assert r.returncode == 1 and "其他用户可写" in r.stderr


def test_uninstall_leaves_nothing(policy):
    root, run = policy
    assert run(device_registry.issue_batch("first", 10, 1, somebody("admin"))).returncode == 0
    go = lambda: subprocess.run(["sh", str(TOOLS / "deploy/workstation/collector/uninstall-collector.sh")], env={**os.environ, "INVENTORY_TEST_ROOT": str(root)}, capture_output=True, text=True)
    assert go().returncode == 0 == go().returncode and not [p for p in root.rglob("*") if p.is_file()]


def test_a_place_for_certificates_is_kept_and_not_used(install, tmp_path):
    (f := tmp_path / "d.json").write_text(json.dumps({"device": "M-1", "server": "https://x.example", "credential": "00", "client_certificate": "keychain:EndpointInventory"}))
    f.chmod(0o600)
    r = subprocess.run([sys.executable, "-I", "-S", str(tmp_path / "c.pyz"), "--config", str(f), "--home", str(tmp_path), "--send"], capture_output=True, text=True, env={})
    assert r.returncode == 3 and "还没有实现" in r.stderr

"""The example for MDM, run against a directory in place of the real root. Nothing is started, and no real MDM was used."""
import os
import plistlib
import subprocess
import sys

import pytest

from endpoint_inventory import collector_package, device_registry
from tool_testing.people import somebody
from tool_testing.places import TOOLS

TOOL = TOOLS / "deploy/install-collector.sh"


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

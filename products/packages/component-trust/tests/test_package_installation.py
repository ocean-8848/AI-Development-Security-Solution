"""K04: arguments of an MCP server, redirects of a download, file rights and parallel writes of the lock file. Each attack here used to work. The normal use beside it must still pass."""

import stat
import threading
import urllib.request

import pytest

from component_trust import package_fetch, quarantined_install
from inspection_runtime import bounded_download
from inspection_runtime.data_types import home
from inspection_runtime.state_store import emit
from tool_testing.replacing import replace_everywhere


# ---------- K04: MCP arguments, redirects, file rights, concurrent lock writes ----------

@pytest.mark.parametrize("name,server", [
    ("--transport", {"url": "https://example.com/mcp"}),
    ("-x", {"command": "npx", "args": []}),
    ("ok", {"url": "--header=x"}),
    ("ok", {"url": "http://example.com/mcp"}),
    ("ok", {"url": "https://example.com/ mcp"}),
    ("ok", {"command": "--evil", "args": []}),
    ("ok", {"command": "", "args": []}),
])
def test_mcp_name_and_url_cannot_become_options(name, server, monkeypatch):
    ran = []
    monkeypatch.setattr(quarantined_install.subprocess, "run", lambda cmd, *a, **k: ran.append(cmd))
    monkeypatch.setattr(quarantined_install, "scan_mcp", lambda *a, **k: pytest.fail("scanned an invalid server"))
    with pytest.raises(quarantined_install.InstallError):
        quarantined_install.install_mcp(name, server, "claude", "user", "off", False)
    assert not ran


def test_valid_mcp_server_is_installed_as_before(monkeypatch):
    from inspection_runtime.data_types import Report
    ran = []
    monkeypatch.setattr(quarantined_install.subprocess, "run", lambda cmd, *a, **k: ran.append(cmd) or type("R", (), {"returncode": 0})())
    monkeypatch.setattr(quarantined_install, "scan_mcp", lambda *a, **k: (Report(target="x", kind="mcp", digest="d"), {}))
    replace_everywhere(monkeypatch, quarantined_install, "show", lambda r: None)
    quarantined_install.install_mcp("docs-search", {"url": "https://mcp.example.com/mcp"}, "claude", "user", "off", False)
    assert ran == [["claude", "mcp", "add", "--scope", "user", "--transport", "http", "docs-search", "https://mcp.example.com/mcp"]]


@pytest.mark.parametrize("target", ["http://169.254.169.254/latest/meta-data/", "https://evil.example/pkg.tgz", "http://pypi.org/simple/"])
def test_redirect_out_of_the_registries_is_refused(target):
    h = bounded_download._Redirects()
    req = urllib.request.Request("https://pypi.org/pypi/x/json")
    with pytest.raises(package_fetch.PackageError):
        h.redirect_request(req, None, 302, "Found", {}, target)


def test_state_files_are_private():
    emit("x", "test")
    quarantined_install.lock_put("skill:a", {"digest": "d"})
    for name in ("audit.jsonl", "lock.json", "adss.db"):
        p = home() / name
        if p.exists():
            assert stat.S_IMODE(p.stat().st_mode) & 0o077 == 0, name
    assert stat.S_IMODE(home().stat().st_mode) == 0o700


def test_parallel_lock_writes_keep_every_entry():
    errors = []

    def put(i):
        try:
            quarantined_install.lock_put(f"skill:s{i}", {"digest": str(i)})
        except Exception as e:  # noqa: BLE001 - the test reports any failure
            errors.append(e)
    threads = [threading.Thread(target=put, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors and len(quarantined_install.lock_load()) == 20
    assert not list(home().glob("lock.json.*.tmp"))

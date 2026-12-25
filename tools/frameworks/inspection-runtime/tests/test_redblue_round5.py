"""Red-blue round 5: each attack the red team reproduced, and the normal use the fix must still let through."""
import stat
import urllib.request

import pytest

from inspection_runtime import bounded_download
from inspection_runtime.data_types import home
from inspection_runtime.state_store import emit


# ---------- 5. K04: MCP arguments, redirects, file rights, concurrent lock writes ----------

def test_redirect_inside_the_registries_is_followed():
    h = bounded_download._Redirects()
    req = urllib.request.Request("https://pypi.org/pypi/x/json")
    new = h.redirect_request(req, None, 302, "Found", {}, "https://files.pythonhosted.org/packages/x.whl")
    assert new.full_url == "https://files.pythonhosted.org/packages/x.whl"


def test_get_uses_the_checking_redirect_handler(monkeypatch):
    seen = []
    real = urllib.request.build_opener

    def spy(*handlers):
        seen.extend(handlers)
        raise RuntimeError("no network in tests")
    monkeypatch.setattr(urllib.request, "build_opener", spy)
    with pytest.raises(RuntimeError):
        bounded_download.download("https://pypi.org/pypi/x/json", 10)
    assert bounded_download._Redirects in seen
    monkeypatch.setattr(urllib.request, "build_opener", real)


def test_old_wide_files_are_tightened():
    p = home() / "audit.jsonl"
    emit("x", "test")
    p.chmod(0o644)
    home().chmod(0o755)
    emit("y", "test")
    assert stat.S_IMODE(p.stat().st_mode) == 0o600 and stat.S_IMODE(home().stat().st_mode) == 0o700

"""Downloads follow a redirect only to another registry. Each attack here used to work. The normal use beside it must still pass."""

import urllib.request

import pytest

from inspection_runtime import bounded_download


# ---------- K04: MCP arguments, redirects, file rights, concurrent lock writes ----------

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

"""Download from a public package registry: https only, known hosts only, on every hop, and never more than a limit."""
from __future__ import annotations

import urllib.parse
import urllib.request

_HOSTS = {"registry.npmjs.org", "pypi.org", "files.pythonhosted.org"}


class PackageError(RuntimeError):
    pass


def _check(url: str) -> None:
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or u.hostname not in _HOSTS:
        raise PackageError(f"不允许的下载地址：{u.hostname}")


class _Redirects(urllib.request.HTTPRedirectHandler):
    """A redirect is a new request: every hop must again be https to an allowed registry host."""
    max_redirections = 5

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check(urllib.parse.urljoin(req.full_url, newurl))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url: str, limit: int) -> bytes:
    _check(url)
    opener = urllib.request.build_opener(_Redirects)
    with opener.open(urllib.request.Request(url, headers={"User-Agent": "adss-scan"}), timeout=20) as r:
        _check(r.geturl())
        data = r.read(limit + 1)
    if len(data) > limit:
        raise PackageError("下载内容过大")
    return data

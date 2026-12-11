"""Fetch a published package into quarantine without running it, so its code can be scanned."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from .models import Finding, Severity

MAX_DOWNLOAD = 50_000_000
MAX_UNPACKED = 200_000_000
NEW_DAYS = 30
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


def _get(url: str, limit: int) -> bytes:
    _check(url)
    opener = urllib.request.build_opener(_Redirects)
    with opener.open(urllib.request.Request(url, headers={"User-Agent": "adss-scan"}), timeout=20) as r:
        _check(r.geturl())
        data = r.read(limit + 1)
    if len(data) > limit:
        raise PackageError("下载内容过大")
    return data


def _safe(name: str) -> bool:
    p = PurePosixPath(name)
    return not p.is_absolute() and ".." not in p.parts


def _unpack(data: bytes, filename: str, dest: Path) -> None:
    total = 0
    if filename.endswith((".whl", ".zip")):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for i in z.infolist():
                total += i.file_size
                if total > MAX_UNPACKED or not _safe(i.filename):
                    raise PackageError("压缩包异常")
            z.extractall(dest)
    else:
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            for m in t:
                total += m.size
                if total > MAX_UNPACKED or not _safe(m.name):
                    raise PackageError("压缩包异常")
                t.extract(m, dest, filter="data")


def fetch(eco: str, name: str, version: str | None, dest: Path) -> tuple[str, str, list[Finding]]:
    """Return (resolved version, sha256, reputation findings). Code is unpacked to dest, never executed."""
    if not re.fullmatch(r"(@[\w.-]+/)?[\w.-]+", name):
        raise PackageError("包名无效，或不是公共仓库中的包")
    ref = f"{eco}:{name}"
    try:
        if eco == "npm":
            meta = json.loads(_get(f"https://registry.npmjs.org/{name.replace('/', '%2F')}", 80_000_000))
            version = version or meta["dist-tags"]["latest"]
            dist = meta["versions"][version]["dist"]
            url, created = dist["tarball"], meta["time"]["created"]
            algo, want = dist["integrity"].split()[0].split("-", 1)
            check = lambda d: base64.b64encode(hashlib.new(algo, d).digest()).decode() == want
        else:
            meta = json.loads(_get(f"https://pypi.org/pypi/{name}/json", 80_000_000))
            version = version or meta["info"]["version"]
            files = meta["releases"][version]
            pick = next((f for f in files if f["packagetype"] == "sdist"), files[0])
            url = pick["url"]
            created = min(f["upload_time_iso_8601"] for r in meta["releases"].values() for f in r)
            check = lambda d: hashlib.sha256(d).hexdigest() == pick["digests"]["sha256"]
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return version or "", "", [Finding("P002", Severity.HIGH, "公共仓库中不存在这个包（可能是编造或抢注目标）", ref, 1, name, "SCM-10")]
        raise PackageError(f"仓库返回 {e.code}") from e
    except (KeyError, IndexError, ValueError, OSError) as e:
        raise PackageError(f"无法读取包信息：{type(e).__name__}") from e
    out = []
    age = (datetime.now(timezone.utc) - datetime.fromisoformat(created.replace("Z", "+00:00"))).days
    if age < NEW_DAYS:
        out.append(Finding("P003", Severity.MEDIUM, f"包首次发布不足 {NEW_DAYS} 天", ref, 1, f"{age} 天", "SCM-10"))
    try:
        data = _get(url, MAX_DOWNLOAD)
        if not check(data):
            raise PackageError("哈希与仓库声明不一致")
        _unpack(data, url, dest)
    except (OSError, tarfile.TarError, zipfile.BadZipFile) as e:
        raise PackageError(f"无法下载或解包：{type(e).__name__}") from e
    return version, hashlib.sha256(data).hexdigest(), out

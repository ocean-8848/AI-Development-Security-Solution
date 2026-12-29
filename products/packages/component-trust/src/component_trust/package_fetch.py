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
import zlib
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from .archive_paths import stays_inside
from inspection_runtime.bounded_download import PackageError, download
from inspection_runtime.data_types import Finding, Severity

MAX_DOWNLOAD = 50_000_000
MAX_UNPACKED = 200_000_000
NEW_DAYS = 30
MAX_FILES = 6  # archives of one version: the source, the general wheel, and some for one platform
SOURCES = {"npm": "https://registry.npmjs.org", "pypi": "https://pypi.org"}


def _unpack(data: bytes, filename: str, dest: Path) -> None:
    total = 0
    if filename.endswith((".whl", ".zip")):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for i in z.infolist():
                total += i.file_size
                if total > MAX_UNPACKED or not stays_inside(i.filename):
                    raise PackageError("压缩包异常")
            z.extractall(dest)
    else:
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            for m in t:
                total += m.size
                if total > MAX_UNPACKED or not stays_inside(m.name):
                    raise PackageError("压缩包异常")
                t.extract(m, dest, filter="data")


def _checked_unpack(data: bytes, url: str, dest: Path) -> None:
    try:
        _unpack(data, url, dest)
    except (OSError, EOFError, RuntimeError, NotImplementedError, ValueError, tarfile.TarError, zipfile.BadZipFile, zlib.error) as e:
        if isinstance(e, PackageError):
            raise
        raise PackageError(f"无法下载或解包：{type(e).__name__}") from e


def _get(url: str, limit: int) -> bytes:
    try:
        return download(url, limit)
    except OSError as e:
        raise PackageError(f"无法下载或解包：{type(e).__name__}") from e


def _other_archives(files: list[dict], left: int, dest: Path) -> int:
    """Unpack the other archives of a PyPI version, each in its own directory, so that none hides another. Returns how many were left out."""
    skipped = 0
    for i, f in enumerate(files, 1):
        if i >= MAX_FILES or (f.get("size") or MAX_DOWNLOAD) > left:
            skipped += 1
            continue
        body = _get(f["url"], left)
        if hashlib.sha256(body).hexdigest() != f["digests"]["sha256"]:
            raise PackageError("哈希与仓库声明不一致")
        left -= len(body)
        _checked_unpack(body, f["url"], dest / f"{i}-{PurePosixPath(f['filename']).name}")
    return skipped


def fetch(eco: str, name: str, version: str | None, dest: Path) -> tuple[str, str, list[Finding]]:
    """Return (resolved version, sha256, reputation findings). Code is unpacked to dest, never executed."""
    if not re.fullmatch(r"(@[\w.-]+/)?[\w.-]+", name):
        raise PackageError("包名无效，或不是公共仓库中的包")
    ref = f"{eco}:{name}"
    try:
        if eco == "npm":
            meta = json.loads(download(f"{SOURCES['npm']}/{name.replace('/', '%2F')}", 80_000_000))
            version = version or meta["dist-tags"]["latest"]
            dist = meta["versions"][version]["dist"]
            url, created = dist["tarball"], meta["time"]["created"]
            algo, want = dist["integrity"].split()[0].split("-", 1)
            check = lambda d: base64.b64encode(hashlib.new(algo, d).digest()).decode() == want
        else:
            meta = json.loads(download(f"{SOURCES['pypi']}/pypi/{name}/json", 80_000_000))
            version = version or meta["info"]["version"]
            # pip and uv install a wheel when one fits, and the newest wheel need not match the source archive
            files = sorted(meta["releases"][version], key=lambda f: (f["packagetype"] != "sdist", not f["filename"].endswith("-any.whl"), f.get("size") or 0))
            pick = files[0]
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
    data = _get(url, MAX_DOWNLOAD)
    if not check(data):
        raise PackageError("哈希与仓库声明不一致")
    several = eco != "npm" and len(files) > 1
    _checked_unpack(data, url, dest / f"0-{PurePosixPath(files[0]['filename']).name}" if several else dest)
    if several and (skipped := _other_archives(files[1:], MAX_DOWNLOAD - len(data), dest)):
        out.append(Finding("P004", Severity.MEDIUM, "同一版本的部分安装文件没有审查", ref, 1, f"{len(files)} 个中有 {skipped} 个", "SCM-03"))
    return version, hashlib.sha256(data).hexdigest(), out

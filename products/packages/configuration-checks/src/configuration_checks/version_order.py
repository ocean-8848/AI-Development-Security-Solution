"""K26 the order of version numbers: PyPI rules (pep440) and the rules of npm, Go and Git tags (semver)."""
from __future__ import annotations

import re
from functools import cache

PEP440 = re.compile(r"v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d*))?(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?"
                    r"(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+[a-z0-9._-]+)?", re.I)
SEMVER = re.compile(r"[vb]?(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?")


def release(text: str) -> tuple[int, ...]:
    out = [int(x) for x in text.split(".")]
    while len(out) > 1 and not out[-1]:
        out.pop()
    return tuple(out)


@cache
def key(version: str, order: str) -> tuple | None:
    """A sort key, or None when this is not a version. The local part (+cu121) is dropped: an advisory is about the public version."""
    if len(version) > 100:
        return None
    if order == "semver":
        if not (m := SEMVER.fullmatch(version)):
            return None
        pre = tuple((0, int(x), "") if x.isdigit() else (1, 0, x) for x in (m[2] or "").split(".") if x)
        return release(m[1]), not pre, pre
    if not (m := PEP440.fullmatch(version)):
        return None
    epoch, number, pre, pre_n, post_n, post, post_m, dev, dev_n = m.groups()
    letter = {"a": 0, "alpha": 0, "b": 1, "beta": 1}.get((pre or "").lower(), 2)
    has_post = post is not None or post_n is not None
    # 1.0.dev1 < 1.0a1.dev1 < 1.0a1 < 1.0rc1 < 1.0 < 1.0.post1.dev1 < 1.0.post1
    pre_key = (letter, int(pre_n or 0)) if pre else (-1, 0) if dev and not has_post else (3, 0)
    return int(epoch or 0), release(number), pre_key, int(post_n or post_m or 0) if has_post else -1, int(dev_n or 0) if dev else float("inf")


NEXT = r"(?:alpha|beta|rc|preview|pre|dev|nightly|canary|next|snapshot|a|b)"
TAG = re.compile(rf"(?:^|[-_])(?:v?(\d+(?:\.\d+){{2,5}}(?:\.post\d+|rc\d+|a\d+|b\d+|\.dev\d+)*)(?:[-.]({NEXT}(?:[-.]?\d+)*)(?![a-z0-9]))?|(b\d{{3,}}))(?![0-9a-z])", re.I)


def tag_version(tag: str, order: str) -> str | None:
    """The version in an image tag: v0.6.0-cu121 → 0.6.0. None for a tag that can move: latest, main, 1, 0.6.

    A suffix that is not a pre-release is a build variant (-cuda, -slim, -fix1) and is compared as the version before it.
    """
    if not (m := TAG.search(tag)):
        return None
    version, pre, build = m.groups()
    if build:
        return build.lower() if order == "semver" else None
    if pre and order == "pep440" and re.match(r"(?i)nightly|canary|next|snapshot", pre):
        pre = "dev0"
    text = f"{version}-{pre}" if pre else version
    return text if key(text, order) else None

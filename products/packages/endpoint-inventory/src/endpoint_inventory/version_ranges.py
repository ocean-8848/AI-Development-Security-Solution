"""K02 The versions that a notice names: one version, or a range as npm or PyPI writes it. The answer for a version on a computer is yes, no, or nobody can say.

npm: `1.2.3`, `^1.2`, `~1.2.3`, `>=1.0.0 <1.0.17`, `1.0.0 - 1.0.16`, `1.x`, `||` between ranges. PyPI: `==`, `!=`, `<`, `<=`, `>`, `>=`, `~=`, `===`, with commas."""
from __future__ import annotations

import re
from collections.abc import Callable

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

FULL = re.compile(r"v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?")
PART = re.compile(r"v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?")
OPERATORS = r"\^|~>?|>=|<=|>|<|="
Key = tuple[int, int, int, tuple]
Answer = Callable[[str], bool | None]
FINAL = ((2,),)  # after every pre-release of the same version


def _key(numbers: tuple[int, int, int], pre: str | None) -> Key:
    """Semantic Versioning, section 11: a number is lower than a word, and a version with a pre-release is lower than the one without."""
    return (*numbers, tuple((0, int(x), "") if x.isdigit() else (1, 0, x) for x in pre.split(".")) if pre else FINAL)


FIRST = ((-1,),)  # before every pre-release: `<2.0.0` that comes from `^1.2.3` leaves out 2.0.0-beta too


def _npm_part(text: str) -> tuple[list[int], str | None]:
    """The numbers that are written, up to the first x, and the pre-release."""
    if not (m := PART.fullmatch(text)):
        raise ValueError(text)
    numbers = []
    for x in m.groups()[:3]:
        if x is None or not x.isdigit():
            break
        numbers.append(int(x))
    return numbers, m[4] if len(numbers) == 3 else None


def _up(numbers: list[int], at: int) -> Key:
    """The first version after everything that has the same numbers up to `at`."""
    n = [*numbers, 0, 0, 0][:3]
    return (*[*n[:at], n[at] + 1, 0, 0][:3], FIRST)


def _npm_bounds(op: str, text: str) -> tuple[Key | None, Key | None]:
    """[from, to) of one comparator. An end that is None is open."""
    numbers, pre = _npm_part(text)
    low = _key(tuple([*numbers, 0, 0, 0][:3]), pre)
    if not numbers:
        if op in (">", "<"):
            raise ValueError(text)
        return None, None
    whole = len(numbers) == 3
    after = (*low, 0) if whole else _up(numbers, len(numbers) - 1)  # a longer tuple is the next one after a full version
    if op == "^":
        at = next((i for i, x in enumerate(numbers) if x), len(numbers) - 1)
        return low, _up(numbers, at)
    if op.startswith("~"):
        return low, _up(numbers, min(1, len(numbers) - 1))
    return {">=": (low, None), ">": (after, None), "<": (None, low if whole else (*low[:3], FIRST)), "<=": (None, after)}.get(op, (low, after))


def _npm(spec: str) -> Answer:
    sets = []
    for part in spec.split("||"):
        part = re.sub(rf"({OPERATORS})\s+", r"\1", part.strip())
        part = re.sub(r"(\S+)\s+-\s+(\S+)", r">=\1 <=\2", part)
        found = []
        for word in re.split(r"[\s,]+", part or "*"):
            m = re.fullmatch(rf"({OPERATORS})?(.+)", word)
            if not m:
                raise ValueError(spec)
            found.append((*_npm_bounds(m[1] or "", m[2]), _npm_part(m[2])))
        sets.append(found)

    def answer(version: str) -> bool | None:
        m = FULL.fullmatch(version.strip())
        if not m:
            return None
        v = _key((int(m[1]), int(m[2]), int(m[3])), m[4])
        hits = [found for found in sets if all((low is None or v >= low) and (high is None or v < high) for low, high, _ in found)]
        if not hits:
            return False
        # npm takes a pre-release only when the range names one of the same version. A notice may mean it all the same, so nobody can say
        return True if not m[4] or any(named[1] and tuple(named[0]) == v[:3] for found in hits for *_, named in found) else None
    return answer


def _pypi(spec: str) -> Answer:
    try:
        wanted = SpecifierSet(spec if re.match(r"[=!<>~]", spec) else f"=={spec}", prereleases=True)
    except InvalidSpecifier:
        raise ValueError(spec) from None

    def answer(version: str) -> bool | None:
        try:
            v = Version(version)
        except InvalidVersion:
            return None
        if wanted.contains(v):
            return True
        # PEP 440: `<2.0` leaves out 2.0rc1, although it comes before 2.0. A notice may mean it all the same, so nobody can say
        return None if v.is_prerelease and all(v < Version(s.version) if s.operator == "<" else s.contains(v, prereleases=True) for s in wanted) else False
    return answer


def _text(spec: str) -> Answer:
    """Only two versions of the same form can differ. A Skill and a local MCP server have a part of their fingerprint as the version, a plugin can have a commit: nobody can say whether that is 1.2.0.
    A word such as `main` or `market` can be the name of something else (`plugin@market`), so another version does not say no."""
    form, wanted = _form(spec)

    def answer(version: str) -> bool | None:
        other, found = _form(version)
        if version == spec:
            return True
        if form != other or form == "word":
            return None
        if form == "number":
            (a, pre), (b, last) = wanted, found
            size = max(len(a), len(b))
            same = pre == last and a + (0,) * (size - len(a)) == b + (0,) * (size - len(b))
            return True if same else None if not pre and len(a) < len(b) and b[:len(a)] == a else False  # 1.2 can mean every 1.2.x
        return form != "address" and (wanted.startswith(found) or found.startswith(wanted))  # a part of a fingerprint is the same one
    return answer


def _form(text: str) -> tuple[str, object]:
    if re.fullmatch(r"[0-9a-f]{16}|[0-9a-f]{64}", text):
        return "fingerprint", text
    if re.fullmatch(r"[0-9a-f]{7,40}", text):
        return "commit", text
    if m := re.fullmatch(r"v?(\d+(?:\.\d+)*)(?:-([\w.-]+))?(?:\+[\w.-]+)?", text):
        return "number", (tuple(map(int, m[1].split("."))), m[2])
    return ("address" if re.fullmatch(r"https?-\d+", text) else "word"), text


def matcher(ecosystem: str, spec: str) -> Answer:
    """`ecosystem`: npm, pypi, or "" for everything that has no registry with rules for versions, such as a plugin. There a range is read as npm does, and any other text has to be the same."""
    if ecosystem == "pypi":
        read = _pypi
    elif ecosystem == "npm" or re.search(r"[\^~<>=*|\s]", spec):
        read = _npm
    else:
        read = _text
    try:
        return read(spec.strip())
    except ValueError:
        raise ValueError(f"看不懂版本 {spec[:60]!r}。npm 写 1.2.3、^1.2.0、~1.2.3 或 \">=1.0.0 <1.0.17\"；PyPI 写 ==1.2、\">=1.0,<2.0\" 或 ~=1.4") from None

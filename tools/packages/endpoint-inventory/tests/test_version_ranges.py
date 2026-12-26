"""The versions of a notice, against the rules that npm and PyPI publish."""
import pytest

from endpoint_inventory.version_ranges import matcher

CASES = [  # ecosystem, range, inside, outside, nobody can say
    ("npm", "1.0.16", "1.0.16 1.0.16+build", "1.0.17", "unpinned next"), ("npm", "^1.2.3", "1.2.3 1.9.0", "1.2.2 2.0.0 2.0.0-beta", "latest 1.3.0-beta"), ("npm", "^0.2.3", "0.2.9", "0.3.0 0.2.2", ""),
    ("npm", "^0.0.3", "0.0.3", "0.0.4", ""), ("npm", "~1.2.3", "1.2.9", "1.3.0", ""), ("npm", "~1", "1.9.9", "2.0.0", ""), ("npm", ">=1.0.0 <1.0.17", "1.0.0 1.0.16", "1.0.17 0.9.0", ""),
    ("npm", ">= 1.0.0 < 1.0.17", "1.0.16", "1.0.17", ""), ("npm", "1.0.0 - 1.0.16", "1.0.0 1.0.16", "1.0.17", ""), ("npm", "1.x", "1.5.0", "2.0.0", ""), ("npm", "1.0.1 || >2.0.0", "1.0.1 2.0.1", "2.0.0 1.0.2", ""),
    ("npm", "<=1.0.0-rc.2", "1.0.0-rc.1 0.1.0", "1.0.0 1.0.0-rc.10", ""), ("npm", ">1", "2.0.0", "1.9.9", ""),
    ("pypi", ">=1.0,<2", "1.0 1.9.9", "2.0 0.9", "2.0rc1 unknown"), ("pypi", "~=1.4", "1.4 1.9", "2.0 1.3", ""), ("pypi", "~=1.4.2", "1.4.9", "1.5", ""), ("pypi", "==1.0", "1.0.0", "1.0.1", ""), ("pypi", "1.0", "1.0", "1.1", "")]


@pytest.mark.parametrize("eco,spec,inside,outside,unknown", CASES)
def test_a_range(eco, spec, inside, outside, unknown):
    of = matcher(eco, spec)
    assert [[of(v) for v in x.split()] for x in (inside, outside, unknown)] == [[True] * len(inside.split()), [False] * len(outside.split()), [None] * len(unknown.split())]


@pytest.mark.parametrize("eco,spec", [("npm", "latest"), ("npm", "^"), ("npm", ">x"), ("npm", "1.2.3.4"), ("pypi", "^1.0"), ("pypi", "latest")])
def test_what_nobody_can_read_is_refused(eco, spec):
    with pytest.raises(ValueError, match="看不懂版本"):
        matcher(eco, spec)


def test_a_word_that_is_no_version_does_not_say_no():
    assert [matcher("", "market")(v) for v in ("market", "1.0.0")] == [True, None]
    assert [matcher("", spec)("1.0.0") for spec in ("1.0.1", "v2", "0a1b2c3d4e5f", "https-443")] == [False] * 4

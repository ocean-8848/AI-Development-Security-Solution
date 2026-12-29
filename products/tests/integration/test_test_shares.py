"""The CI of this repository runs the tests in shares. No test may be in none, and nothing is published before every share and every check has passed."""
import importlib.util
import os
import re

import pytest
import yaml

from tool_testing.places import TOOLS

spec = importlib.util.spec_from_file_location("test_shares", TOOLS / "ci/test_shares.py")
shares = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shares)
JOBS = yaml.safe_load((TOOLS.parent / ".github/workflows/scan-and-publish-handbook.yml").read_text("utf-8"))["jobs"]
PUBLISH = {"pages", "deploy"}


def commands(job: dict) -> str:
    return "\n".join(s.get("run", "") for s in job["steps"])


def test_every_test_file_is_in_one_share():
    there = [os.path.relpath(os.path.join(d, f), TOOLS) for top in ("tests", "frameworks", "packages") for d, _, fs in os.walk(TOOLS / top) for f in fs if re.fullmatch(r"test_.*\.py|.*_test\.py", f)]
    for n in (1, 3, 4):
        assert sorted(f for i in range(1, n + 1) for f in shares.share(i, n)) == sorted(there)
    assert len(there) > 200 and "tests/integration/test_test_shares.py" in there


@pytest.mark.parametrize("number,of", [(0, 4), (5, 4), (1, 0), (10_000, 10_000)])
def test_a_share_that_does_not_exist_is_an_error(number, of):
    with pytest.raises(ValueError):
        shares.share(number, of)


def test_the_workflow_runs_every_share():
    job = JOBS["test"]
    of = {int(x) for x in re.findall(r"test_shares\.py \$\{\{ matrix\.share \}\}/(\d+)", commands(job))}
    assert of == {len(job["strategy"]["matrix"]["share"])} and sorted(job["strategy"]["matrix"]["share"]) == list(range(1, max(of) + 1))


def test_nothing_is_published_before_every_check_has_passed():
    assert set(JOBS["pages"]["needs"]) == set(JOBS) - PUBLISH and JOBS["deploy"]["needs"] == "pages"
    assert not [n for n, j in JOBS.items() if j.get("continue-on-error") or any(s.get("continue-on-error") for s in j["steps"])]
    assert not [n for n in set(JOBS) - PUBLISH if "if" in JOBS[n]]  # a check that is skipped has not passed
    assert "always()" not in JOBS["pages"]["if"]
    have = "\n".join(commands(JOBS[n]) for n in set(JOBS) - PUBLISH)
    for need in ("pytest", "check_isolation.py", "component-trust scan", "check.mjs", "git status --porcelain", "check.selftest.mjs"):
        assert need in have

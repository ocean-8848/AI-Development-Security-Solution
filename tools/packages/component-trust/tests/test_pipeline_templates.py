"""The two examples for a pipeline in deploy/: they run as they are written, with a stand-in for the program, and a job is green only after a pass."""
import re
import subprocess

import pytest
import yaml

from tool_testing.places import TOOLS

GITHUB, GITLAB = TOOLS / "deploy/integrations/github/github-component-scan.yml", TOOLS / "deploy/integrations/gitlab/gitlab-component-scan.yml"


def script(file) -> str:
    doc = yaml.safe_load(file.read_text("utf-8"))
    if file == GITHUB:
        return next(s["run"] for s in doc["jobs"]["component-scan"]["steps"] if "run" in s)
    return "\n".join(doc["component-scan"]["script"])


@pytest.mark.parametrize("file,shell", [(GITHUB, ["bash", "-e"]), (GITLAB, ["sh", "-e"])], ids=["github", "gitlab"])
@pytest.mark.parametrize("codes,want", [("0 0", 0), ("1 1", 1), ("2 2", 2), ("3 3", 3), ("0 3", 3), ("2 0", 2), ("125 125", 125)])
def test_only_a_pass_is_green(tmp_path, file, shell, codes, want):
    first, second = codes.split()
    for name in ("component-trust", "docker"):
        p = tmp_path / "bin" / name
        p.parent.mkdir(exist_ok=True)
        p.write_text(f'#!/bin/sh\necho "$@" >> "$CALLS"\ncase "$*" in *sarif*) echo "{{}}"; exit {second};; esac\nexit {first}\n')
        p.chmod(0o755)
    env = {"PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin", "CALLS": str(tmp_path / "calls"), "RUNNER_TEMP": str(tmp_path), "IMAGE": "x", "HOME": str(tmp_path), "ADSS_HOME": str(tmp_path / "state")}
    r = subprocess.run([*shell, "-c", script(file)], cwd=tmp_path, env=env, capture_output=True, text=True)
    calls = (tmp_path / "calls").read_text().splitlines()
    assert r.returncode == want and len(calls) == 2 and all("scan" in c and "--fail-on review" in c for c in calls), r.stderr


def test_nothing_in_them_turns_a_failure_off_or_moves():
    for f in (GITHUB, GITLAB):
        text = f.read_text("utf-8")
        assert "continue-on-error" not in text and "allow_failure" not in text and "@sha256:" in text
    uses = re.findall(r"uses: (\S+)( # v\d+\.\d+\.\d+)?", GITHUB.read_text("utf-8"))
    assert uses and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u) and v for u, v in uses)
    job = yaml.safe_load(GITHUB.read_text("utf-8"))
    assert job["permissions"] == {"contents": "read"} and "pull_request_target" not in GITHUB.read_text("utf-8")

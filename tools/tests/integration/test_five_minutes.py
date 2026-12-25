"""The first example of tools/README.md, run line by line as it is written there."""
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from tool_testing.places import TOOLS

BLOCK = re.search(r"<!-- five-minutes -->\n```bash\n(.*?)```", (TOOLS / "README.md").read_text("utf-8"), re.S)[1]
# What a line has to print, and its exit code. In the order of the page
WANT = [("export ", 0, ""), ("uv sync", 0, ""), ("component-trust scan samples/malicious", 2, "REJECT"), ("ai-asset-registry add", 0, "AI-AGT-0001"), ("--format json", 0, ""), ("record-check", 0, "已记录"), ("show AI-AGT-0001", 0, "scan")]


@pytest.fixture
def folder(tmp_path):
    """Like tools/, without writing there. `uv run x` starts the installed x, and `uv sync` has nothing to do: test_installed_package.py installs."""
    for d in ("samples", "examples"):
        (tmp_path / d).symlink_to(TOOLS / d)
    (tmp_path / "bin").mkdir()
    uv = tmp_path / "bin/uv"
    uv.write_text(f'#!/bin/sh\n[ "$1" = sync ] && exit 0\n[ "$1" = run ] || exit 9\nshift\nname=$1\nshift\nexec "{Path(sys.executable).parent}/$name" "$@"\n')
    uv.chmod(0o755)
    return tmp_path


def test_the_first_example_works_as_written(folder):
    lines = BLOCK.strip().splitlines()
    assert len(lines) == len(WANT)
    script = "".join(f"{line}\necho \"@@ $?\"\n" for line in lines)
    env = {"PATH": f"{folder / 'bin'}:{os.defpath}", "HOME": str(folder), "LANG": "en_US.UTF-8", "ADSS_LLM_BACKEND": "disabled-in-tests"}
    r = subprocess.run(["bash", "-c", script], cwd=folder, env=env, capture_output=True, text=True, timeout=120)
    parts = re.split(r"@@ (\d+)\n", r.stdout)
    for i, (line, (word, code, said)) in enumerate(zip(lines, WANT, strict=True)):
        assert word in line and int(parts[2 * i + 1]) == code and said in parts[2 * i], (line, parts[2 * i], r.stderr)
    assert (folder / "demo-state/adss.db").exists() and not (folder / ".adss").exists()

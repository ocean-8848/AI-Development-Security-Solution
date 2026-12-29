"""The first example of products/README.md, run line by line as it is written there, by a person who types the passphrase at a terminal.

Only `uv sync` is replaced: test_installed_package.py installs. Everything else is the real uv, the real commands and a new state directory."""
import os
import re
import shutil

import pytest

from tool_testing.places import TOOLS
from tool_testing.typed_answers import at_terminal

BLOCK = re.search(r"<!-- five-minutes -->\n```bash\n(.*?)```", (TOOLS / "README.md").read_text("utf-8"), re.S)[1]
PASS = "a passphrase of the example"
# What a line has to print, its exit code, and what the person types. In the order of the page. The JSON of a scan without the model ends with 1: it asks for a person
WANT = [("export ", 0, "", []), ("uv sync", 0, "", []), ("component-trust scan samples/malicious", 2, "REJECT", []), ("reviewer-directory add me", 0, "恢复码：", [PASS, PASS]),
        ("component-trust package refuse", 0, "", [PASS]), ("component-trust package lookup", 2, "", []), ("ai-asset-registry add", 0, "AI-AGT-0001", []), ("--format json", 1, "", []),
        ("record-check", 0, "已记录", []), ("show AI-AGT-0001", 0, "scan", [])]


@pytest.fixture
def folder(tmp_path):
    """Like products/, without writing there."""
    for d in ("samples", "examples"):
        (tmp_path / d).symlink_to(TOOLS / d)
    (tmp_path / "bin").mkdir()
    uv = tmp_path / "bin/uv"
    uv.write_text(f'#!/bin/sh\n[ "$1" = sync ] && exit 0\nexec "{shutil.which("uv")}" "$@"\n')
    uv.chmod(0o755)
    return tmp_path


def play(folder, lines, answers):
    script = folder / "example.sh"
    script.write_text("".join(f"{line}\necho \"@@ $?\"\n" for line in lines), "utf-8")
    env = {"PATH": f"{folder / 'bin'}:{os.defpath}", "HOME": str(folder), "LANG": "en_US.UTF-8", "ADSS_LLM_BACKEND": "disabled-in-tests", "UV_PROJECT": str(TOOLS), "UV_NO_SYNC": "1", "UV_OFFLINE": "1"}
    r = at_terminal(["bash", script], answers, folder, env)
    parts = re.split(r"@@ (\d+)\n", r.stdout)
    return r, [(parts[i], int(parts[i + 1])) for i in range(0, len(parts) - 1, 2)]


def test_the_first_example_works_as_written(folder):
    lines = BLOCK.strip().splitlines()
    r, done = play(folder, lines, [x for w in WANT for x in w[3]])
    assert len(lines) == len(WANT) == len(done) and not r.stderr, r.stdout
    for line, (word, code, said, _), (printed, got) in zip(lines, WANT, done, strict=True):
        assert word in line and got == code and said in printed, (line, got, printed)
    assert (folder / "demo-state/adss.db").exists() and not (folder / ".adss").exists() and PASS not in r.stdout


def test_the_login_of_the_example_is_a_real_one(folder):
    """With another passphrase, the step that needs a login stops, and says what to do."""
    lines = [x for x in BLOCK.strip().splitlines() if "export " in x or "reviewer-directory" in x or "package refuse" in x]
    _, done = play(folder, lines, [PASS, PASS, "not this passphrase"])
    assert [c for _, c in done] == [0, 0, 3] and "reviewer-directory recover" in done[2][0]

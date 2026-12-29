"""Every file that a page about installing and running names is there. A reader copies the path; a wrong one costs an hour on somebody else's computer."""
import re
import subprocess

import pytest

from tool_testing.places import TOOLS

ROOT = TOOLS.parent
# The page, and the folders from which its paths count, as it says itself
PAGES = {**{p: ("products", "") for p in ("products/README.md", "docs/agent-security.md")},
         **{p.relative_to(ROOT).as_posix(): ("products",) for p in sorted((TOOLS / "packages").glob("*/README.md"))},
         **{p.relative_to(ROOT).as_posix(): ("products",) for p in sorted((TOOLS / "deploy").rglob("*.md"))},
         "products/deploy/services/litellm-gateway/README.md": ("products", "products/deploy/services/litellm-gateway")}  # its steps begin with cd to that folder
TRACKED = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "--cached", "--others", "--exclude-standard"], capture_output=True, text=True, check=True).stdout.split("\0")
TOP = {p.split("/")[0] for p in TRACKED} | {p.split("/")[1] for p in TRACKED if p.startswith("products/") and p.count("/") > 1}
FILE = re.compile(r"(?<![\w/.~<>{}@$*%-])((?:\.{1,2}/)*[\w.-]+(?:/[\w.-]+)*\.(?:sh|plist|cron|py|yaml|yml|json|md|toml|mjs|env|example))(?![\w/*<{-])")


def names(text: str) -> tuple[set[str], set[str]]:
    """(paths of files of this repository, targets of links). Written by a command (out/…), kept on another computer (/Library/…) or named by a person (<…>) is not one of them."""
    links = {x for x in re.findall(r"\]\(([^)#\s]+)", text) if "://" not in x and not x.startswith("mailto:")}
    text = re.sub(r"\[[^\]\n]*\]\([^)\n]*\)", "", text)
    code = re.findall(r"`([^`\n]+)`", re.sub(r"```.*?```", "", text, flags=re.S)) + [line for block in re.findall(r"```\w*\n(.*?)```", text, re.S) for line in block.splitlines()]
    found = {m for c in code for m in FILE.findall(c)}
    return {f for f in found if f.startswith("..") or "/" in f and f.split("/")[0] in TOP or "/" not in f and f.endswith(".sh")}, links


def missing(page: str, text: str, bases: tuple[str, ...]) -> list[str]:
    files, links = names(text)
    return sorted(f for f in files if not any((ROOT / b / x).exists() for b in bases for x in (f, f"{f}.example"))) + sorted(x for x in links if not ((ROOT / page).parent / x).exists())


@pytest.mark.parametrize("page", PAGES)
def test_every_file_that_a_page_names_is_there(page):
    text = (ROOT / page).read_text("utf-8")
    assert not missing(page, text, PAGES[page])


def test_the_pages_name_files():
    assert all(len(names((ROOT / p).read_text("utf-8"))[0]) > 5 for p in ("products/README.md", "products/deploy/workstation/jamf/README.md"))


@pytest.mark.parametrize("bad", ["`../install-collector.sh`", "`deploy/workstation/jamf/install-collector.sh`", "`run-collector.sh`", "[x](../nothing.md)", "```bash\ncp deploy/nothing.sh out/\n```"])
def test_a_wrong_path_is_found(bad):
    assert missing("products/deploy/workstation/jamf/README.md", bad, ("products",))
    assert not missing("products/deploy/workstation/jamf/README.md", "`deploy/workstation/collector/install-collector.sh`, `out/x.sh`, [x](../../README.md)", ("products",))


def test_a_wrong_path_is_found_in_the_guide_of_a_tool():
    page = "products/packages/endpoint-inventory/README.md"
    assert missing(page, "```bash\nx fleet examples/gone.json\n```\n[x](../../GONE.md)\n", PAGES[page]) == ["examples/gone.json", "../../GONE.md"]


@pytest.mark.parametrize("folder", ["samples", "examples"])
def test_the_index_of_a_folder_lists_what_is_there(folder):
    """The first column of the tables: each folder of samples, and each file or folder of examples, exactly once."""
    text = (TOOLS / folder / "README.md").read_text("utf-8")
    listed = [x.strip("/") for row in re.findall(r"^\| (`[^|]+) \|", text, re.M) for x in re.findall(r"`([^`]+)`", row)]
    there = {p.split("/")[2] for p in TRACKED if p.startswith(f"products/{folder}/") and (ROOT / p).exists()} - {"README.md"}
    assert sorted(listed) == sorted(there)

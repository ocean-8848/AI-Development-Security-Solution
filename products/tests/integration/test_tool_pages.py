"""The page of each tool: it exists, its first command gives what the page says, and its links lead to a heading."""
import os
import re
import sys
from pathlib import Path

import pytest

from tool_testing.places import TOOLS
from tool_testing.typed_answers import at_terminal

ROOT, PASS = TOOLS.parent, "correct horse battery"
PAGES = {p.parent.name: p.with_name("README.md") for p in sorted((TOOLS / "packages").glob("*/pyproject.toml"))}
# What the first command prints, as the page describes it
SAYS = {"action-verification": "OOB-", "agent-assessment": "建议：拒绝", "ai-asset-registry": "AI-AGT-0001", "coding-agent-hooks": '"permissionDecision": "deny"', "component-trust": "REJECT", "configuration-checks": "B0",
        "content-labeling": "", "content-protection": '"action": "block"', "credential-management": "把密钥放进网址", "credential-proxy": "密钥库中没有", "decision-review": "没有待复核的决定", "development-review": "storage.buckets",
        "endpoint-inventory": "mcp:docs@1", "execution-isolation": "hello", "incident-response": "0 条新告警", "intrusion-decoys": "0 个诱饵凭证", "model-gateway": "主备模型都连接同一个地址", "nonhuman-identity": "",
        "phishing-response": "F005", "reviewer-directory": "恢复码", "tool-gateway": "链条完整"}
SERVES = {"security-dashboard"}  # runs until a person stops it


def first(tool: str) -> tuple[str, int]:
    """(the lines of the first command, the exit code that the page promises)"""
    m = re.search(r"^## 第一条命令\n\n```bash\n(.*?)```\n\n(.*?)\n\n", PAGES[tool].read_text("utf-8"), re.M | re.S)
    return m[1], int(re.search(r"预期退出码\D*(\d)", m[2])[1])


def test_every_tool_is_covered():
    assert set(PAGES) == {*SAYS, *SERVES} and all(p.is_file() for p in PAGES.values())
    assert "一直运行" in PAGES["security-dashboard"].read_text("utf-8")


@pytest.mark.parametrize("tool", SAYS)
def test_the_first_command_gives_what_the_page_says(tool, tmp_path):
    if tool == "execution-isolation" and sys.platform != "darwin":
        pytest.skip("elsewhere the sandbox needs Docker and an image")
    for x in ("samples", "examples", "README.md"):
        (tmp_path / x).symlink_to(TOOLS / x)
    lines, code = first(tool)
    (tmp_path / "first.sh").write_text(lines, "utf-8")
    env = {"PATH": f"{Path(sys.executable).parent}:{os.environ['PATH']}", "HOME": str(tmp_path), "ADSS_HOME": str(tmp_path / "state"), "LANG": "en_US.UTF-8", "ADSS_LLM_BACKEND": "disabled-in-tests"}
    r = at_terminal(["bash", tmp_path / "first.sh"], [PASS] * 4, tmp_path, env)
    assert r.returncode == code and SAYS[tool] in r.stdout and "Traceback" not in r.stdout, r.stdout


# ---------- links to a heading ----------

def anchors(text: str) -> set[str]:
    """As GitHub makes them: small letters, no punctuation, a hyphen for each space."""
    text = re.sub(r"^```.*?^```", "", text, flags=re.M | re.S)
    return {re.sub(r"[^\w\- ]", "", re.sub(r"<[^>]*>", "", h).strip().lower()).replace(" ", "-") for h in re.findall(r"^#+ (.+)$", text, re.M)} | set(re.findall(r'<a id="([^"]+)"', text))


def lost(page: Path, text: str) -> list[str]:
    found = re.findall(r"\]\(([^)#\s:]*)#([^)\s]+)\)", text)
    return [f"{f}#{a}" for f, a in found if (to := page.parent / f if f else page).is_file() and a not in anchors(text if to == page else to.read_text("utf-8"))]


@pytest.mark.parametrize("page", [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md")), *[p for p in sorted(TOOLS.rglob("README.md")) if not any(x.startswith(".") for x in p.relative_to(TOOLS).parts)]], ids=lambda p: p.relative_to(ROOT).as_posix())
def test_every_link_to_a_heading_finds_it(page):
    assert not lost(page, page.read_text("utf-8"))


def test_a_link_to_a_heading_that_is_gone_is_found():
    page = PAGES["content-labeling"]
    assert lost(page, "[x](../../README.md#安全编码规范)") == ["../../README.md#安全编码规范"]
    assert not lost(page, "[x](../../README.md#检查结果的-json) [y](#here)\n## Here\n")

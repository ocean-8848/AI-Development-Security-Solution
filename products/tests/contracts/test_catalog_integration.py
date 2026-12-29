from __future__ import annotations

import subprocess
from pathlib import Path


def test_tool_help_uses_catalog_component_name() -> None:
    result = subprocess.run(
        ["uv", "run", "tool-gateway", "--help"],
        cwd=Path(__file__).resolve().parents[2],
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0
    assert "Agent 工具策略网关" in result.stdout

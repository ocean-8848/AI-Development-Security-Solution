from pathlib import Path

import yaml


ROOT = Path(__file__).parents[3]


def test_handbook_uses_semantic_content_directories():
    expected = (
        ROOT / "handbook/content/solution/governance",
        ROOT / "handbook/content/solution/scenarios",
        ROOT / "handbook/content/capabilities/governance",
        ROOT / "handbook/content/templates",
    )
    assert all(path.is_dir() for path in expected)
    assert not (ROOT / "handbook/chapters").exists()
    assert not (ROOT / "handbook/products").exists()


def test_deploy_uses_semantic_operations_directories():
    expected = (
        ROOT / "tools/deploy/services/ai-gateway",
        ROOT / "tools/deploy/services/model-gateway",
        ROOT / "tools/deploy/integrations/github",
        ROOT / "tools/deploy/workstation/jamf",
        ROOT / "tools/deploy/operations/collectors",
    )
    assert all(path.is_dir() for path in expected)
    for old_name in ("ai-gateway", "jamf", "pilot", "compose.yaml", "Dockerfile"):
        old_path = ROOT / "tools/deploy" / old_name
        assert not old_path.exists() and not old_path.is_symlink()


def test_compose_builds_from_tools_workspace():
    tools = ROOT / "tools"
    for manifest in (tools / "deploy").rglob("compose.yaml"):
        services = yaml.safe_load(manifest.read_text(encoding="utf-8"))["services"]
        for service in services.values():
            if build := service.get("build"):
                context = (manifest.parent / build["context"]).resolve()
                assert context == tools, manifest
                assert (context / build["dockerfile"]).is_file(), manifest

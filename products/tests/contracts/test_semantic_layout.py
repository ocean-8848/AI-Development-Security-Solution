from pathlib import Path

import yaml


ROOT = Path(__file__).parents[3]


def test_handbook_uses_semantic_content_directories():
    expected = (
        ROOT / "handbook/content/solution/governance",
        ROOT / "handbook/content/solution/scenarios",
        ROOT / "handbook/content/templates",
    )
    assert all(path.is_dir() for path in expected)
    products = ROOT / "handbook/content/capabilities"
    assert sorted(p.name[:4] for p in products.iterdir() if not p.name.startswith(".")) == [f"P{n:02}-" for n in range(11)], "eleven product pages, all in one folder"
    assert not (ROOT / "handbook/chapters").exists()
    assert not (ROOT / "handbook/products").exists()


def test_deploy_is_grouped_by_where_a_thing_runs():
    """A server, a computer of an employee, or the pipeline of a business repository. The rest is the shared image and what goes into it."""
    deploy = ROOT / "products/deploy"
    has = {p.relative_to(deploy).parts[0] for p in deploy.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
    assert has == {".gitignore", "README.md", "Dockerfile", "Dockerfile.dockerignore", "company-standard", "services", "workstation", "pipelines"}
    assert not list((ROOT / "products/ci").glob("*.yml")), "templates for other repositories belong in deploy/pipelines"


# Docker finds the volumes by this name. Another name starts with empty volumes: the state, the stops and the audit log seem to be gone
PROJECTS = {"litellm-gateway": "ai-gateway", "model-gateway": "model-gateway", "shared-mcp-gateway": "pilot", "merge-request-audit": "deploy",
            "package-proxy": "package-proxy", "intrusion-decoys": "intrusion-decoys"}


def test_the_name_of_a_folder_does_not_decide_which_volumes_are_used():
    found = {f.parent.name: yaml.safe_load(f.read_text(encoding="utf-8")).get("name") for f in (ROOT / "products/deploy").rglob("compose.yaml")}
    assert found == PROJECTS


def test_compose_builds_from_tools_workspace():
    tools = ROOT / "products"
    for manifest in (tools / "deploy").rglob("compose.yaml"):
        services = yaml.safe_load(manifest.read_text(encoding="utf-8"))["services"]
        for service in services.values():
            if build := service.get("build"):
                context = (manifest.parent / build["context"]).resolve()
                assert context == tools, manifest
                assert (context / build["dockerfile"]).is_file(), manifest

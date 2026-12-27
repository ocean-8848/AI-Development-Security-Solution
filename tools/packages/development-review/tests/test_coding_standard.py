"""K13 secure coding standard: what agents read, whether it is still there, and the same rules on code."""
import pytest

from development_review import coding_standard
from security_policies import coding_rules

STD = coding_rules.load()


def test_sync_keeps_the_text_of_the_project(tmp_path, person):
    a = tmp_path / "AGENTS.md"
    a.write_text("# My project\n\nrun make\n")
    assert {x.rule for x in coding_standard.check_repo(STD, tmp_path)} == {"H030", "H031"}
    coding_standard.sync(STD, tmp_path)
    assert a.read_text().startswith("# My project\n\nrun make\n") and "CS03" in a.read_text()
    assert coding_standard.check_repo(STD, tmp_path) == [] and coding_standard.sync(STD, tmp_path) == []
    a.write_text(a.read_text().replace("CS03", "CS99") + "\nmore of ours\n")
    (found,) = coding_standard.check_repo(STD, tmp_path)
    assert found.rule == "H031" and "coding-standard sync" in found.evidence
    assert person("development-review", "coding-standard", "check", str(tmp_path))[0] == 2
    coding_standard.sync(STD, tmp_path)
    assert a.read_text().count(coding_standard.BEGIN) == 1 and "more of ours" in a.read_text() and coding_standard.check_repo(STD, tmp_path) == []
    a.write_text(coding_standard.BEGIN + "\nno end")
    with pytest.raises(ValueError, match="标记"):
        coding_standard.sync(STD, tmp_path)


def test_sync_does_not_follow_a_link(tmp_path):
    repo, out = tmp_path / "repo", tmp_path / "out"
    repo.mkdir(), out.mkdir()
    (repo / ".claude").symlink_to(out)
    with pytest.raises(ValueError, match="符号链接"):
        coding_standard.sync(STD, repo)
    assert list(out.iterdir()) == [] and not (repo / "AGENTS.md").exists()

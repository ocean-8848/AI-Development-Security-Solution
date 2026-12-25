"""Controls that a product page lists under 完全做到的控制 and that no other test covers. Remove the feature and the test must fail."""
import subprocess

from development_review import change_checks


def test_pdl10_a_large_ai_change_is_reported(tmp_path):
    git = lambda *a: subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=Ann", "-c", "user.email=ann@corp.example", "-c", "commit.gpgsign=false", *a], check=True, capture_output=True)
    git("init", "-qb", "main"), (tmp_path / "a.py").write_text("x = 0\n"), git("add", "."), git("commit", "-qm", "1")
    size = lambda n: ((tmp_path / "b.py").write_text("x = 1\n" * n), git("add", "."), git("commit", "-qm", "2\n\nCo-Authored-By: Claude <noreply@anthropic.com>"),
                      {x.rule for x in change_checks.check(tmp_path, "HEAD~1", approver="bob@corp.example")[0]})[-1]
    assert "R011" not in size(900) and "R011" in size(2200)

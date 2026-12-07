import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parent.parent / "skills/secure-review/scripts/check_review.py"


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "r"
    r.mkdir()
    git = lambda *a: subprocess.run(["git", "-C", str(r), "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *a], check=True, capture_output=True)
    git("init", "-b", "main")
    (r / "a.py").write_text("x = 1\n")
    git("add", ".")
    git("commit", "-m", "one")
    git("checkout", "-b", "change")
    (r / "a.py").write_text("x = 1\norder = Order.get(id)\n")
    (r / "b.py").write_text("y = 2\n")
    (r / "poc.py").write_text("assert True\n")
    git("add", ".")
    git("commit", "-m", "two")
    return r


def good() -> dict:
    return {"base": "main", "coverage": [{"file": "a.py", "state": "checked"}, {"file": "b.py", "state": "not_checked", "note": "生成的文件"}, {"file": "poc.py", "state": "checked"}],
            "findings": [{"file": "a.py", "line": 2, "quote": "order = Order.get(id)", "cwe": "CWE-639", "severity": "high", "trigger": "换 id", "proof": "poc.py", "verdict": "confirmed"}]}


def run(repo, review):
    p = repo.parent / "review.json"
    p.write_text(json.dumps(review))
    r = subprocess.run([sys.executable, str(SCRIPT), str(p), "--repo", str(repo)], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def test_consistent_review(repo):
    code, out = run(repo, good())
    assert code == 0 and "没有检查 1 个" in out and "b.py（生成的文件）" in out and "已确认 1" in out


@pytest.mark.parametrize("change,says", [
    (lambda r: r["coverage"].pop(), "没有覆盖记录：poc.py"),
    (lambda r: r["coverage"][1].pop("note"), "没有写原因"),
    (lambda r: r["findings"][0].update(quote="Order.delete(id)"), "找不到引文"),
    (lambda r: r["findings"][0].update(line=90), "找不到引文"),
    (lambda r: r["findings"][0].update(file="../review.json"), "文件不存在"),
    (lambda r: r["findings"][0].update(proof="missing.py"), "proof"),
    (lambda r: r["findings"][0].update(verdict="sure"), "无效")])
def test_inconsistent_review(repo, change, says):
    r = good()
    change(r)
    code, out = run(repo, r)
    assert code == 1 and says in out


@pytest.mark.parametrize("base", ["", "--output=x", "nope"])
def test_bad_base(repo, base):
    assert run(repo, {**good(), "base": base})[0] == 2

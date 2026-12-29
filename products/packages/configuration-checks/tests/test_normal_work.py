"""Normal work that a control used to stop. Each case names the test that keeps the attack out: a relaxed rule must fail there, not here."""
import pytest

from security_policies import coding_rules
from tool_testing.places import TOOLS

ROOT = TOOLS


# ---------- 10. the example works where the user copies it (guard: test_baseline_carries_standard_and_plugin) ----------

def test_the_example_baseline_can_be_copied(person, tmp_path, monkeypatch):
    here = tmp_path / "company"
    here.mkdir()
    mine = here / "baseline.yaml"
    mine.write_bytes((ROOT / "examples/baseline.yaml").read_bytes())
    monkeypatch.chdir(here)
    code, _ = person("configuration-checks", "baseline", "compile", str(mine), "--out", str(here / "out"))
    ours, _ = person("configuration-checks", "baseline", "compile", str(ROOT / "examples/baseline.yaml"), "--out", str(tmp_path / "ours"))
    files = lambda d: {str(p.relative_to(d)): p.read_bytes() for p in d.rglob("*") if p.is_file()}
    assert code == ours == 0 and files(here / "out") == files(tmp_path / "ours") and len(files(here / "out")) == 15


def test_a_standard_of_the_company_is_found_next_to_the_baseline(tmp_path):
    from configuration_checks.workstation import managed_baseline
    mine = tmp_path / "baseline.yaml"
    mine.write_text((ROOT / "examples/baseline.yaml").read_text("utf-8").replace("coding_standard: default", "coding_standard: ours.yaml"), "utf-8")
    with pytest.raises(ValueError, match="从基线文件所在的目录算起"):
        managed_baseline.load(mine)
    (tmp_path / "ours.yaml").write_bytes((coding_rules.STANDARD).read_bytes())
    assert managed_baseline.load(mine)["coding_standard"]

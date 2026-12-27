"""A file that a person writes has a limit as well: a few lines with aliases can unfold without end."""
import pytest

from inspection_runtime import config_files

FOLD = "".join(f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 10)}]\n" for i in range(1, 9))


@pytest.mark.parametrize("text,why", [("a0: &a0 [x, x]\n" + FOLD, "过大"), ("a0: &a0 " + "x" * 100_000 + "\n" + FOLD[:FOLD.index("a5")], "过大"), ("a: &a [*a]\n", "引用了自己"), ("a: " + "[" * 5000 + "]" * 5000, "嵌套过深")])
def test_a_file_that_unfolds_without_end_is_refused(tmp_path, text, why):
    (tmp_path / "x.yaml").write_text(text, "utf-8")
    with pytest.raises(ValueError, match=why) as e:
        config_files.mapping(tmp_path / "x.yaml")
    assert "x.yaml" in str(e.value)


def test_ordinary_aliases_dates_and_merges_are_read(tmp_path):
    (tmp_path / "x.yaml").write_text("base: &b {a: 1}\nd: 2026-12-20\nc: {<<: *b, e: [*b, *b]}\n", "utf-8")
    d = config_files.mapping(tmp_path / "x.yaml")
    assert d["c"] == {"a": 1, "e": [{"a": 1}, {"a": 1}]} and str(d["d"]) == "2026-12-20"
    (tmp_path / "x.yaml").write_text("a: 1\n---\nb: 2\n", "utf-8")
    with pytest.raises(ValueError):
        config_files.mapping(tmp_path / "x.yaml")

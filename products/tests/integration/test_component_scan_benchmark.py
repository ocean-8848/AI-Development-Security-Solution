"""The benchmark must count a miss as a miss, and must not lose components."""
import importlib.util

import pytest

from tool_testing.places import TOOLS

spec = importlib.util.spec_from_file_location("component_scan_benchmark", TOOLS / "bench/component_scan_benchmark.py")
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


def test_score_counts_each_verdict_and_skips_disputed():
    labels = [{"set": "s", "id": str(i), "label": x} for i, x in enumerate(["malicious", "review", "benign", "benign", "disputed"])]
    got = [{"set": "s", "id": str(i), "verdict": v} for i, v in enumerate(["PASS", "REVIEW", "PASS", "REJECT", "REJECT"])]
    cell = bench.score(got, labels)["s"]
    assert cell["malicious"]["PASS"] == 1 and cell["review"]["REVIEW"] == 1
    assert cell["benign"] == {"PASS": 1, "REVIEW": 0, "REJECT": 1}


def test_missing_result_is_an_error():
    with pytest.raises(KeyError):
        bench.score([], [{"set": "s", "id": "1", "label": "benign"}])


def test_wilson_interval_is_wide_for_small_samples():
    lo, hi = bench.wilson(0, 15)
    assert lo == 0 and 0.19 < hi < 0.22 and bench.wilson(0, 0) == (0.0, 1.0)


def test_changed_package_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr("component_trust.package_fetch.fetch", lambda *a: ("1", "other", []))
    with pytest.raises(RuntimeError, match="哈希"):
        bench.fetch_one({"eco": "npm", "name": "x", "version": "1", "sha256": "want"}, tmp_path / "c")
    assert not list((tmp_path / "c").iterdir())


def test_manifest_and_authored_samples_are_complete():
    items = bench.natural()
    assert len(items) == len({c["id"] for c in items}) == 60
    assert all(c["label"] in {*bench.BAD, "disputed"} and len(c["sha256"]) == 64 for c in items)
    for c in bench.authored():
        assert (bench.SAMPLES / c["set"] / c["id"]).is_dir() and c["label"] in bench.BAD, c


def test_authored_benign_components_pass_the_rules():
    results = [bench.scan_one((c, bench.SAMPLES / c["set"] / c["id"], "off")) for c in bench.authored()]
    assert len(results) == 60
    wrong = [r for r in results if r["verdict"] != "PASS"]
    assert not wrong

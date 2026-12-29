"""Controls that a product page lists under 完全做到的控制 and that no other test covers. Remove the feature and the test must fail."""
import json

from content_protection import data_classification
from development_review import code_audit
from tool_testing.places import TOOLS

DOC = "北极星项目计划在明年第三季度收购蓝湾科技，交易对价为十二亿元，其中现金占比百分之四十，其余以增发股份支付。尽职调查由外部律所完成，预计在五月底之前提交最终报告，董事会随后表决。"
SAMPLES = TOOLS / "samples"


def test_aud02_aud12_l4_files_stay_here_and_the_run_is_on_record(tmp_path):
    data_classification.register_text("north-star", DOC, "L4")  # the real classifier decides; nothing is replaced
    (tmp_path / "a.py").write_text("q = 'SELECT ' + user\n"), (tmp_path / "b.py").write_text(f'top_secret = """{DOC}"""\n')
    assert data_classification.classify((tmp_path / "b.py").read_text()).clean_level == "L4" > data_classification.classify((tmp_path / "a.py").read_text()).clean_level
    seen = []

    def llm(system, user, schema, prefer=None, component=""):
        seen.append((system, user))
        return code_audit.Vulns(findings=[]), prefer
    r = code_audit.run(tmp_path, ["m1", "m2"], llm)
    assert seen and "top_secret" not in str(seen) and "蓝湾科技" not in str(seen) and any("b.py" in g and "L4" in g for g in r["gaps"])
    a = code_audit.get(r["id"])
    stored = json.dumps(a)
    assert "m1" in stored and "m2" in stored and code_audit.PROMPT_VERSION in stored and "a.py" in stored
    assert all("SELECT" not in system and "不可信" in system for system, _ in seen)  # AUD-05: the code is data, never part of the instructions


def test_aud04_bench_measures_every_model():
    exp = (SAMPLES / "audit/code/orders.py").read_text().splitlines()[7].strip()

    def llm(system, user, schema, prefer=None, component=""):  # the answers are fixed; the samples, the merge and the score are real
        assert exp in user
        return code_audit.Vulns(findings=[code_audit.Vuln(file="orders.py", cwe="CWE-89" if prefer == "m1" else "CWE-79", severity="high", title="t", trigger="x",
                                                    quote=exp if prefer == "m1" else "def list_orders(")]), prefer
    r = code_audit.bench(SAMPLES / "audit", ["m1", "m2"], llm)
    rates = lambda x: (x["reported"], x["recall"], x["precision"])
    assert rates(r["per_model"]["m1"]) == (1, 0.125, 1.0) and rates(r["per_model"]["m2"]) == (1, 0.0, 0.0)
    assert rates(r["any_model"]) == (2, 0.125, 0.5) and rates(r["two_models"]) == (0, 0.0, None)
    assert "orders.py:8 CWE-89" not in r["any_model"]["missed"] and len(r["any_model"]["missed"]) == 7 and len(r["any_model"]["extra"]) == 1

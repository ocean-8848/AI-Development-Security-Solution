"""Guards for controls that a product page lists under 完全做到的控制. Each test breaks when one requirement of the control is taken out of the code.

tests/claims.json says which tests guard which control. handbook/site/checks/check.mjs compares it with the product pages."""
import pytest

from content_protection import data_classification, retrieval_access
from inspection_runtime.state_store import Audit, db
from tool_testing.scenes.content_protection import kb  # noqa: F401 - fixtures

DOC = "北极星项目计划在明年第三季度收购蓝湾科技，交易对价为十二亿元，其中现金占比百分之四十，其余以增发股份支付。尽职调查由外部律所完成，预计在五月底之前提交最终报告，董事会随后表决。"


# ---------- K09 ----------

@pytest.mark.parametrize("trust,limit", [("T0", "L3"), ("", "L3"), ("T5", "L3"), ("T2", "L4"), ("T2", "")])
def test_app02_a_source_needs_both_levels(kb, trust, limit):
    with pytest.raises(retrieval_access.RagError, match="T1–T4"):
        retrieval_access.add_source("new", "main", trust, "ann", limit)
    with pytest.raises(retrieval_access.RagError, match="APP-02"):
        retrieval_access.ingest("new", "t", "x", ["group:all"])


def test_app02_a_document_above_the_level_of_its_source_waits(kb):
    retrieval_access.add_source("low", "main", "T4", "ann", "L1")
    retrieval_access.add_source("high", "main", "T4", "ann", "L3")
    data_classification.register_text("north-star", DOC, "L3")
    assert retrieval_access.ingest("low", "t", DOC, ["group:all"], "a")["state"] == "quarantine" and retrieval_access.ingest("high", "t", DOC, ["group:all"], "b")["state"] == "online"


@pytest.mark.parametrize("target", ["no-such-thing", "", "Exp"])
def test_app17_taking_down_something_unknown_is_an_error_not_a_success(kb, target):
    with pytest.raises(retrieval_access.RagError, match="不存在"):
        retrieval_access.take_down(target, "incident")
    assert not [e for e in Audit().read() if e["event"] == "rag_take_down"] and [h["doc"] for h in retrieval_access.search("bob", "main", "报销上限")] == ["exp"]


def test_app17_a_source_and_a_document_can_be_taken_down(kb):
    found = lambda who, q: [h["doc"] for h in retrieval_access.search(who, "main", q)]
    assert found("ann", "年终奖金系数") == ["pay"] and found("bob", "报销上限") == ["exp"]
    assert retrieval_access.take_down("pay", "incident") == 1 and found("ann", "年终奖金系数") == [] and found("bob", "报销上限") == ["exp"]
    assert retrieval_access.take_down("wiki", "incident") == 2 and found("bob", "报销上限") == []
    assert retrieval_access.take_down("tickets", "incident") == 0  # a source without documents exists, so this is no error
    with db(retrieval_access.SCHEMA) as c:
        assert {r["id"]: r["state"] for r in c.execute("SELECT id, state FROM rag_sources")} == {"wiki": "offline", "tickets": "offline", "other": "online"}

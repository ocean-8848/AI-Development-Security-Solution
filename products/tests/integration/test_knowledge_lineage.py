"""APP-17, BIZ-11, BIZ-15, DAT-11: a wrong version stays wrong whatever is released later, and what was made from it can be traced."""
import pytest

from content_protection import retrieval_access
from decision_review import decision_records
from inspection_runtime.data_types import UNKNOWN_SOURCE
from inspection_runtime.state_store import db
from tool_testing.scenes.content_protection import kb  # noqa: F401 - fixtures

SPEC = {"id": "refund", "autonomy": "A3", "level": "S2", "reversible": True, "owner": "own", "outcomes": ["批准", "拒绝"], "min_confidence": 0.8, "limits": {"amount": {"min": 0, "max": 200}}, "always_review": ["拒绝"], "group_field": "region"}


def put(text, doc="A", title="补贴规则", source="wiki", **kw):
    return retrieval_access.ingest(source, title, text, ["group:all"], doc, **kw)


@pytest.fixture
def traced(kb):
    decision_records.define(dict(SPEC, owner="ann"))
    v = retrieval_access.answer("bob", "main", "报销上限", lambda m: "上限六百元 [exp]")

    def decide(knowledge):
        d = decision_records.submit("refund", "bob", {"amount": 50}, ["单据"], "批准", .95, "m", "p", knowledge=knowledge, provider="v")["id"]
        origin = next(x for x in v["knowledge"] if x.startswith("exp@"))
        return d in [x["id"] for x in decision_records.affected("refund", knowledge=origin)], d in decision_records.unversioned("refund")
    return v, decide


SOURCES = {"kept": lambda a: dict(knowledge=a["knowledge"]), "not said": lambda a: {}}


# ---------- 7. the way of a version into a decision ----------

@pytest.mark.parametrize("said", SOURCES)
def test_through_a_memory(traced, said):
    a, decide = traced
    retrieval_access.remember("bob", a["answer"], a["trust"], **SOURCES[said](a))
    assert decide(retrieval_access.memories("bob")[0]["knowledge"])[0]


def test_through_a_rewritten_memory(traced):
    a, decide = traced
    retrieval_access.remember("bob", "上限是六百", a["trust"], knowledge=a["knowledge"])
    retrieval_access.remember("bob", "报销问题看上限", a["trust"])  # nobody says what it came from
    m = {x["text"]: x["knowledge"] for x in retrieval_access.memories("bob")}
    assert decide(m["上限是六百"]) == (True, False) and decide(m["报销问题看上限"]) == (False, True)


@pytest.mark.parametrize("depth", [1, 2, 3])
def test_through_summaries_of_summaries(traced, depth):
    a, decide = traced
    ref = next(x for x in a["knowledge"] if x.startswith("exp@"))
    retrieval_access.add_source("cache", "main", "T2", "ann")
    for i in range(depth):
        r = put(f"摘要的第 {i} 层：住宿六百", f"d{i}", f"摘要{i}", "cache", derived_from=[ref])
        ref = f"d{i}@{r['version']}"
    retrieval_access.take_down("exp", "错误")
    b = retrieval_access.answer("bob", "main", f"摘要{depth - 1} 住宿六百", lambda m: f"六百元 [d{depth - 1}]")
    assert f"d{depth - 1}" in b["docs"] and decide(b["knowledge"])[0]


@pytest.mark.parametrize("space", ["", "\n  "])
def test_an_answer_that_is_indexed_again_keeps_its_sources(traced, space):
    a, decide = traced
    retrieval_access.remember("bob", a["answer"], a["trust"])
    retrieval_access.add_source("cache", "main", "T2", "ann")
    put(space + retrieval_access.memories("bob")[0]["text"] + space, "digest", "报销摘要", "cache")
    retrieval_access.take_down("wiki", "错误", delete=True)
    b = retrieval_access.answer("bob", "main", "报销上限", lambda m: "六百元 [digest]")
    assert b["docs"] == ["digest"] and decide(b["knowledge"])[0]


def test_none_and_unknown_are_two_answers(traced):
    _, decide = traced
    assert decide([]) == (False, False) and decide([UNKNOWN_SOURCE]) == (False, True)
    with db() as c:
        c.execute("DELETE FROM rag_memory_source")
    retrieval_access.remember("bob", "旧条目", "T1", knowledge=[])
    with db() as c:
        c.execute("DELETE FROM rag_memory_source")  # as an earlier release wrote it
    assert decide(retrieval_access.memories("bob")[0]["knowledge"]) == (False, True)

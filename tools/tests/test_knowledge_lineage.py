"""APP-17, BIZ-11, BIZ-15, DAT-11: a wrong version stays wrong whatever is released later, and what was made from it can be traced."""
import itertools

import pytest
from test_data import kb  # noqa: F401 - fixture
from test_operations import SPEC

from content_protection import retrieval_access
from decision_review import decision_records
from inspection_runtime.data_types import UNKNOWN_SOURCE
from inspection_runtime.state_store import db

OLD, NEW = "旧版：补贴九百元。", "新版：补贴五百元。"


def put(text, doc="A", title="补贴规则", source="wiki", **kw):
    return retrieval_access.ingest(source, title, text, ["group:all"], doc, **kw)


found = lambda q="补贴": {h["doc"] for h in retrieval_access.search("bob", "main", q)}


# ---------- 5. two decisions of a take-down ----------

@pytest.mark.parametrize("again", [dict(doc="A"), dict(doc="B"), dict(doc="B", title="另一个标题")], ids=["same number", "new number", "new number and title"])
@pytest.mark.parametrize("between", ["nothing", "deleted", "source"])
def test_releasing_a_corrected_document_keeps_the_old_version_offline(kb, between, again):
    put(OLD)
    retrieval_access.take_down("A", "数字错误", delete=between == "deleted")
    if between == "source":
        retrieval_access.take_down("wiki", "全部检查"), retrieval_access.release("wiki", "ann")
    assert put(NEW)["state"] == "quarantine"
    retrieval_access.release("A", "ann")
    assert "A" in found()
    assert put(OLD, **again)["state"] == "quarantine" and again["doc"] not in {h["doc"] for h in retrieval_access.search("bob", "main", "九百元")}
    assert put(NEW, "C")["state"] == "online", "the corrected content is accepted"


def test_a_release_ends_the_ban_of_the_released_version_only(kb):
    versions = [f"第 {i} 版：补贴 {i} 百元。" for i in range(3)]
    for v in versions:
        put(v)
        retrieval_access.take_down("A", "错误")
    put(versions[1])
    retrieval_access.release("A", "ann")
    assert [put(v, f"X{i}")["state"] for i, v in enumerate(versions)] == ["quarantine", "online", "quarantine"]


@pytest.mark.parametrize("order", list(itertools.permutations(["old", "new"])))
def test_the_mark_of_an_earlier_release_is_split(kb, order):
    """Both decisions were one row. After the update the wrong version is banned and the number waits for a person."""
    put(OLD)
    retrieval_access.take_down("A", "错误")
    with db() as c:
        version = c.execute("SELECT version FROM rag_banned WHERE version NOT LIKE 'text:%'").fetchone()[0]
        c.execute("DELETE FROM rag_banned")
        c.execute("UPDATE rag_taken_down SET version=?", (version,))
    for x in order:
        assert put({"old": OLD, "new": NEW}[x])["state"] == "quarantine"
    put(NEW)
    retrieval_access.release("A", "ann")
    assert put(OLD, "B")["state"] == "quarantine"


# ---------- 7. the way of a version into a decision ----------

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


def test_what_was_made_from_untrusted_text_stays_untrusted(kb):
    t = put("客户说住宿太贵", "tk", "工单", "tickets")
    retrieval_access.add_source("cache", "main", "T1", "ann")
    put("住宿意见汇总", "sum", "汇总", "cache", derived_from=[f"tk@{t['version']}"])
    put("住宿说明，来源不清楚", "odd", "说明", "cache", derived_from=[UNKNOWN_SOURCE])
    level = {h["doc"]: h["trust"] for h in retrieval_access.search("bob", "main", "住宿")}
    assert level["sum"] == "T4" and level["odd"] == "T4"


@pytest.mark.parametrize("bad", ["exp", "exp@000000", "nobody@1", "", 3])
def test_a_source_that_does_not_exist_is_refused(kb, bad):
    with pytest.raises(retrieval_access.RagError, match="derived_from"):
        put("摘要", "s", derived_from=[bad])


def test_none_and_unknown_are_two_answers(traced):
    _, decide = traced
    assert decide([]) == (False, False) and decide([UNKNOWN_SOURCE]) == (False, True)
    with db() as c:
        c.execute("DELETE FROM rag_memory_source")
    retrieval_access.remember("bob", "旧条目", "T1", knowledge=[])
    with db() as c:
        c.execute("DELETE FROM rag_memory_source")  # as an earlier release wrote it
    assert decide(retrieval_access.memories("bob")[0]["knowledge"]) == (False, True)

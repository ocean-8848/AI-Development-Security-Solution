"""APP-17, BIZ-11, BIZ-15, DAT-11: a wrong version stays wrong whatever is released later, and what was made from it can be traced."""
import itertools

import pytest

from content_protection import retrieval_access
from inspection_runtime.data_types import UNKNOWN_SOURCE
from inspection_runtime.state_store import db
from tool_testing.scenes.content_protection import kb  # noqa: F401 - fixtures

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

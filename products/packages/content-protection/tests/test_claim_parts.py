"""More guards for the controls that a product page lists under 完全做到的控制. A guard that only sees the whole function disappear misses the loss of a part:
a field that is asked for and not stored, a rule that holds in one of two places. Every test here failed when one such part was taken out."""
import pytest

from content_protection import retrieval_access
from inspection_runtime.state_store import db
from tool_testing.scenes.content_protection import kb  # noqa: F401 - fixtures


# ---------- K09 ----------

def test_app17_a_source_that_is_offline_hides_documents_that_are_online(kb):
    found = lambda: [h["doc"] for h in retrieval_access.search("bob", "main", "报销上限")]
    assert found() == ["exp"]
    with db() as c:  # only the state of the source: the state of the document must not be what saves it
        c.execute("UPDATE rag_sources SET state='offline' WHERE id='wiki'")
        assert c.execute("SELECT state FROM rag_docs WHERE id='exp'").fetchone()[0] == "online"
    assert found() == [] and retrieval_access.online("wiki") == [] and retrieval_access.online("exp") == []


@pytest.mark.parametrize("target,gone", [("exp", ["exp"]), ("wiki", ["exp", "pay"])])
def test_app17_with_delete_the_text_is_gone(kb, target, gone):
    retrieval_access.take_down(target, "incident", delete=True)
    with db() as c:
        left = {t: {r[0] for r in c.execute(f"SELECT {k} FROM {t}")} for t, k in (("rag_docs", "id"), ("rag_chunks", "doc"))}
    assert left == {t: {"exp", "pay", "t2"} - set(gone) for t in left}

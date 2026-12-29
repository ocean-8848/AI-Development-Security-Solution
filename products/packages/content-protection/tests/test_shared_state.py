"""One state directory, several components and several reasons: what one of them writes must not undo or change what another one relies on."""
import pytest

from content_protection import retrieval_access
from inspection_runtime.state_store import db
from tool_testing.scenes.content_protection import kb  # noqa: F401 - fixtures

NEW = "出差住宿的报销上限为每晚八百元。"
OLD = "出差住宿的报销上限为每晚六百元。"


def imports(text, did="exp", n=3):
    return [retrieval_access.ingest("wiki", "报销制度", text, ["group:all"], did)["state"] for _ in range(n)]


# ---------- APP-17: a take-down lasts until a person releases ----------

@pytest.mark.parametrize("text", [OLD, NEW])
@pytest.mark.parametrize("delete", [False, True])
def test_app17_no_number_of_imports_brings_a_document_back(kb, text, delete):  # noqa: F811
    retrieval_access.take_down("exp", "污染", delete=delete)
    assert imports(text) == ["quarantine"] * 3 and retrieval_access.online("exp") == [] and not retrieval_access.search("bob", "main", "报销上限")
    retrieval_access.release("exp", "ann")
    assert retrieval_access.online("exp") and imports(text) == ["online"] * 3


def test_app17_the_same_content_under_another_number_stays_down(kb):  # noqa: F811
    retrieval_access.take_down("exp", "污染")
    assert imports(OLD, "exp-2") == ["quarantine"] * 3
    assert imports("班车时刻表已更新。", "bus") == ["online"] * 3, "other documents of the source are not affected"


def test_app17_a_source_stays_down_when_it_is_registered_again(kb):  # noqa: F811
    retrieval_access.take_down("wiki", "整个来源不可信")
    retrieval_access.add_source("wiki", "main", "T2", "ann")
    assert imports(OLD) == ["quarantine"] * 3 and imports("班车时刻表已更新。", "bus") == ["quarantine"] * 3
    retrieval_access.release("wiki", "ann")
    assert imports("班车时刻表已更新。", "bus") == ["online"] * 3 and imports(OLD) == ["quarantine"] * 3


def test_app17_a_document_that_an_older_version_took_down_stays_down(kb):  # noqa: F811
    with db() as c:
        c.execute("UPDATE rag_docs SET state='offline', note='污染' WHERE id='exp'")
    assert imports(OLD) == ["quarantine"] * 3

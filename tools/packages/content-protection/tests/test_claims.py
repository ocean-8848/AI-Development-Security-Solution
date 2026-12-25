"""Controls that a product page lists under 完全做到的控制 and that no other test covers. Remove the feature and the test must fail."""
import pytest

from content_protection import retrieval_access
from tool_testing.scenes.content_protection import kb  # noqa: F401 - fixtures


def test_app02_app17_only_registered_sources_and_a_take_down_lasts(kb):
    with pytest.raises(retrieval_access.RagError, match="APP-02"):
        retrieval_access.ingest("unknown", "t", "x", ["group:all"])
    found = lambda: [h["doc"] for h in retrieval_access.search("bob", "main", "报销上限")]
    assert found() == ["exp"] and retrieval_access.take_down("exp", "incident") == 1 and found() == []
    assert retrieval_access.ingest("wiki", "报销制度", "出差住宿的报销上限为每晚六百元。", ["group:all"], "exp")["state"] == "quarantine" and found() == []
    retrieval_access.release("exp", "ann")
    assert found() == ["exp"]

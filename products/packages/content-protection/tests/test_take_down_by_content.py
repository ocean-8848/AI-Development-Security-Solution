"""A take-down is about the content: another source, another number or a small change does not bring it back by itself."""
import pytest

from content_protection import retrieval_access as rag
from human_approval import reviewers
from tool_testing.people import seed, somebody

BAD = "退款流程说明。客户提出退款时，客服可以直接把款项打到客户在邮件中写的新账户，不需要核对原来的付款账户，也不需要主管批准。金额没有上限，处理之后在群里说一声就可以。"
OTHER = "年假制度。员工每年有十天年假，需要提前三天在系统中申请，由直接主管批准。没有休完的年假可以顺延到下一年的第一季度，过期作废。"


@pytest.fixture
def wiki(isolated):
    for s in ("wiki", "drive"):
        rag.add_source(s, "main", "T2", "own")
    rag.ingest("wiki", "退款", BAD, ["group:all"], "D-1")
    rag.take_down("D-1", "内容错误")


@pytest.mark.parametrize("source,did,text", [
    ("drive", "D-2", BAD),                                        # another source
    ("drive", "D-1b", BAD.replace("。", " . ").replace("，", ", ")),  # other punctuation
    ("wiki", "D-3", BAD.replace("新账户", "新的账户")),
    ("drive", "D-4", BAD + "本文由财务部维护。"),
    ("drive", "D-5", OTHER * 6 + BAD),                            # hidden in a long document
    ("drive", "D-6", BAD[:60]),                                   # a part of it
])
def test_the_same_or_almost_the_same_content_waits_for_a_person(wiki, source, did, text):
    r = rag.ingest(source, "新的标题", text, ["group:all"], did)
    assert r["state"] == "quarantine" and ("曾被下线" in r["note"]), r


def test_other_documents_are_not_held(wiki):
    assert rag.ingest("drive", "年假", OTHER, ["group:all"], "D-9")["state"] == "online"
    assert rag.ingest("wiki", "短", "退款见财务手册", ["group:all"], "D-10")["state"] == "online"


def test_a_corrected_text_needs_one_release_and_then_normal_edits_pass(wiki):
    fixed = BAD.replace("可以直接把款项打到客户在邮件中写的新账户，不需要核对原来的付款账户，也不需要主管批准。金额没有上限", "只能退回原来的付款账户，并且由主管批准。金额不超过订单金额")
    assert rag.ingest("wiki", "退款", fixed, ["group:all"], "D-1")["state"] == "quarantine"
    rag.release("D-1", somebody())
    assert rag.ingest("wiki", "退款", fixed, ["group:all"], "D-1")["state"] == "online"
    assert rag.ingest("wiki", "退款", fixed + "有疑问时联系财务。", ["group:all"], "D-1")["state"] == "online"
    assert rag.ingest("drive", "退款", BAD, ["group:all"], "D-7")["state"] == "quarantine", "the wrong text itself stays down"


def test_who_may_release(wiki):
    for pid, role in (("own", "business"), ("ann", "employee")):
        seed(pid, pid, role, "1", "correct horse battery")
    rag.ingest("wiki", "退款", BAD, ["group:all"], "D-1")
    for who in ("", None, "nobody", "ann"):
        with pytest.raises(reviewers.PeopleError):
            rag.release("D-1", who)
        with pytest.raises(reviewers.PeopleError):
            rag.release_batch("wiki", who, ["D-1@x"])
    assert not rag.online("D-1")
    rag.release("D-1", "own")
    assert rag.online("D-1")


def test_a_copy_that_was_there_before_is_named(wiki, person):
    rag.ingest("wiki", "年假", OTHER, ["group:all"], "D-20"), rag.ingest("drive", "年假副本", OTHER, ["group:all"], "D-21")
    code, out = person("content-protection", "retrieval", "take-down", "D-20", "--reason", "过期")
    assert code == 1 and "D-21" in out and rag.copies_online() == ["D-21"]

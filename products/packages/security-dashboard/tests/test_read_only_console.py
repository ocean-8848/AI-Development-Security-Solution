"""The console alone: it starts without any other tool, says what is missing, and lets nobody in without the token."""
import sys

import pytest
from starlette.testclient import TestClient

from inspection_runtime.state_store import Audit, emit
from security_dashboard import read_only_console

SHOWN = ("ai_asset_registry", "component_trust", "credential_management", "decision_review", "endpoint_inventory", "incident_response", "nonhuman_identity", "tool_gateway")


@pytest.fixture
def nothing_else(monkeypatch):
    for m in SHOWN:
        monkeypatch.setitem(sys.modules, m, None)


def client():
    return TestClient(read_only_console.app("tok", 80), base_url="http://127.0.0.1:80", headers={"host": "127.0.0.1:80"})


def test_each_missing_tool_is_named_and_is_not_a_zero(nothing_else):
    page = read_only_console.page()
    assert all(f"用工具 {m.replace('_', '-')}，但它没有安装" in page for m in SHOWN if m != "decision_review")
    assert page.count(">未安装<") == 6  # each number, too; the decisions are only a number


def test_the_page_needs_the_token_and_the_right_host(nothing_else):
    c = client()
    assert c.get("/").status_code == 401 and c.get("/?token=wrong").status_code == 401
    assert c.get("/?token=tok").status_code == 200
    assert c.get("/", headers={"host": "evil.example"}).status_code == 421


def test_nothing_can_be_changed_from_the_page(nothing_else):
    c = client()
    c.get("/?token=tok")
    assert c.post("/").status_code == 405 and "<script" not in c.get("/").text and "<form" not in c.get("/").text


def test_a_log_that_lost_its_end_is_not_shown_as_whole(nothing_else):
    for i in range(3):
        emit("x", "test", i=i)
    assert "<b class=\"ok\">完整</b>" in read_only_console.page()
    assert Audit().seen() is None  # a page that only reads keeps nothing
    Audit().verify()
    emit("x", "test")
    read_only_console.page()
    assert Audit().seen()[0] == 3
    Audit().path.write_text("")
    page = read_only_console.page()
    assert "<b class=\"bad\">缺少记录</b>" in page and "完整</b>" not in page
    Audit().path.unlink()
    assert "缺少记录" in read_only_console.page()  # looking at the page does not make it normal

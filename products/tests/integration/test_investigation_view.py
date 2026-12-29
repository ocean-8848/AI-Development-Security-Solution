import json

import pytest
from starlette.testclient import TestClient

from endpoint_inventory import snapshot_history
from security_dashboard import read_only_console
from tool_testing.people import seed
from tool_testing.places import TOOLS


@pytest.fixture(autouse=True)
def staff():
    seed("sec", "sec", "security", "1", "correct horse battery")


def client():
    return TestClient(read_only_console.app('local', 8898), base_url='http://127.0.0.1:8898')


def test_access():
    c = client()
    assert c.get('/fleet').status_code == 401
    assert c.get('/fleet', headers={'host':'external'}).status_code == 421
    assert '尚未导入' in c.get('/fleet?token=local').text
    assert c.post('/fleet').status_code == 405
    assert '/fleet' in c.get('/').text


def test_find_and_follow():
    def load(name, day):
        data = json.loads((TOOLS / 'examples' / name).read_text())
        snapshot_history.save(data, f'2025-01-0{day}T00:00:00Z')
    load('fleet.json', 1)
    c = client()
    c.get('/?token=local')
    doc = c.get('/fleet?q=docs&status=denied').text
    assert 'Cursor' in doc and 'Codex' in doc and 'relay.example' not in doc
    assert '<script>' not in c.get('/fleet', params={'q':'<script>'}).text
    assert '没有匹配' in c.get('/fleet?q=docs&coverage=missing').text
    t = snapshot_history.assign('D02','mcp:docs@1','ops2','2030-01-01')
    load('fleet-retest.json', 2)
    snapshot_history.retest(t,'sec')
    assert 'ops2' in c.get('/fleet?view=tickets&q=docs').text
    assert '待补查' in c.get('/fleet?view=changes').text
    assert 'mcp:docs@1' in c.get('/fleet?batch=1').text
    assert 'mcp:docs@1' not in c.get('/fleet').text
    assert '未报' in c.get('/fleet?view=devices&q=D04').text
    assert '批次不存在' in c.get('/fleet?batch=999').text

import pytest

from endpoint_inventory import snapshot_history
from security_dashboard.read_only_console import page
from tool_testing.people import seed

KEY = 'mcp:docs@1'
ASSET = dict(client='Cursor', kind='mcp', name='docs', version='1')


@pytest.fixture(autouse=True)
def staff():
    seed("sec", "sec", "security", "1", "correct horse battery")


def batch(state='complete', present=True):
    return dict(expected=['A'], denied=[KEY], snapshots=[] if state == 'missing' else [
        dict(device='A', user='u1', coverage=state, assets=[ASSET] if present else [])])


def save(day, data):
    return snapshot_history.save(data, f'2025-01-0{day}T00:00:00Z')


def test_history_and_console():
    save(1, batch())
    assert all(x in page() for x in ['u1','Cursor', KEY, '待分派'])
    ticket = snapshot_history.assign('A', KEY, 'it', '2030-01-01')
    with pytest.raises(ValueError):
        snapshot_history.assign('A', KEY, 'it', '2030-02-01')
    assert snapshot_history.retest(ticket, 'sec') == 'stale'
    save(2, batch())
    assert snapshot_history.retest(ticket, 'sec') == 'present'
    save(3, batch(present=False))
    assert snapshot_history.retest(ticket, 'sec') == 'verified'
    assert snapshot_history.dashboard()['tickets'][0]['closed'] == 3
    assert '复测通过' in page()
    save(4, batch())
    assert snapshot_history.assign('A', KEY, 'it', '2030-01-01') != ticket


@pytest.mark.parametrize('state', ['missing','unsupported','partial'])
def test_blind_spot(state):
    save(1, batch())
    t = snapshot_history.assign('A', KEY, 'it', '2030-01-01')
    save(2, batch(state, False))
    assert snapshot_history.retest(t, 'sec') == 'unknown'
    assert snapshot_history.dashboard()['tickets'][0]['closed'] is None
    assert '待补查' in page()

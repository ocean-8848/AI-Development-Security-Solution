import pytest
from adss import fleet_history as f
from adss.console import page


KEY = 'mcp:docs@1'
ASSET = dict(client='Cursor', kind='mcp', name='docs', version='1')


def batch(state='complete', present=True):
    return dict(expected=['A'], denied=[KEY], snapshots=[] if state == 'missing' else [
        dict(device='A', user='u1', coverage=state, assets=[ASSET] if present else [])])


def save(day, data):
    return f.save(data, f'2025-01-0{day}T00:00:00Z')


def test_history_and_console():
    save(1, batch())
    assert all(x in page() for x in ['u1','Cursor', KEY, '待分派'])
    ticket = f.assign('A', KEY, 'it', '2030-01-01')
    with pytest.raises(ValueError):
        f.assign('A', KEY, 'it', '2030-02-01')
    assert f.retest(ticket, 'sec') == 'stale'
    save(2, batch())
    assert f.retest(ticket, 'sec') == 'present'
    save(3, batch(present=False))
    assert f.retest(ticket, 'sec') == 'verified'
    assert f.dashboard()['tickets'][0]['closed'] == 3
    assert '复测通过' in page()
    save(4, batch())
    assert f.assign('A', KEY, 'it', '2030-01-01') != ticket


@pytest.mark.parametrize('state', ['missing','unsupported','partial'])
def test_blind_spot(state):
    save(1, batch())
    t = f.assign('A', KEY, 'it', '2030-01-01')
    save(2, batch(state, False))
    assert f.retest(t, 'sec') == 'unknown'
    assert f.dashboard()['tickets'][0]['closed'] is None
    assert '待补查' in page()


def test_scope_and_monotonic_time():
    save(2, batch())
    for day, data in [(2,batch()),(1,batch()),(3,dict(expected=['B'],snapshots=[]))]:
        with pytest.raises(ValueError):
            save(day,data)
    with pytest.raises(ValueError):
        f.assign('A', 'mcp:other@1', 'it', '2030-01-01')
    assert len(f.dashboard()['history']) == 1

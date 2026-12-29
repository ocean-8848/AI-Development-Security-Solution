import pytest

from endpoint_inventory import snapshot_history

KEY = 'mcp:docs@1'
ASSET = dict(client='Cursor', kind='mcp', name='docs', version='1')


def batch(state='complete', present=True):
    return dict(expected=['A'], denied=[KEY], snapshots=[] if state == 'missing' else [
        dict(device='A', user='u1', coverage=state, assets=[ASSET] if present else [])])


def save(day, data):
    return snapshot_history.save(data, f'2025-01-0{day}T00:00:00Z')


def test_scope_and_monotonic_time():
    save(2, batch())
    for day, data in [(2,batch()),(1,batch()),(3,dict(expected=['B'],snapshots=[]))]:
        with pytest.raises(ValueError):
            save(day,data)
    with pytest.raises(ValueError):
        snapshot_history.assign('A', 'mcp:other@1', 'it', '2030-01-01')
    assert len(snapshot_history.dashboard()['history']) == 1

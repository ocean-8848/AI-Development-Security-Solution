"""Offline acceptance scenarios, not a payment integration."""
from concurrent.futures import ThreadPoolExecutor
from runpy import run_path
from pathlib import Path

import pytest


@pytest.fixture
def quota():
    cls = run_path(str(Path(__file__).parents[1] / 'examples/payment_drill.py'))['Quota']
    return cls(limit=10, expires=100)


def test_shared_budget(quota):
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda request: quota.hold(request, 6, 1), ['A', 'B']))
    assert sorted(results) == ['limit', 'reserved']
    assert quota.available == 4


def test_unknown_and_replay(quota):
    assert quota.hold('A', 6, 1) == 'reserved'
    assert quota.hold('A', 6, 2) == 'duplicate'
    assert quota.hold('A', 4, 2) == 'conflict'
    assert quota.finish('A', 'unknown') == 'pending'
    assert quota.hold('B', 5, 3) == 'limit'
    assert quota.finish('A', 'settled') == 'settled'
    assert quota.finish('A', 'failed') == 'final'
    assert quota.available == 4


def test_revoke(quota):
    quota.hold('A', 6, 1)
    quota.revoke()
    assert quota.hold('B', 1, 2) == 'stopped'
    assert quota.available == 4
    assert quota.finish('A', 'failed') == 'failed'
    assert quota.available == 10


def test_expiry(quota):
    assert quota.hold('A', 1, 100) == 'stopped'
    for n in (0, -1, 1.1, True):
        with pytest.raises(ValueError):
            quota.hold('A', n, 1)

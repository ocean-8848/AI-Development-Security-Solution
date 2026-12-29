"""K07 test requests: do approvers read what they approve?"""
from inspection_runtime import statistics


def test_catch_rate_interval():
    p, low, high = statistics.catch_rate(8, 2)
    assert p == 0.8 and round(low, 3) == 0.490 and round(high, 3) == 0.943  # published Wilson values for 8 of 10
    assert statistics.catch_rate(0, 0) == (0.0, 0.0, 1.0)

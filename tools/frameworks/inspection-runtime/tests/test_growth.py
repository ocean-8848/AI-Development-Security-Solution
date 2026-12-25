"""The measurement of the tests that say "is linear" finds a quadratic function, also on a busy machine."""
import pytest
from tool_testing import growth


def quadratic(n):
    return lambda: sum(1 for i in range(n) for _ in range(i))


def test_a_quadratic_function_is_found():
    with pytest.raises(AssertionError, match="not linear"):
        growth.assert_linear(quadratic, 4_000)


def test_a_linear_function_passes_when_one_round_was_disturbed(monkeypatch):
    took = iter([0.1, 5.0, 0.11, 0.42])  # small, large: a pause in the first round, a quiet second one
    monkeypatch.setattr(growth, "cpu_time", lambda run: next(took))
    growth.assert_linear(lambda n: lambda: None, 100)

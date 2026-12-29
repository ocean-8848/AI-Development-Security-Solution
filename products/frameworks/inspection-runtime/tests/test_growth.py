"""The measurement of the tests that say "is linear" finds a quadratic function, also on a busy machine and behind a fixed effort."""
import pytest
from tool_testing import growth


def loop(count):
    def run():
        for _ in range(count):
            pass
    return run


@pytest.mark.parametrize("run,size", [
    (lambda n: lambda: sum(1 for i in range(n) for _ in range(i)), 2_000),
    (lambda n: loop(n * n // 1000 + 100_000), 10_000),   # half of its time does not depend on the input, so the ratio of two times looks harmless
    (lambda n: loop(n * n // 100), 10_000)])
def test_a_quadratic_function_is_found(run, size):
    with pytest.raises(AssertionError, match="not linear"):
        growth.assert_linear(run, size)


@pytest.mark.parametrize("run", [lambda n: loop(n), lambda n: loop(n + 100_000)])
def test_a_linear_function_passes_with_and_without_a_fixed_effort(run):
    growth.assert_linear(run, 400_000)


@pytest.mark.parametrize("steps", [lambda n: 5_000, lambda n: n * n // 100_000 + 100_000])
def test_what_cannot_be_measured_is_not_proved(steps, monkeypatch):
    """The times are computed, one microsecond for each step: on a busy machine the noise is larger than this growth, and the refusal then gives the other reason."""
    monkeypatch.setattr(growth, "cpu_time", lambda run, repeats=1: run() * repeats / 1e6)
    with pytest.raises(AssertionError, match="cannot prove"):
        growth.assert_linear(lambda n: lambda: steps(n), 10_000)


def test_the_largest_input_has_a_limit_of_its_own():
    with pytest.raises(AssertionError, match="CPU time"):
        growth.assert_linear(lambda n: loop(n), 3_000_000, most=0.001)


def test_a_linear_function_passes_when_one_round_was_disturbed(monkeypatch):
    took = iter([0.4, 0.4, *(0.03, 5.0, 0.4), *(0.03, 0.1, 0.4), *(0.03, 0.1, 0.4)])  # twice the largest, then the three sizes in each round
    monkeypatch.setattr(growth, "cpu_time", lambda run, repeats=1: next(took))
    growth.assert_linear(lambda n: lambda: None, 100)


def test_a_function_that_stops_early_has_to_be_named_and_must_not_grow():
    growth.assert_linear(lambda n: loop(5_000), 10_000, stops_early=True)
    with pytest.raises(AssertionError, match="not linear"):
        growth.assert_linear(lambda n: loop(n * n // 100), 10_000, stops_early=True)

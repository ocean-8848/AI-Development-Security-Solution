"""Does the time of a function grow with the size of its input, or faster? Measured so that a busy machine does not change the answer.

CPU time of this process, not the clock on the wall; the best of several runs; and the ratio of two sizes, not a number of seconds."""
import time
from collections.abc import Callable

FACTOR = 4       # the large input is four times the small one: a linear function needs 4 times as long, a quadratic one 16 times
LIMIT = 8        # half way between the two, on a scale of ratios
NOISE = 0.02     # seconds below which a measurement says nothing
ROUNDS = 6


def cpu_time(run: Callable[[], object]) -> float:
    t = time.process_time()
    run()
    return time.process_time() - t


def assert_linear(run: Callable[[int], Callable[[], object]], size: int) -> None:
    """`run(n)` prepares an input of size n and returns the call to measure. `size` is the large input. One good round is enough: noise only adds time, so
    a linear function shows its ratio sooner or later, and a quadratic one never does."""
    small, large = run(size // FACTOR), run(size)
    a = b = float("inf")
    for _ in range(ROUNDS):
        a, b = min(a, cpu_time(small)), min(b, cpu_time(large))
        if b <= a * LIMIT + NOISE:
            return
    raise AssertionError(f"{FACTOR} times the input took {b / a:.1f} times as long ({a:.3f} s, {b:.3f} s): not linear")

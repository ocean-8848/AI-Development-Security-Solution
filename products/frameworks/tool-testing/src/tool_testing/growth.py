"""Does the time of a function grow with the size of its input, or faster? Measured so that a busy machine does not change the answer.

CPU time of this process, not the clock on the wall, and the best of several rounds. Three sizes: what counts is how much time each step to the next size adds, so a fixed
effort, such as loading rules, cannot hide the growth. A growth too small to be measured proves nothing, and then the test fails and says so."""
import time
from collections.abc import Callable

FACTOR = 4       # each size is four times the one before: the second step of a linear function adds 4 times as much as the first one, of a quadratic one 16 times
LIMIT = 8        # half way between the two, on a scale of ratios
LONG = 0.1       # seconds of a measurement. A call that is faster runs several times in one measurement
REPEATS = 2000   # at most
VISIBLE = 0.1    # the part of the time at the largest size that the last step has to add. Below that, the growth is lost in the noise
SLACK = 0.03     # what two measurements of the same thing may differ, as a part of the largest
ROUNDS = (3, 10)
MOST = 5.0       # CPU seconds of one call at the largest size. Wide, because a busy processor needs two or three times as long for the same work


def cpu_time(run: Callable[[], object], repeats: int = 1) -> float:
    t = time.process_time()
    for _ in range(repeats):
        run()
    return time.process_time() - t


def assert_linear(run: Callable[[int], Callable[[], object]], size: int, most: float = MOST, stops_early: bool = False) -> None:
    """`run(n)` prepares an input of size n and returns the call to measure. `size` is the largest input. Noise only adds time, so the best times of a linear function
    show its growth sooner or later, and those of a quadratic one never do.
    `stops_early`: the function gives up at the start of such an input, so its time must not grow at all. The caller says so; it is never assumed."""
    calls = [run(size // FACTOR ** 2), run(size // FACTOR), run(size)]
    once = min(cpu_time(calls[-1]) for _ in range(2))
    if once > most:
        raise AssertionError(f"one call with the largest input took {once:.2f} s of CPU time, more than {most} s")
    repeats = min(REPEATS, max(1, round(LONG / max(once, LONG / REPEATS))))
    best = [float("inf")] * 3
    for n in range(1, ROUNDS[1] + 1):
        best = [min(b, cpu_time(c, repeats)) for b, c in zip(best, calls)]
        a, b, c = best
        if stops_early and n >= ROUNDS[0] and c <= a * 2:
            return
        seen = c - b >= VISIBLE * c and c >= LONG / 5
        if n >= ROUNDS[0] and seen and c - b <= (b - a) * LIMIT + SLACK * c:
            return
    if not seen:
        raise AssertionError(f"cannot prove it: the largest input adds too little time to measure ({a:.4f} s, {b:.4f} s, {c:.4f} s). Use a larger one")
    raise AssertionError(f"each input is {FACTOR} times the one before, and the last step added {(c - b) / max(b - a, 1e-9):.1f} times as much time as the first "
                         f"({a:.4f} s, {b:.4f} s, {c:.4f} s): not linear")

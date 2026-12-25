"""Statistics on small samples."""
from __future__ import annotations

import math


def catch_rate(caught: int, missed: int, z: float = 1.96) -> tuple[float, float, float]:
    """Share of test requests that people refused, with the 95% Wilson interval. Few samples give a wide interval."""
    n = caught + missed
    if not n:
        return 0.0, 0.0, 1.0
    p, d = caught / n, 1 + z * z / n
    mid, half = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return p, max(0.0, mid - half), min(1.0, mid + half)

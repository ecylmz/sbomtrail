"""Small statistical helpers shared across analysis modules."""

from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass(frozen=True)
class Interval:
    estimate: float
    lower: float
    upper: float
    numerator: float
    denominator: float
    method: str


def wilson_interval(
    successes: int,
    sample_size: int,
    *,
    population_size: int | None = None,
    confidence: float = 0.95,
) -> Interval:
    """Wilson score interval with an approximate finite-population correction."""
    if sample_size <= 0:
        raise ValueError("sample_size must be positive")
    if successes < 0 or successes > sample_size:
        raise ValueError("successes must lie between zero and sample_size")
    if confidence != 0.95:
        raise ValueError("Only the frozen 95% confidence level is supported")
    z = 1.959963984540054
    proportion = successes / sample_size
    z2 = z * z
    denominator = 1 + z2 / sample_size
    center = (proportion + z2 / (2 * sample_size)) / denominator
    margin = (
        z
        * math.sqrt(
            proportion * (1 - proportion) / sample_size + z2 / (4 * sample_size * sample_size)
        )
        / denominator
    )
    lower = max(0.0, center - margin)
    upper = min(1.0, center + margin)
    method = "Wilson 95%"
    if population_size is not None:
        if population_size < sample_size:
            raise ValueError("population_size cannot be smaller than sample_size")
        if population_size > 1:
            correction = math.sqrt((population_size - sample_size) / (population_size - 1))
        else:
            correction = 0.0
        lower = proportion + correction * (lower - proportion)
        upper = proportion + correction * (upper - proportion)
        method += " with finite-population correction"
    return Interval(
        estimate=proportion,
        lower=max(0.0, lower),
        upper=min(1.0, upper),
        numerator=float(successes),
        denominator=float(sample_size),
        method=method,
    )

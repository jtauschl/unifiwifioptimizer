"""Inclusive numeric bounds as one phrase, for every message a person reads."""


def bounds(low: float, high: float) -> str:
    return f"{low} to {high}"


def span(allowed: range) -> str:
    """The inclusive bounds of a range."""
    return bounds(allowed.start, allowed.stop - 1)

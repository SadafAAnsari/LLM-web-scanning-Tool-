"""Security posture scoring shared by the dashboard, reports and comparisons."""

from __future__ import annotations

from collections.abc import Mapping

WEIGHTS = {
    "Critical": 20.0,
    "High": 10.0,
    "Medium": 4.0,
    "Low": 1.0,
    "Informational": 0.25,
}


def posture_score(counts: Mapping[str, float]) -> float:
    """A transparent 0-100 posture score.

    It is a communication aid, not a certification. A score of 100 means the
    configured passive checks recorded no findings; it does not mean the
    application is secure.
    """
    penalty = 0.0
    for severity, weight in WEIGHTS.items():
        try:
            penalty += float(counts.get(severity, 0) or 0) * weight
        except (TypeError, ValueError):
            continue
    return round(max(0.0, min(100.0, 100.0 - penalty)), 1)


__all__ = ["posture_score"]

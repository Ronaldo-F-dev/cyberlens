"""Minimal CVSS v3.1 base-score calculator and severity mapping.

Only the base metric group is implemented (temporal/environmental scores are
out of scope for an automated scanner, which has no insight into org-specific
mitigations).
"""

from __future__ import annotations

import re

from cyberlens.core.models import Severity

_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR_U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "PR_C": {"N": 0.85, "L": 0.68, "H": 0.5},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"N": 0.0, "L": 0.22, "H": 0.56},
    "I": {"N": 0.0, "L": 0.22, "H": 0.56},
    "A": {"N": 0.0, "L": 0.22, "H": 0.56},
}

_VECTOR_RE = re.compile(
    r"AV:(?P<AV>[NALP])/AC:(?P<AC>[LH])/PR:(?P<PR>[NLH])/UI:(?P<UI>[NR])/"
    r"S:(?P<S>[UC])/C:(?P<C>[NLH])/I:(?P<I>[NLH])/A:(?P<A>[NLH])"
)


def score_from_vector(vector: str) -> float:
    """Compute the CVSS v3.1 base score from a base metric vector string.

    Raises ValueError if the vector does not match the expected CVSS v3.1
    base-metric grammar.
    """
    match = _VECTOR_RE.search(vector)
    if not match:
        raise ValueError(f"Invalid CVSS v3.1 base vector: {vector!r}")
    m = match.groupdict()

    scope_changed = m["S"] == "C"
    pr_key = "PR_C" if scope_changed else "PR_U"

    iss = 1 - (
        (1 - _WEIGHTS["C"][m["C"]])
        * (1 - _WEIGHTS["I"][m["I"]])
        * (1 - _WEIGHTS["A"][m["A"]])
    )
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    if impact <= 0:
        return 0.0

    exploitability = (
        8.22
        * _WEIGHTS["AV"][m["AV"]]
        * _WEIGHTS["AC"][m["AC"]]
        * _WEIGHTS[pr_key][m["PR"]]
        * _WEIGHTS["UI"][m["UI"]]
    )

    if scope_changed:
        base = min(1.08 * (impact + exploitability), 10)
    else:
        base = min(impact + exploitability, 10)

    return _round_up_to_1_decimal(base)


def _round_up_to_1_decimal(value: float) -> float:
    import math

    return math.ceil(value * 10) / 10


def severity_from_score(score: float) -> Severity:
    """Map a CVSS base score to a qualitative severity rating (CVSS v3.1 scale)."""
    if score <= 0:
        return Severity.INFO
    if score < 4.0:
        return Severity.LOW
    if score < 7.0:
        return Severity.MEDIUM
    if score < 9.0:
        return Severity.HIGH
    return Severity.CRITICAL

import pytest

from cyberlens.core.cvss import score_from_vector, severity_from_score
from cyberlens.core.models import Severity


def test_score_matches_known_vector():
    # This is the CVSS vector/score pair from the sample report's "Swagger exposed" finding.
    assert score_from_vector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == 7.5


def test_score_zero_impact_is_zero():
    assert score_from_vector("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0


def test_invalid_vector_raises():
    with pytest.raises(ValueError):
        score_from_vector("not-a-vector")


@pytest.mark.parametrize(
    "score,expected",
    [
        (0.0, Severity.INFO),
        (2.0, Severity.LOW),
        (5.3, Severity.MEDIUM),
        (7.5, Severity.HIGH),
        (9.5, Severity.CRITICAL),
    ],
)
def test_severity_from_score(score, expected):
    assert severity_from_score(score) == expected

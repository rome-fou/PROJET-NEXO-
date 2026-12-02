
from analyzers.risk_scoring import calculate_risk


def test_low_risk():
    result = calculate_risk([])

    assert result["risk_score"] == 0
    assert result["risk_level"] == "faible"


def test_medium_risk():
    result = calculate_risk([
        {"type": "urgence"},
        {"type": "menace"}
    ])

    assert result["risk_score"] == 35
    assert result["risk_level"] == "modere"


def test_high_risk():
    result = calculate_risk([
        {"type": "userinfo"},
        {"type": "ip_address"},
        {"type": "http"}
    ])

    assert result["risk_score"] == 70
    assert result["risk_level"] == "eleve"


def test_invalid_analysis():
    result = calculate_risk(
        [{"type": "invalid_url"}],
        status="invalid"
    )

    assert result["risk_score"] is None
    assert result["risk_level"] == "indetermine"


def test_score_capped_at_100():
    result = calculate_risk([
        {"type": "userinfo"},
        {"type": "ip_address"},
        {"type": "invalid_sender"},
        {"type": "identifiants"},
        {"type": "menace"}
    ])

    assert result["risk_score"] == 100

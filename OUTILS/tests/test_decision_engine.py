
"""
NEXO V1.0 - Tests du moteur de décision.

Ces tests vérifient les conclusions et la
compatibilité avec le générateur de rapports.
"""

import pytest

from analyzers.decision_engine import assess_report
from analysis_service import analyze_content


def test_suspicious_lookalike_url():
    report = analyze_content(
        "url",
        {"url": "https://paypa1.example/login"}
    )

    assert report["decision"]["verdict"] == "suspect"

    assert (
        "brand_lookalike"
        in report["decision"]["reasons"]
    )

    assert report["decision"]["verified_safe"] is False


def test_suspicious_brand_impersonation():
    report = analyze_content(
        "url",
        {
            "url": (
                "https://paypal.com-security.example/login"
            )
        }
    )

    assert report["decision"]["verdict"] == "suspect"


def test_ip_http_requires_verification():
    report = analyze_content(
        "url",
        {"url": "http://203.0.113.8/status"}
    )

    assert report["risk_score"] == 40

    assert (
        report["decision"]["verdict"]
        == "a_verifier"
    )


def test_unusual_port_requires_verification():
    report = analyze_content(
        "url",
        {"url": "https://example.com:8443"}
    )

    assert (
        report["decision"]["verdict"]
        == "a_verifier"
    )


def test_normal_url_not_verified_safe():
    report = analyze_content(
        "url",
        {"url": "https://example.com"}
    )

    assert report["decision"]["verdict"] == "aucun_indice"

    assert report["decision"]["verified_safe"] is False


def test_unknown_phishing_url_not_claimed_safe():
    report = analyze_content(
        "url",
        {"url": "https://secure-account.example"}
    )

    assert report["risk_score"] == 0

    assert (
        report["decision"]["verdict"]
        == "aucun_indice"
    )

    assert report["decision"]["verified_safe"] is False


def test_invalid_url_is_not_evaluable():
    report = analyze_content(
        "url",
        {"url": "https://example..com"}
    )

    assert (
        report["decision"]["verdict"]
        == "analyse_impossible"
    )


def test_suspicious_html_link():
    report = analyze_content(
        "email",
        {
            "sender": "contact@example.com",
            "subject": "Consultez votre espace",
            "body": (
                '<a href="https://pirate.example/login">'
                "https://www.microsoft.com"
                "</a>"
            )
        }
    )

    assert report["decision"]["verdict"] == "suspect"

    assert (
        "link_destination_mismatch"
        in report["decision"]["reasons"]
    )


def test_suspicious_email_combination():
    report = analyze_content(
        "email",
        {
            "sender": "contact@example.com",
            "subject": "Urgent",
            "body": (
                "Confirmez immédiatement "
                "votre mot de passe."
            )
        }
    )

    assert report["decision"]["verdict"] == "suspect"


def test_normal_email_has_no_safety_guarantee():
    report = analyze_content(
        "email",
        {
            "sender": "professeur@example.com",
            "subject": "Réunion",
            "body": "Bonjour, à demain."
        }
    )

    assert (
        report["decision"]["verdict"]
        == "aucun_indice"
    )

    assert report["decision"]["verified_safe"] is False


def test_single_urgency_signal():
    report = analyze_content(
        "email",
        {
            "sender": "professeur@example.com",
            "subject": "Urgent",
            "body": "La salle a changé."
        }
    )

    assert report["decision"]["verdict"] == "a_verifier"


def test_invalid_analysis_type():
    with pytest.raises(ValueError):
        analyze_content(
            "unknown",
            {"url": "https://example.com"}
        )


def test_invalid_data_type():
    with pytest.raises(TypeError):
        analyze_content("url", "example.com")


def test_decision_is_deterministic():
    report = analyze_content(
        "url",
        {"url": "https://paypa1.example"}
    )

    first = assess_report(report)
    second = assess_report(report)

    assert first == second


def test_original_report_fields_preserved():
    report = analyze_content(
        "url",
        {"url": "https://example.com"}
    )

    assert "risk_score" in report
    assert "risk_level" in report
    assert "indicators" in report
    assert "decision" in report
    assert "decision_engine_version" in report


def test_empty_indicators_do_not_mean_safe():
    report = {
        "type": "url",
        "status": "analyzed",
        "risk_score": 0,
        "risk_level": "faible",
        "indicators": []
    }

    decision = assess_report(report)

    assert decision["verdict"] == "aucun_indice"
    assert decision["verified_safe"] is False

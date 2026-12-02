
"""Compatibilité des scores avec le contrat NEXO V0.8."""

from analyzers.url_analyzer import analyze_url
from analyzers.risk_scoring import calculate_risk


def test_previous_brand_score():

    report = analyze_url(
        "https://login.microsoft.com.security-example.com:8443"
    )

    score = calculate_risk(
        report["indicators"],
        report["status"]
    )

    assert score["risk_score"] == 55


def test_previous_ip_http_score():

    report = analyze_url(
        "http://192.0.2.1/login"
    )

    score = calculate_risk(
        report["indicators"],
        report["status"]
    )

    assert score["risk_score"] == 40


def test_new_typosquat_score():

    report = analyze_url(
        "https://paypai.example/login"
    )

    score = calculate_risk(
        report["indicators"],
        report["status"]
    )

    assert score["risk_score"] == 35


def test_unicode_homograph():

    report = analyze_url(
        "https://xn--pypal-4ve.example/login"
    )

    kinds = {
        item["type"]
        for item in report["indicators"]
    }

    assert kinds >= {
        "punycode",
        "brand_homograph"
    }

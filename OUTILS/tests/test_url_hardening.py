
"""Tests supplémentaires V0.9 ; n'altèrent pas la baseline V0.8."""

import pytest

from analyzers.url_analyzer import (
    analyze_url,
    detect_brand_typo
)
from analyzers.risk_scoring import calculate_risk


def kinds(url):
    return {
        i["type"]
        for i in analyze_url(url)["indicators"]
    }


@pytest.mark.parametrize("url,kind", [
    (
        "https://payapl.example/login",
        "brand_typo"
    ),
    (
        "https://paypall.example/login",
        "brand_typo"
    ),
    (
        "https://paypl.example/login",
        "brand_typo"
    ),
    (
        "https://paypai.example/login",
        "brand_typo"
    ),
    (
        "https://paypa1.example/login",
        "brand_lookalike"
    ),
    (
        "https://paypal.com-security.example/login",
        "brand_impersonation"
    ),
    (
        "https://login.microsoft.com.security.example",
        "brand_impersonation"
    ),
    (
        "https://example.com@attacker.example",
        "userinfo"
    ),
    (
        "http://192.0.2.1/login",
        "ip_address"
    ),
    (
        "https://example.com:8443",
        "unusual_port"
    ),
])
def test_flags(url, kind):
    assert kind in kinds(url)


@pytest.mark.parametrize("url", [
    "https://paypal.com",
    "https://login.paypal.com",
    "https://accounts.google.com",
    "https://www.microsoft.com",
    "https://example.com",
    "https://payroll.example",
])
def test_no_brand_false_positives(url):
    assert not {
        x
        for x in kinds(url)
        if x.startswith("brand_")
    }


@pytest.mark.parametrize("url", [
    "https://example..com",
    "https:///login",
    "https://example.com:xyz",
    "https://example.com:99999",
    "https://example.com\\@other.example",
    " https://example.com",
    "https://example.com\n.evil.example",
    "https://user@",
    "https://999.999.999.999",
])
def test_bad_input_never_gets_safe_score(url):

    result = analyze_url(url)

    assert result["status"] != "analyzed"

    scored = calculate_risk(
        result["indicators"],
        result["status"]
    )

    assert scored["risk_level"] == "indetermine"


def test_global_https_ip():

    result = analyze_url("https://8.8.8.8/")

    assert result["status"] == "analyzed"

    assert "ip_address" in kinds(
        "https://8.8.8.8/"
    )

    assert "non_global_ip" not in kinds(
        "https://8.8.8.8/"
    )


def test_private_ip_not_automatically_phishing():

    result = analyze_url(
        "https://192.168.1.1/"
    )

    assert result["status"] == "analyzed"

    assert "non_global_ip" in kinds(
        "https://192.168.1.1/"
    )


def test_no_indicator_does_not_mean_verified():

    result = analyze_url(
        "https://example.com"
    )

    score = calculate_risk(
        result["indicators"],
        result["status"]
    )

    assert score["risk_score"] == 0

    assert (
        score["assessment"]
        == "aucun_indicateur_detecte"
    )

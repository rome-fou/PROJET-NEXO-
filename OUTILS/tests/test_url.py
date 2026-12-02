
from analyzers.url_analyzer import analyze_url
from analyzers.risk_scoring import calculate_risk
from reports.report_generator import build_report


def has_indicator(result, indicator_type):
    """Vérifie la présence d'un indicateur."""
    return any(
        item["type"] == indicator_type
        for item in result["indicators"]
    )


# ==========================================
# TESTS EXISTANTS
# ==========================================

def test_normal_https_url():
    result = analyze_url("https://example.com")

    assert result["status"] == "analyzed"
    assert result["indicator_count"] == 0


def test_http_url():
    result = analyze_url("http://example.com")

    assert has_indicator(result, "http")


def test_ip_address_url():
    result = analyze_url("http://192.0.2.1/login")

    assert has_indicator(result, "ip_address")


def test_punycode_url():
    result = analyze_url("https://xn--exemple-9ua.com")

    assert has_indicator(result, "punycode")


def test_userinfo_url():
    result = analyze_url(
        "https://example.com@attacker.example/login"
    )

    assert result["domain"] == "attacker.example"
    assert has_indicator(result, "userinfo")


def test_invalid_url():
    result = analyze_url("not-a-url")

    assert result["status"] == "unsupported"


# ==========================================
# NOUVEAUX TESTS V0.5
# ==========================================

def test_brand_impersonation():
    result = analyze_url(
        "https://login.microsoft.com.security-example.com"
    )

    assert result["status"] == "analyzed"
    assert has_indicator(result, "brand_impersonation")


def test_legitimate_brand_domain():
    result = analyze_url("https://login.microsoft.com")

    assert not has_indicator(
        result,
        "brand_impersonation"
    )


def test_unusual_port():
    result = analyze_url(
        "https://example.com:8443/login"
    )

    assert has_indicator(result, "unusual_port")


def test_standard_port():
    result = analyze_url("https://example.com:443")

    assert not has_indicator(
        result,
        "unusual_port"
    )


def test_invalid_port():
    result = analyze_url("https://example.com:abc")

    assert result["status"] == "invalid"


def test_invalid_domain():
    result = analyze_url("https://example..com")

    assert result["status"] == "invalid"


def test_missing_hostname():
    result = analyze_url("https:///login")

    assert result["status"] == "invalid"


def test_ipv6_address():
    result = analyze_url(
        "http://[2001:db8::1]/login"
    )

    assert result["status"] == "analyzed"
    assert has_indicator(result, "ip_address")


def test_advanced_report():
    report = build_report("url", {
        "url": (
            "https://login.microsoft.com."
            "security-example.com:8443"
        )
    })

    assert report["status"] == "analyzed"
    assert report["risk_score"] == 55
    assert report["risk_level"] == "modere"

    assert has_indicator(
        report,
        "brand_impersonation"
    )

    assert has_indicator(
        report,
        "unusual_port"
    )


from analyzers.url_analyzer import analyze_url


def test_normal_https_url():
    result = analyze_url("https://example.com")

    assert result["status"] == "analyzed"
    assert result["indicator_count"] == 0


def test_http_url():
    result = analyze_url("http://example.com")

    assert any(
        item["type"] == "http"
        for item in result["indicators"]
    )


def test_ip_address_url():
    result = analyze_url("http://192.0.2.1/login")

    assert any(
        item["type"] == "ip_address"
        for item in result["indicators"]
    )


def test_punycode_url():
    result = analyze_url("https://xn--exemple-9ua.com")

    assert any(
        item["type"] == "punycode"
        for item in result["indicators"]
    )


def test_userinfo_url():
    result = analyze_url("https://example.com@attacker.example/login")

    assert result["domain"] == "attacker.example"
    assert any(
        item["type"] == "userinfo"
        for item in result["indicators"]
    )


def test_invalid_url():
    result = analyze_url("not-a-url")

    assert result["status"] == "unsupported"


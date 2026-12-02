
from analyzers.html_analyzer import analyze_html
from analyzers.email_analyzer import analyze_email
from analyzers.risk_scoring import calculate_risk
from reports.report_generator import build_report


def test_html_link_extraction():
    html = (
        '<a href="https://example.com/login">'
        'Connexion</a>'
    )

    result = analyze_html(html)

    assert result["urls"] == [
        "https://example.com/login"
    ]


def test_html_link_mismatch():
    html = (
        '<a href="https://pirate.example/login">'
        'https://www.microsoft.com</a>'
    )

    result = analyze_html(html)

    assert any(
        item["type"] == "link_destination_mismatch"
        for item in result["indicators"]
    )


def test_legitimate_html_link():
    html = (
        '<a href="https://www.example.com/login">'
        'https://example.com</a>'
    )

    result = analyze_html(html)

    assert result["indicators"] == []


def test_email_detects_html_link():
    result = analyze_email(
        sender="contact@example.com",
        subject="Vérification",
        body=(
            '<a href="https://pirate.example/login">'
            'https://www.microsoft.com</a>'
        )
    )

    assert "https://pirate.example/login" in result["urls"]

    assert any(
        item["type"] == "link_destination_mismatch"
        for item in result["indicators"]
    )


def test_mismatch_risk_score():
    result = calculate_risk([
        {"type": "link_destination_mismatch"}
    ])

    assert result["risk_score"] == 35
    assert result["risk_level"] == "modere"


def test_html_link_in_final_report():
    report = build_report("email", {
        "sender": "contact@example.com",
        "subject": "Informations",
        "body": (
            '<a href="https://pirate.example/login">'
            'https://www.microsoft.com</a>'
        )
    })

    assert any(
        item["type"] == "link_destination_mismatch"
        for item in report["indicators"]
    )

    assert any(
        item["domain"] == "pirate.example"
        for item in report["url_results"]
    )

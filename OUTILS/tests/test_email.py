
from analyzers.email_analyzer import analyze_email


def test_suspicious_email():
    result = analyze_email(
        sender="contact@example.com",
        subject="Urgent : compte suspendu",
        body="Confirmez immédiatement votre mot de passe."
    )

    assert result["indicator_count"] == 3


def test_normal_email():
    result = analyze_email(
        sender="contact@example.com",
        subject="Réunion de demain",
        body="Bonjour, notre réunion est prévue à 14 h."
    )

    assert result["indicator_count"] == 0


def test_extract_urls():
    result = analyze_email(
        sender="contact@example.com",
        subject="Informations",
        body="Visitez https://example.com et http://test.example/path."
    )

    assert result["urls"] == [
        "https://example.com",
        "http://test.example/path"
    ]


def test_invalid_sender():
    result = analyze_email(
        sender="adresse-invalide",
        subject="Bonjour",
        body="Message de test."
    )

    assert any(
        item["type"] == "invalid_sender"
        for item in result["indicators"]
    )


def test_punycode_sender():
    result = analyze_email(
        sender="contact@xn--exemple-9ua.com",
        subject="Bonjour",
        body="Message de test."
    )

    assert any(
        item["type"] == "punycode_domain"
        for item in result["indicators"]
    )

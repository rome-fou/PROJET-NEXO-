
from reports.report_generator import build_report


def test_email_report():
    report = build_report("email", {
        "sender": "contact@example.com",
        "subject": "Urgent : compte suspendu",
        "body": (
            "Confirmez immédiatement votre mot de passe "
            "sur http://example.com/login"
        )
    })

    assert report["analysis_type"] == "email"
    assert report["status"] == "analyzed"
    assert report["risk_score"] == 70
    assert report["risk_level"] == "eleve"
    assert len(report["url_results"]) == 1


def test_url_report():
    report = build_report("url", {
        "url": "http://192.0.2.1/login"
    })

    assert report["risk_score"] == 40
    assert report["risk_level"] == "modere"
    assert report["indicator_count"] == 2


def test_normal_email_report():
    report = build_report("email", {
        "sender": "contact@example.com",
        "subject": "Réunion",
        "body": "Bonjour, rendez-vous demain à 14 h."
    })

    assert report["risk_score"] == 0
    assert report["risk_level"] == "faible"


def test_invalid_url_report():
    report = build_report("url", {
        "url": "not-a-url"
    })

    assert report["risk_score"] is None
    assert report["risk_level"] == "indetermine"


def test_invalid_analysis_type():
    try:
        build_report("unknown", {})
        assert False, "Une exception était attendue"
    except ValueError:
        pass

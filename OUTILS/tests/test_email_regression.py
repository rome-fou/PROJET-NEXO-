
"""
NEXO V1.1 - Tests de régression des demandes sensibles.
"""

from analysis_service import analyze_content


def analyze(body, subject="Information"):
    return analyze_content(
        "email",
        {
            "sender": "support@entreprise.example",
            "reply_to": "contact@autre-domaine.example",
            "subject": subject,
            "body": body,
        }
    )


def indicator_types(report):
    return {
        item["type"]
        for item in report["indicators"]
    }


def test_confirmer_mot_de_passe():
    report = analyze(
        "Veuillez confirmer votre mot de passe "
        "sur https://verification.example/login"
    )

    types = indicator_types(report)

    assert "credential_request" in types
    assert "off_domain_credential_link" in types
    assert "reply_to_mismatch" in types
    assert report["decision"]["verdict"] == "suspect"


def test_confirmez_mot_de_passe():
    report = analyze(
        "Confirmez votre mot de passe."
    )

    assert "credential_request" in indicator_types(report)


def test_saisir_code_verification():
    report = analyze(
        "Veuillez saisir votre code de vérification."
    )

    assert "credential_request" in indicator_types(report)


def test_simple_information_identifiants():
    report = analyze(
        "Vos identifiants de réunion seront "
        "transmis demain."
    )

    assert "credential_request" not in indicator_types(report)

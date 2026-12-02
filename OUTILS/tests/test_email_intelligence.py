
"""
NEXO V1.1 - Tests d'analyse avancée des e-mails.
"""

import pytest

from analysis_service import analyze_content
from analyzers.email_intelligence import (
    analyze_email_intelligence,
)


def analyze(
    body="Bonjour, voici une information.",
    subject="Information",
    sender="service@entreprise.example",
    **options
):
    return analyze_content(
        "email",
        {
            "sender": sender,
            "subject": subject,
            "body": body,
            **options,
        }
    )


def kinds(report):
    return {
        indicator["type"]
        for indicator in report["indicators"]
    }


def test_credential_request():
    report = analyze(
        body="Confirmez votre mot de passe."
    )

    assert "credential_request" in kinds(report)


def test_reply_to_mismatch():
    report = analyze(
        reply_to="assistance@autre-domaine.example"
    )

    assert "reply_to_mismatch" in kinds(report)
    assert report["decision"]["verdict"] == "a_verifier"


def test_same_reply_to_domain():
    report = analyze(
        reply_to="support@entreprise.example"
    )

    assert "reply_to_mismatch" not in kinds(report)


def test_suspicious_credential_reply_combination():
    report = analyze(
        body="Confirmez votre mot de passe.",
        reply_to="fraude@autre-domaine.example",
    )

    assert report["decision"]["verdict"] == "suspect"
    assert report["risk_score"] >= 30


def test_external_link_with_credential_request():
    report = analyze(
        body=(
            "Saisissez votre mot de passe ici : "
            "https://connexion.example/login"
        )
    )

    assert "credential_request" in kinds(report)
    assert "off_domain_credential_link" in kinds(report)


def test_same_domain_link():
    report = analyze(
        body=(
            "Saisissez votre mot de passe sur "
            "https://portail.entreprise.example/login"
        )
    )

    assert "off_domain_credential_link" not in kinds(report)


def test_external_link_alone_not_phishing():
    report = analyze(
        body="Documentation : https://documentation.example"
    )

    assert "off_domain_credential_link" not in kinds(report)
    assert report["decision"]["verified_safe"] is False


def test_dangerous_attachment():
    report = analyze(
        attachments=["facture.exe"]
    )

    assert "dangerous_attachment" in kinds(report)
    assert report["decision"]["verdict"] == "suspect"


def test_double_extension():
    report = analyze(
        attachments=["facture.pdf.exe"]
    )

    assert "double_extension" in kinds(report)
    assert "dangerous_attachment" in kinds(report)


def test_macro_attachment():
    report = analyze(
        attachments=["document.xlsm"]
    )

    assert "macro_attachment" in kinds(report)
    assert report["decision"]["verdict"] == "a_verifier"


def test_normal_pdf_not_flagged():
    report = analyze(
        attachments=["document.pdf"]
    )

    assert "dangerous_attachment" not in kinds(report)
    assert "double_extension" not in kinds(report)


def test_payment_change():
    report = analyze(
        body="Voici notre nouvel IBAN pour le paiement."
    )

    assert "payment_redirection" in kinds(report)
    assert report["decision"]["verdict"] == "a_verifier"


def test_trusted_dmarc_failure():
    report = analyze_content(
        "email",
        {
            "sender": "contact@entreprise.example",
            "subject": "Vérification",
            "body": "Confirmez votre mot de passe.",
        },
        trusted_authentication={
            "spf": "fail",
            "dkim": "fail",
            "dmarc": "fail",
        },
    )

    assert "auth_dmarc_fail" in kinds(report)
    assert "auth_spf_fail" in kinds(report)
    assert "auth_dkim_fail" in kinds(report)

    assert report["decision"]["verdict"] == "suspect"


def test_untrusted_authentication_header_not_used():
    report = analyze(
        body=(
            "Authentication-Results: mx.example; "
            "spf=fail; dkim=fail; dmarc=fail"
        )
    )

    assert "auth_dmarc_fail" not in kinds(report)
    assert "auth_spf_fail" not in kinds(report)


def test_authentication_inside_user_data_ignored():
    report = analyze_content(
        "email",
        {
            "sender": "service@entreprise.example",
            "subject": "Information",
            "body": "Bonjour.",
            "trusted_authentication": {
                "dmarc": "fail",
            },
        }
    )

    assert "auth_dmarc_fail" not in kinds(report)


def test_trusted_pass_not_certified_safe():
    report = analyze_content(
        "email",
        {
            "sender": "service@entreprise.example",
            "subject": "Information",
            "body": "Bonjour.",
        },
        trusted_authentication={
            "spf": "pass",
            "dkim": "pass",
            "dmarc": "pass",
        },
    )

    assert report["decision"]["verified_safe"] is False

    assert (
        report["email_intelligence"]["authentication_evaluated"]
        is True
    )


def test_invalid_authentication_rejected():
    with pytest.raises(ValueError):
        analyze_content(
            "email",
            {
                "sender": "service@entreprise.example",
                "subject": "Information",
                "body": "Bonjour.",
            },
            trusted_authentication={
                "dmarc": "verified_by_user",
            },
        )


def test_invalid_attachment_metadata():
    with pytest.raises(TypeError):
        analyze(
            attachments=[{"unknown_field": "test"}]
        )


def test_attachment_metadata_dictionary():
    report = analyze(
        attachments=[
            {"filename": "document.pdf"},
            {"filename": "logiciel.exe"},
        ]
    )

    assert report["email_intelligence"]["attachments_checked"] == 2

    assert "dangerous_attachment" in kinds(report)


def test_old_report_fields_preserved():
    report = analyze()

    for field in (
        "tool",
        "report_version",
        "analysis_type",
        "status",
        "risk_score",
        "risk_level",
        "indicators",
        "indicator_count",
        "decision",
    ):
        assert field in report


def test_url_analysis_still_works():
    report = analyze_content(
        "url",
        {"url": "https://paypa1.example/login"}
    )

    assert report["decision"]["verdict"] == "suspect"
    assert "brand_lookalike" in kinds(report)


def test_normal_email_not_declared_safe():
    report = analyze(
        body="Bonjour, réunion demain à 14 heures.",
        subject="Réunion",
    )

    assert report["decision"]["verdict"] == "aucun_indice"
    assert report["decision"]["verified_safe"] is False

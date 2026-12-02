
"""
NEXO V1.2 - Tests de comparaison des domaines.
"""

import pytest

from analysis_service import analyze_content

from analyzers.domain_context import (
    registered_domain,
    same_organization_domain,
    validate_approved_domains,
)


def kinds(report):
    return {
        item["type"]
        for item in report["indicators"]
    }


def email_report(
    sender,
    body,
    reply_to=None,
    approved=None
):
    return analyze_content(
        "email",
        {
            "sender": sender,
            "subject": "Vérification",
            "body": body,
            "reply_to": reply_to,
        },
        approved_external_domains=approved,
    )


def test_registered_domain_co_uk():
    assert (
        registered_domain("login.entreprise.co.uk")
        == "entreprise.co.uk"
    )


def test_same_registered_domain():
    assert same_organization_domain(
        "alerts.entreprise.co.uk",
        "portail.entreprise.co.uk"
    )


def test_different_registered_domains():
    assert not same_organization_domain(
        "entreprise.co.uk",
        "entreprise.co.uk.evil.com"
    )


def test_similar_names_are_not_same_organization():
    assert not same_organization_domain(
        "entreprise.com",
        "entreprise-security.com"
    )


def test_private_suffix_is_respected():
    assert not same_organization_domain(
        "client1.blogspot.com",
        "client2.blogspot.com"
    )


def test_subdomain_reply_to_is_not_mismatch():
    report = email_report(
        sender="support@alerts.entreprise.co.uk",
        reply_to="help@entreprise.co.uk",
        body="Bonjour, voici une information.",
    )

    assert "reply_to_mismatch" not in kinds(report)


def test_same_organization_link():
    report = email_report(
        sender="support@alerts.entreprise.co.uk",
        reply_to="help@entreprise.co.uk",
        body=(
            "Confirmez votre mot de passe sur "
            "https://portail.entreprise.co.uk/login"
        ),
    )

    assert "credential_request" in kinds(report)
    assert "off_domain_credential_link" not in kinds(report)
    assert "reply_to_mismatch" not in kinds(report)

    assert report["decision"]["verified_safe"] is False


def test_external_domain_remains_flagged():
    report = email_report(
        sender="support@entreprise.co.uk",
        body=(
            "Confirmez votre mot de passe sur "
            "https://login.prestataire.com/login"
        ),
    )

    assert "off_domain_credential_link" in kinds(report)


def test_approved_provider_reduces_contextual_alert():
    report = email_report(
        sender="support@entreprise.co.uk",
        body=(
            "Confirmez votre mot de passe sur "
            "https://login.prestataire.com/login"
        ),
        approved=["prestataire.com"],
    )

    assert "off_domain_credential_link" not in kinds(report)
    assert "credential_request" in kinds(report)
    assert report["decision"]["verified_safe"] is False


def test_fake_provider_subdomain_not_approved():
    report = email_report(
        sender="support@entreprise.co.uk",
        body=(
            "Confirmez votre mot de passe sur "
            "https://prestataire.com.evil.example/login"
        ),
        approved=["prestataire.com"],
    )

    assert "off_domain_credential_link" in kinds(report)


def test_mixed_links_preserve_warning():
    report = email_report(
        sender="support@entreprise.co.uk",
        body=(
            "Confirmez votre mot de passe sur "
            "https://login.prestataire.com/login "
            "ou https://autre-domaine.com/login"
        ),
        approved=["prestataire.com"],
    )

    assert "off_domain_credential_link" in kinds(report)


def test_approved_provider_does_not_hide_reply_to():
    report = email_report(
        sender="support@entreprise.co.uk",
        reply_to="assistance@prestataire.com",
        body="Bonjour, voici une information.",
        approved=["prestataire.com"],
    )

    assert "reply_to_mismatch" in kinds(report)


def test_untrusted_approval_inside_data_is_ignored():
    report = analyze_content(
        "email",
        {
            "sender": "support@entreprise.co.uk",
            "subject": "Vérification",
            "body": (
                "Confirmez votre mot de passe sur "
                "https://login.prestataire.com/login"
            ),
            "approved_external_domains": [
                "prestataire.com"
            ],
        }
    )

    assert "off_domain_credential_link" in kinds(report)


def test_public_suffix_cannot_be_approved():
    with pytest.raises(ValueError):
        validate_approved_domains(["co.uk"])


def test_urls_not_accepted_as_approved_domains():
    with pytest.raises(ValueError):
        validate_approved_domains([
            "https://prestataire.com"
        ])


def test_strong_brand_indicator_is_preserved():
    report = email_report(
        sender="support@entreprise.co.uk",
        body=(
            "Consultez votre compte sur "
            "https://paypal.com-security.example/login"
        ),
    )

    assert "brand_impersonation" in kinds(report)
    assert report["decision"]["verdict"] == "suspect"


def test_invalid_url_is_not_approved():
    assert not same_organization_domain(
        "entreprise.com",
        "entreprise.com.evil.example"
    )


def test_previous_email_fields_remain():
    report = email_report(
        sender="support@entreprise.com",
        body="Bonjour, réunion demain.",
    )

    for field in (
        "tool",
        "analysis_type",
        "risk_score",
        "risk_level",
        "indicators",
        "indicator_count",
        "email_intelligence",
        "domain_context",
        "decision",
    ):
        assert field in report

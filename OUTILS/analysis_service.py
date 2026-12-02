
"""
NEXO V1.2 - Service d'analyse centralisé.

Nouveautés :
- Comparaison des domaines enregistrables
- Réduction des faux positifs Reply-To
- Prestataires externes configurables par le Backend

Les configurations de confiance ne doivent jamais
provenir directement d'un formulaire utilisateur.
"""

from __future__ import annotations

import json

from analyzers.decision_engine import assess_report
from analyzers.domain_context import refine_email_indicators
from analyzers.email_intelligence import (
    analyze_email_intelligence,
)
from analyzers.risk_scoring import calculate_risk
from reports.report_generator import build_report


def _merge_indicators(original, additional):
    """Combine les indicateurs sans doublon de type."""

    result = list(original)

    known_types = {
        item.get("type")
        for item in result
        if isinstance(item, dict)
    }

    for item in additional:
        kind = item.get("type")

        if kind not in known_types:
            result.append(item)
            known_types.add(kind)

    return result


def analyze_content(
    analysis_type: str,
    data: dict,
    *,
    trusted_authentication=None,
    approved_external_domains=None,
) -> dict:
    """
    Analyse une URL ou un e-mail.

    trusted_authentication :
        Résultats SPF/DKIM/DMARC de source fiable.

    approved_external_domains :
        Domaines de prestataires approuvés uniquement
        par l'administration du Backend.

    Ces deux paramètres ne doivent pas être exposés
    dans les champs d'une requête utilisateur.
    """

    if analysis_type not in ("email", "url"):
        raise ValueError(
            "Type d'analyse non pris en charge."
        )

    if not isinstance(data, dict):
        raise TypeError(
            "Les données doivent être un dictionnaire."
        )

    if analysis_type != "email" and (
        trusted_authentication is not None
        or approved_external_domains is not None
    ):
        raise ValueError(
            "Ces paramètres sont réservés aux e-mails."
        )

    report = build_report(
        analysis_type,
        data
    )

    enhanced_report = dict(report)

    if analysis_type == "email":
        intelligence = analyze_email_intelligence(
            sender=data.get("sender", ""),
            subject=data.get("subject", ""),
            body=data.get("body", ""),
            reply_to=data.get("reply_to"),
            attachments=data.get("attachments"),
            trusted_authentication=trusted_authentication,
        )

        merged = _merge_indicators(
            enhanced_report.get("indicators", []),
            intelligence["indicators"],
        )

        enhanced_report["indicators"] = merged

        # Analyse contextuelle des domaines.
        refined = refine_email_indicators(
            enhanced_report,
            sender=data.get("sender", ""),
            reply_to=data.get("reply_to"),
            approved_external_domains=approved_external_domains,
        )

        enhanced_report["indicators"] = (
            refined["indicators"]
        )

        enhanced_report["domain_context"] = (
            refined["context"]
        )

        enhanced_report["indicator_count"] = len(
            enhanced_report["indicators"]
        )

        # Recalcul à partir des indices conservés.
        scoring = calculate_risk(
            enhanced_report["indicators"],
            enhanced_report.get("status", "analyzed"),
        )

        enhanced_report["risk_score"] = (
            scoring["risk_score"]
        )

        enhanced_report["risk_level"] = (
            scoring["risk_level"]
        )

        enhanced_report["assessment"] = (
            scoring["assessment"]
        )

        enhanced_report["email_intelligence"] = {
            "version": intelligence["version"],
            "links_examined": (
                intelligence["links_examined"]
            ),
            "attachments_checked": (
                intelligence["attachments_checked"]
            ),
            "authentication_evaluated": (
                intelligence["authentication_evaluated"]
            ),
            "authentication_results": (
                intelligence["authentication_results"]
            ),
            "limitations": intelligence["limitations"],
        }

    decision = assess_report(enhanced_report)

    enhanced_report["decision"] = decision
    enhanced_report["decision_engine_version"] = "1.1"

    enhanced_report["recommendations"] = (
        decision["recommendations"]
    )

    return enhanced_report


if __name__ == "__main__":
    examples = [
        {
            "name": "Sous-domaines de la même organisation",
            "data": {
                "sender": "support@alerts.entreprise.co.uk",
                "reply_to": "help@entreprise.co.uk",
                "subject": "Vérification",
                "body": (
                    "Confirmez votre mot de passe sur "
                    "https://portail.entreprise.co.uk/login"
                ),
            },
            "approved": None,
        },
        {
            "name": "Prestataire externe non approuvé",
            "data": {
                "sender": "support@entreprise.co.uk",
                "subject": "Vérification",
                "body": (
                    "Confirmez votre mot de passe sur "
                    "https://login.prestataire.com/login"
                ),
            },
            "approved": None,
        },
        {
            "name": "Prestataire configuré par le Backend",
            "data": {
                "sender": "support@entreprise.co.uk",
                "subject": "Vérification",
                "body": (
                    "Confirmez votre mot de passe sur "
                    "https://login.prestataire.com/login"
                ),
            },
            "approved": ["prestataire.com"],
        },
    ]

    for example in examples:
        report = analyze_content(
            "email",
            example["data"],
            approved_external_domains=example["approved"],
        )

        print("\n" + "=" * 50)
        print(example["name"])

        print(json.dumps(
            {
                "risk_score": report["risk_score"],
                "risk_level": report["risk_level"],
                "indicators": report["indicators"],
                "domain_context": report["domain_context"],
                "decision": report["decision"],
            },
            indent=2,
            ensure_ascii=False,
        ))


"""
NEXO V1.1 - Service d'analyse centralisé.

Point d'entrée :
    analyze_content(analysis_type, data)

Le Backend peut fournir des résultats SPF/DKIM/DMARC
validés via le paramètre séparé trusted_authentication.
"""

from __future__ import annotations

import json

from analyzers.decision_engine import assess_report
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
) -> dict:
    """
    Analyse un e-mail ou une URL.

    Exemple URL :
        analyze_content(
            "url",
            {"url": "https://example.com"}
        )

    Exemple e-mail :
        analyze_content(
            "email",
            {
                "sender": "contact@example.com",
                "subject": "Message",
                "body": "Contenu",
                "reply_to": "contact@example.com",
                "attachments": ["document.pdf"],
            }
        )

    IMPORTANT :
    trusted_authentication doit provenir exclusivement
    du Backend de confiance, jamais d'un formulaire public.
    """

    if analysis_type not in ("email", "url"):
        raise ValueError(
            "Type d'analyse non pris en charge."
        )

    if not isinstance(data, dict):
        raise TypeError(
            "Les données doivent être un dictionnaire."
        )

    if (
        trusted_authentication is not None
        and analysis_type != "email"
    ):
        raise ValueError(
            "L'authentification concerne uniquement les e-mails."
        )

    # Rapport original (V0.9).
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

        # Les nouveaux indices complètent les anciens.
        enhanced_report["indicators"] = _merge_indicators(
            enhanced_report.get("indicators", []),
            intelligence["indicators"],
        )

        enhanced_report["indicator_count"] = len(
            enhanced_report["indicators"]
        )

        # Recalcul pour que le score reflète bien
        # les nouveaux indices.
        scoring = calculate_risk(
            enhanced_report["indicators"],
            enhanced_report.get("status", "analyzed"),
        )

        enhanced_report["risk_score"] = scoring["risk_score"]
        enhanced_report["risk_level"] = scoring["risk_level"]
        enhanced_report["assessment"] = scoring["assessment"]

        # Métadonnées sans reproduction des pièces jointes.
        enhanced_report["email_intelligence"] = {
            "version": intelligence["version"],
            "links_examined": intelligence["links_examined"],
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

    # Interprétation finale.
    decision = assess_report(enhanced_report)

    enhanced_report["decision"] = decision
    enhanced_report["decision_engine_version"] = "1.1"

    # Recommandations cohérentes avec la décision.
    enhanced_report["recommendations"] = (
        decision["recommendations"]
    )

    return enhanced_report


if __name__ == "__main__":

    examples = [
        {
            "type": "email",
            "data": {
                "sender": "support@entreprise.example",
                "reply_to": "contact@autre-domaine.example",
                "subject": "Vérification de sécurité",
                "body": (
                    "Veuillez confirmer votre mot de passe "
                    "sur https://verification.example/login"
                ),
                "attachments": [],
            },
        },
        {
            "type": "email",
            "data": {
                "sender": "documents@entreprise.example",
                "subject": "Document à consulter",
                "body": "Veuillez consulter le document joint.",
                "attachments": ["facture.pdf.exe"],
            },
        },
        {
            "type": "url",
            "data": {
                "url": "https://paypa1.example/login",
            },
        },
    ]

    for example in examples:

        result = analyze_content(
            example["type"],
            example["data"],
        )

        print("\n" + "=" * 50)

        print(json.dumps(
            result,
            indent=2,
            ensure_ascii=False,
        ))

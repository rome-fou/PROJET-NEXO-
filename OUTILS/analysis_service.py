
"""
NEXO V1.0 - Service d'analyse centralisé.

Point d'entrée utilisable par le Backend.
Compatible avec le générateur de rapports existant.
"""

from __future__ import annotations

from analyzers.decision_engine import assess_report
from reports.report_generator import build_report


def analyze_content(
    analysis_type: str,
    data: dict
) -> dict:
    """
    Analyse un e-mail ou une URL.

    analysis_type :
        "email" ou "url"

    data :
        Pour une URL :
            {"url": "https://example.com"}

        Pour un e-mail :
            {
                "sender": "contact@example.com",
                "subject": "Sujet",
                "body": "Contenu du message"
            }

    Retourne le rapport NEXO enrichi d'une décision.
    """

    if analysis_type not in ("email", "url"):
        raise ValueError(
            "Type d'analyse non pris en charge."
        )

    if not isinstance(data, dict):
        raise TypeError(
            "Les données doivent être un dictionnaire."
        )

    # Utilise le moteur existant du groupe 3.
    report = build_report(
        analysis_type,
        data
    )

    # Ajoute une conclusion explicable.
    decision = assess_report(report)

    # Copie pour conserver le rapport initial.
    enhanced_report = dict(report)

    enhanced_report["decision"] = decision
    enhanced_report["decision_engine_version"] = "1.0"

    return enhanced_report


if __name__ == "__main__":

    import json

    examples = [
        {
            "type": "url",
            "data": {
                "url": "https://paypa1.example/login"
            }
        },
        {
            "type": "url",
            "data": {
                "url": "http://203.0.113.8/status"
            }
        },
        {
            "type": "url",
            "data": {
                "url": "https://secure-account.example"
            }
        },
    ]

    for example in examples:

        report = analyze_content(
            example["type"],
            example["data"]
        )

        print("\n" + "=" * 50)

        print(
            json.dumps(
                report,
                indent=2,
                ensure_ascii=False
            )
        )

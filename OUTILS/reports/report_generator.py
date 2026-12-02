
from datetime import datetime, timezone

from analyzers.email_analyzer import analyze_email
from analyzers.url_analyzer import analyze_url
from analyzers.risk_scoring import calculate_risk


def build_report(analysis_type: str, data: dict) -> dict:
    """Génère un rapport NEXO pour un e-mail ou une URL."""

    if analysis_type == "email":
        result = analyze_email(
            sender=data.get("sender", ""),
            subject=data.get("subject", ""),
            body=data.get("body", "")
        )

        indicators = result["indicators"].copy()
        url_results = []

        for url in result["urls"]:
            url_result = analyze_url(url)
            url_results.append(url_result)

            for indicator in url_result["indicators"]:
                indicators.append({
                    **indicator,
                    "source": "url",
                    "url": url
                })

        # Ne pas masquer les URL impossibles à analyser.
        incomplete = any(
            item["status"] != "analyzed"
            for item in url_results
        )

        status = "incomplete" if incomplete else "analyzed"

    elif analysis_type == "url":
        result = analyze_url(data.get("url", ""))
        indicators = result["indicators"]
        url_results = []
        status = result["status"]

    else:
        raise ValueError("Type d'analyse non pris en charge")

    risk = calculate_risk(indicators, status=status)

    if status != "analyzed":
        recommendations = [
            "L'analyse est incomplète ou impossible.",
            "Ne considérez pas ce contenu comme sûr."
        ]
    elif risk["risk_level"] == "eleve":
        recommendations = [
            "Évitez toute interaction avec ce contenu.",
            "Vérifiez son authenticité par un canal officiel."
        ]
    elif risk["risk_level"] == "modere":
        recommendations = [
            "Plusieurs indices nécessitent une vérification.",
            "Ne transmettez aucune information sensible."
        ]
    else:
        recommendations = [
            "Aucun indice majeur n'a été détecté par ces règles.",
            "Ce résultat ne garantit pas la sécurité du contenu."
        ]

    return {
        "tool": "NEXO",
        "report_version": "0.1",
        "analysis_type": analysis_type,
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "status": status,
        "risk_score": risk["risk_score"],
        "risk_level": risk["risk_level"],
        "indicators": indicators,
        "indicator_count": len(indicators),
        "url_results": url_results,
        "recommendations": recommendations,
        "disclaimer": (
            "Résultat indicatif basé sur des règles limitées. "
            "Il ne constitue pas une garantie de sécurité."
        )
    }

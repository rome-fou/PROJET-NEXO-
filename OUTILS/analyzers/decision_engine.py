
"""
NEXO V1.0 - Moteur de décision explicable.

Objectifs :
- Séparer le score heuristique de la conclusion.
- Ne jamais garantir qu'un contenu est sécurisé.
- Distinguer les indices forts des indices contextuels.
- Fournir des recommandations compréhensibles.
- Reconnaître correctement les types d'analyse NEXO.

Aucun accès réseau.
"""

from __future__ import annotations


STRONG_INDICATORS = {
    "brand_impersonation",
    "brand_lookalike",
    "brand_typo",
    "brand_homograph",
    "link_destination_mismatch",
}


CONTEXTUAL_INDICATORS = {
    "http",
    "ip_address",
    "non_global_ip",
    "unusual_port",
    "punycode",
    "punycode_domain",
    "userinfo",
    "invalid_sender",
    "urgence",
    "menace",
    "identifiants",
}


SUSPICIOUS_EMAIL_COMBINATIONS = (
    {"urgence", "identifiants"},
    {"menace", "identifiants"},
)


def _unique_types(indicators):
    """Retourne les types d'indicateurs sans doublon."""

    result = set()

    for item in indicators:

        if not isinstance(item, dict):
            continue

        kind = item.get("type")

        if isinstance(kind, str) and kind:
            result.add(kind)

    return result


def _result(
    verdict,
    severity,
    explanation,
    reasons,
    recommendations
):
    """Construit une décision au format stable."""

    return {
        "verdict": verdict,
        "severity": severity,
        "explanation": explanation,
        "reasons": sorted(reasons),
        "recommendations": recommendations,
        "verified_safe": False,
        "decision_version": "1.0",
    }


def assess_report(report: dict) -> dict:
    """
    Analyse un rapport NEXO existant.

    Verdicts possibles :
        suspect
        a_verifier
        aucun_indice
        analyse_impossible

    Aucun verdict ne certifie la sécurité du contenu.
    """

    if not isinstance(report, dict):
        raise TypeError(
            "Le rapport doit être un dictionnaire."
        )

    status = report.get("status")
    indicators = report.get("indicators", [])

    if not isinstance(indicators, list):
        indicators = []

    types = _unique_types(indicators)

    # Compatibilité avec la structure réelle des
    # rapports générés par NEXO.
    analysis_type = report.get(
        "analysis_type",
        report.get("type")
    )

    # Une analyse impossible ne doit jamais être
    # interprétée comme un résultat négatif.
    if (
        status != "analyzed"
        or report.get("risk_score") is None
        or report.get("risk_level") == "indetermine"
    ):
        return _result(
            verdict="analyse_impossible",
            severity="indetermine",
            explanation=(
                "NEXO n'a pas pu analyser correctement "
                "ce contenu. Sa sécurité ne peut pas "
                "être évaluée."
            ),
            reasons=types,
            recommendations=[
                "Vérifier la validité des données fournies.",
                "Ne pas considérer ce résultat comme sûr.",
                "Effectuer une vérification complémentaire.",
            ]
        )

    strong_matches = types & STRONG_INDICATORS

    # Imitation de marque, tromperie dans un lien HTML,
    # ou autre indice fort.
    if strong_matches:
        return _result(
            verdict="suspect",
            severity="eleve",
            explanation=(
                "NEXO a identifié un indice de tromperie "
                "important, notamment une imitation de "
                "domaine ou un lien HTML trompeur."
            ),
            reasons=strong_matches,
            recommendations=[
                "Éviter de cliquer sur le lien concerné.",
                "Ne pas transmettre d'identifiants.",
                "Accéder au service depuis son adresse "
                "officielle saisie indépendamment.",
                "Signaler le contenu si nécessaire.",
            ]
        )

    # Combinaisons de signes suspects dans les e-mails.
    # Correction : NEXO utilise 'analysis_type'.
    if analysis_type == "email":

        for combination in SUSPICIOUS_EMAIL_COMBINATIONS:

            if combination.issubset(types):
                return _result(
                    verdict="suspect",
                    severity="modere",
                    explanation=(
                        "Le message combine une demande "
                        "d'informations sensibles avec "
                        "des éléments de pression."
                    ),
                    reasons=combination,
                    recommendations=[
                        "Ne pas transmettre de mot de passe "
                        "ou de code de vérification.",
                        "Contacter l'expéditeur par un "
                        "canal indépendant.",
                        "Vérifier l'origine du message.",
                    ]
                )

    # Des indices isolés ne suffisent pas à
    # conclure à une tentative de phishing.
    if types:
        return _result(
            verdict="a_verifier",
            severity="contextuel",
            explanation=(
                "NEXO a détecté des éléments nécessitant "
                "une vérification, mais ils ne suffisent "
                "pas à conclure à une fraude."
            ),
            reasons=types,
            recommendations=[
                "Vérifier le contexte du contenu.",
                "Contrôler l'identité de l'expéditeur "
                "ou du service concerné.",
                "Éviter de fournir des informations "
                "sensibles sans vérification.",
            ]
        )

    # Zéro indicateur n'est pas une preuve de sécurité.
    return _result(
        verdict="aucun_indice",
        severity="non_verifie",
        explanation=(
            "Aucun indice suspect connu n'a été détecté. "
            "Cela ne garantit pas que le contenu soit sûr : "
            "certaines attaques échappent à ces règles."
        ),
        reasons=[],
        recommendations=[
            "Vérifier la destination avant toute action.",
            "Ne pas interpréter ce résultat comme "
            "une certification de sécurité.",
        ]
    )

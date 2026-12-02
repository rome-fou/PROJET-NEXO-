
"""
NEXO V1.1 - Moteur de décision explicable.

Le verdict ne constitue jamais une certification
de sécurité ni une preuve définitive de fraude.
"""

from __future__ import annotations


STRONG_INDICATORS = {
    "brand_impersonation",
    "brand_lookalike",
    "brand_typo",
    "brand_homograph",
    "link_destination_mismatch",
    "dangerous_attachment",
    "double_extension",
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
    "credential_request",
    "reply_to_mismatch",
    "off_domain_credential_link",
    "payment_redirection",
    "macro_attachment",
    "auth_spf_fail",
    "auth_dkim_fail",
    "auth_dmarc_fail",
}

SUSPICIOUS_EMAIL_COMBINATIONS = (
    {"urgence", "identifiants"},
    {"menace", "identifiants"},
    {"credential_request", "reply_to_mismatch"},
    {"credential_request", "auth_dmarc_fail"},
)


def _unique_types(indicators):
    """Récupère les types d'indicateurs."""

    types = set()

    for item in indicators:
        if not isinstance(item, dict):
            continue

        kind = item.get("type")

        if isinstance(kind, str) and kind:
            types.add(kind)

    return types


def _result(
    verdict,
    severity,
    explanation,
    reasons,
    recommendations
):
    """Génère le résultat d'une décision."""

    return {
        "verdict": verdict,
        "severity": severity,
        "explanation": explanation,
        "reasons": sorted(reasons),
        "recommendations": recommendations,
        "verified_safe": False,
        "decision_version": "1.1",
    }


def assess_report(report: dict) -> dict:
    """Interprète les indices présents dans un rapport NEXO."""

    if not isinstance(report, dict):
        raise TypeError(
            "Le rapport doit être un dictionnaire."
        )

    indicators = report.get("indicators", [])

    if not isinstance(indicators, list):
        indicators = []

    types = _unique_types(indicators)

    analysis_type = report.get(
        "analysis_type",
        report.get("type")
    )

    # Impossible de tirer une conclusion valide.
    if (
        report.get("status") != "analyzed"
        or report.get("risk_score") is None
        or report.get("risk_level") == "indetermine"
    ):
        return _result(
            "analyse_impossible",
            "indetermine",
            (
                "NEXO n'a pas pu analyser correctement "
                "ce contenu. Sa sécurité n'est pas vérifiée."
            ),
            types,
            [
                "Contrôler les données fournies.",
                "Ne pas considérer ce contenu comme sûr.",
                "Effectuer une vérification complémentaire.",
            ],
        )

    strong = types & STRONG_INDICATORS

    if strong:
        return _result(
            "suspect",
            "eleve",
            (
                "NEXO a trouvé un indice important : "
                "imitation potentielle, lien trompeur "
                "ou pièce jointe potentiellement dangereuse."
            ),
            strong,
            [
                "Éviter d'ouvrir le lien ou la pièce jointe.",
                "Ne pas communiquer de données sensibles.",
                "Vérifier l'origine par un canal indépendant.",
                "Signaler le contenu si nécessaire.",
            ],
        )

    if analysis_type == "email":
        for combination in SUSPICIOUS_EMAIL_COMBINATIONS:

            if combination.issubset(types):
                return _result(
                    "suspect",
                    "modere",
                    (
                        "Le message combine plusieurs "
                        "éléments compatibles avec une "
                        "tentative de phishing."
                    ),
                    combination,
                    [
                        "Ne pas transmettre d'identifiants.",
                        "Vérifier l'expéditeur directement.",
                        "Contacter le service concerné "
                        "par un canal indépendant.",
                    ],
                )

    if types:
        return _result(
            "a_verifier",
            "contextuel",
            (
                "Certains indices méritent une vérification, "
                "mais ils ne suffisent pas à établir "
                "une tentative de fraude."
            ),
            types,
            [
                "Vérifier le contexte du message.",
                "Contrôler l'identité de l'expéditeur.",
                "Éviter les actions sensibles "
                "avant vérification.",
            ],
        )

    return _result(
        "aucun_indice",
        "non_verifie",
        (
            "Aucun indice suspect connu n'a été détecté. "
            "Cela ne garantit pas que le contenu soit sûr."
        ),
        [],
        [
            "Vérifier le contenu avant toute action.",
            "Ne pas interpréter ce résultat comme "
            "une garantie de sécurité.",
        ],
    )

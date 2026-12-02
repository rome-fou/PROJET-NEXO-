
"""Score indicatif : absence d'alerte != preuve de sécurité.

Compatibilité des champs avec NEXO V0.8.
"""

RISK_WEIGHTS = {
    # Analyse e-mail
    "urgence": 15,
    "menace": 20,
    "identifiants": 20,
    "invalid_sender": 25,
    "invalid_domain": 20,
    "punycode_domain": 10,

    # Analyse URL
    "http": 15,
    "ip_address": 25,
    "punycode": 10,
    "userinfo": 30,

    # Analyse HTML
    "link_destination_mismatch": 35,

    # Règles des versions précédentes
    "unusual_port": 15,
    "brand_impersonation": 40,
    "brand_lookalike": 35,

    # Nouvelles règles V0.9
    "brand_typo": 35,
    "brand_homograph": 45,

    # Indicateur contextuel : pas une preuve de fraude
    "non_global_ip": 0,
}

INVALID_TYPES = {
    "invalid_scheme",
    "invalid_url",
    "invalid_domain",
}


def calculate_risk(
    indicators: list[dict],
    status: str = "analyzed"
) -> dict:
    """Calcule un score heuristique indicatif."""

    types = {
        item.get("type")
        for item in indicators
        if isinstance(item, dict)
    }

    if (
        status != "analyzed"
        or types.intersection(INVALID_TYPES)
    ):
        return {
            "risk_score": None,
            "risk_level": "indetermine",
            "message": (
                "Analyse impossible ou insuffisante."
            ),
            "assessment": "non_evaluable",
        }

    score = min(
        sum(
            RISK_WEIGHTS.get(kind, 0)
            for kind in types
        ),
        100
    )

    if score >= 60:
        level = "eleve"
    elif score >= 30:
        level = "modere"
    else:
        level = "faible"

    return {
        "risk_score": score,
        "risk_level": level,
        "message": (
            "Indice heuristique : aucun score ne "
            "garantit qu'une URL soit sûre."
        ),
        "assessment": (
            "indicateurs_detectes"
            if types
            else "aucun_indicateur_detecte"
        ),
    }

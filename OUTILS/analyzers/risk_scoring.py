
"""
NEXO - Moteur de score de risque V0.8

Les scores sont fondés sur des règles heuristiques.
Ils ne représentent pas une probabilité de phishing.
"""

RISK_WEIGHTS = {
    # Analyse des e-mails
    "urgence": 15,
    "menace": 20,
    "identifiants": 20,
    "invalid_sender": 25,
    "invalid_domain": 20,
    "punycode_domain": 10,

    # Analyse des URL
    "http": 15,
    "ip_address": 25,
    "punycode": 10,
    "userinfo": 30,

    # Analyse HTML
    "link_destination_mismatch": 35,

    # Règles V0.5 et V0.6
    "unusual_port": 15,
    "brand_impersonation": 40,

    # Nouvelle règle V0.8
    "brand_lookalike": 35,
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
    """Calcule une estimation de risque sur 100."""

    types = {
        item["type"]
        for item in indicators
    }

    if (
        status != "analyzed"
        or types.intersection(INVALID_TYPES)
    ):
        return {
            "risk_score": None,
            "risk_level": "indetermine",
            "message": "Analyse impossible ou insuffisante."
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
            "Ce résultat est une estimation fondée "
            "sur des règles limitées et non une "
            "garantie de sécurité."
        )
    }

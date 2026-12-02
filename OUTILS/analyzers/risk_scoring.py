
# Pondérations initiales, à ajuster après évaluation.
RISK_WEIGHTS = {
    "urgence": 15,
    "menace": 20,
    "identifiants": 20,
    "invalid_sender": 25,
    "invalid_domain": 20,
    "punycode_domain": 10,
    "http": 15,
    "ip_address": 25,
    "punycode": 10,
    "userinfo": 30,
    "link_destination_mismatch": 35,
}

# Ces anomalies empêchent une conclusion de risque fiable.
INVALID_TYPES = {
    "invalid_scheme",
    "invalid_url",
    "invalid_domain",
}


def calculate_risk(
    indicators: list[dict],
    status: str = "analyzed"
) -> dict:
    """Calcule un score indicatif à partir des anomalies."""

    types = {
        item["type"]
        for item in indicators
    }

    if status != "analyzed" or types.intersection(INVALID_TYPES):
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
            "Ce résultat est une estimation, "
            "pas une garantie de sécurité."
        )
    }

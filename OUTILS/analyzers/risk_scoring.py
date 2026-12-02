
"""
NEXO V1.1 - Calcul de risque heuristique.

Ce score n'est pas une probabilité de phishing.
Les pondérations sont expérimentales.
"""

RISK_WEIGHTS = {
    # E-mails - règles historiques
    "urgence": 15,
    "menace": 20,
    "identifiants": 20,
    "invalid_sender": 25,
    "invalid_domain": 20,
    "punycode_domain": 10,

    # URL
    "http": 15,
    "ip_address": 25,
    "punycode": 10,
    "userinfo": 30,

    # HTML
    "link_destination_mismatch": 35,

    # Détection des domaines
    "unusual_port": 15,
    "brand_impersonation": 40,
    "brand_lookalike": 35,
    "brand_typo": 35,
    "brand_homograph": 45,

    # Indicateur contextuel
    "non_global_ip": 0,

    # NEXO V1.1 - Analyse e-mail avancée
    "credential_request": 25,
    "reply_to_mismatch": 10,
    "off_domain_credential_link": 15,
    "payment_redirection": 20,
    "dangerous_attachment": 45,
    "double_extension": 35,
    "macro_attachment": 15,

    # Authentification signalée par un service fiable
    "auth_spf_fail": 10,
    "auth_dkim_fail": 10,
    "auth_dmarc_fail": 25,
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
    """Calcule une estimation de risque de 0 à 100."""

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
        risk_level = "eleve"
    elif score >= 30:
        risk_level = "modere"
    else:
        risk_level = "faible"

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "message": (
            "Score heuristique indicatif. "
            "Il ne prouve ni la fraude ni la sécurité."
        ),
        "assessment": (
            "indicateurs_detectes"
            if types
            else "aucun_indicateur_detecte"
        ),
    }

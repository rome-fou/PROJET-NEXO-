
"""
NEXO - Analyseur d'URL V0.8

Analyse statique des URL :
- Validation des noms d'hotes
- Detection HTTP et adresses IP
- Detection Punycode et userinfo
- Detection des ports inhabituels
- Imitations de domaines connus
- Certaines substitutions typographiques

Aucune requete reseau n'est effectuee.
"""

import ipaddress
import re
from urllib.parse import urlsplit


TRUSTED_DOMAINS = (
    "microsoft.com",
    "google.com",
    "paypal.com",
)

HOST_LABEL = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)

# Substitutions visuelles prises en charge en V0.8.
# Chaque paire contient une lettre et un chiffre.
VISUAL_SUBSTITUTIONS = {
    frozenset(("l", "1")),
    frozenset(("o", "0")),
    frozenset(("s", "5")),
    frozenset(("e", "3")),
    frozenset(("b", "8")),
    frozenset(("a", "4")),
    frozenset(("g", "9")),
    frozenset(("t", "7")),
}


def add_indicator(indicators, kind, description):
    """Ajoute un indicateur."""
    indicators.append({
        "type": kind,
        "description": description
    })


def invalid_result(url, kind, description, status="invalid"):
    """Génère un résultat d'analyse invalide."""
    return {
        "type": "url",
        "url": url,
        "domain": None,
        "indicators": [{
            "type": kind,
            "description": description
        }],
        "indicator_count": 1,
        "status": status
    }


def validate_hostname(hostname):
    """Vérifie la structure d'un nom d'hôte."""

    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass

    try:
        ascii_host = (
            hostname.encode("idna")
            .decode("ascii")
            .lower()
        )
    except UnicodeError:
        return False

    if len(ascii_host) > 253:
        return False

    labels = ascii_host.rstrip(".").split(".")

    if len(labels) < 2:
        return False

    return all(
        HOST_LABEL.fullmatch(label)
        for label in labels
    )


def detect_brand_impersonation(domain):
    """Détecte certaines imitations de domaines connus."""

    domain = domain.lower().rstrip(".")

    for trusted in TRUSTED_DOMAINS:

        if domain == trusted or domain.endswith("." + trusted):
            continue

        # Exemple : login.microsoft.com.security.example
        subdomain_pattern = (
            r"(^|\.)" + re.escape(trusted) + r"\."
        )

        # Exemple : paypal.com-security.example
        prefix_pattern = (
            r"(^|\.)" + re.escape(trusted) + r"[-_]"
        )

        if (
            re.search(subdomain_pattern, domain)
            or re.search(prefix_pattern, domain)
        ):
            return trusted

    return None


def is_visual_lookalike(candidate, brand):
    """
    Détecte une substitution visuelle unique.

    Exemple :
    paypa1 -> paypal

    Les suppressions, ajouts et substitutions arbitraires
    ne sont pas pris en charge.
    """

    if len(candidate) != len(brand):
        return False

    differences = [
        (left, right)
        for left, right in zip(candidate, brand)
        if left != right
    ]

    if len(differences) != 1:
        return False

    return (
        frozenset(differences[0])
        in VISUAL_SUBSTITUTIONS
    )


def detect_brand_lookalike(domain):
    """
    Cherche des labels ressemblant à des marques connues.

    Exemple :
    paypa1.example
    login.paypa1.example

    La règle ne détermine pas le domaine enregistrable.
    Elle constitue uniquement un indice heuristique.
    """

    domain = domain.lower().rstrip(".")

    # Ne pas signaler les domaines officiels connus.
    for trusted in TRUSTED_DOMAINS:
        if domain == trusted or domain.endswith("." + trusted):
            return None

    labels = domain.split(".")

    # Exclure la dernière partie (exemple : com, example).
    candidates = labels[:-1]

    for trusted in TRUSTED_DOMAINS:
        brand = trusted.split(".")[0]

        for candidate in candidates:
            if is_visual_lookalike(candidate, brand):
                return trusted

    return None


def analyze_url(url: str) -> dict:
    """Analyse statiquement une URL sans visiter le site."""

    if not isinstance(url, str):
        return invalid_result(
            str(url),
            "invalid_url",
            "L'URL doit être une chaîne de caractères"
        )

    original_url = url
    url = url.strip()

    if not url:
        return invalid_result(
            original_url,
            "invalid_url",
            "URL vide"
        )

    if any(
        char.isspace() or ord(char) < 32
        for char in url
    ):
        return invalid_result(
            original_url,
            "invalid_url",
            "L'URL contient des caractères interdits"
        )

    try:
        parsed = urlsplit(url)

        if parsed.scheme.lower() not in ("http", "https"):
            return invalid_result(
                original_url,
                "invalid_scheme",
                "Protocole non pris en charge",
                status="unsupported"
            )

        hostname = parsed.hostname

        if not hostname:
            return invalid_result(
                original_url,
                "invalid_domain",
                "Nom d'hôte absent"
            )

        if not validate_hostname(hostname):
            return invalid_result(
                original_url,
                "invalid_domain",
                "Nom d'hôte invalide"
            )

        port = parsed.port
        domain = hostname.lower().rstrip(".")

        try:
            ascii_domain = (
                domain.encode("idna")
                .decode("ascii")
                .lower()
            )
        except UnicodeError:
            return invalid_result(
                original_url,
                "invalid_domain",
                "Domaine impossible à convertir"
            )

        indicators = []

        # Connexion HTTP non chiffrée
        if parsed.scheme.lower() == "http":
            add_indicator(
                indicators,
                "http",
                "Connexion HTTP non chiffrée"
            )

        # Adresse IP directement dans l'URL
        is_ip_address = False

        try:
            ipaddress.ip_address(domain)
            is_ip_address = True

            add_indicator(
                indicators,
                "ip_address",
                "URL utilisant directement une adresse IP"
            )

        except ValueError:
            pass

        # Domaine internationalisé
        if not is_ip_address and any(
            label.startswith("xn--")
            for label in ascii_domain.split(".")
        ):
            add_indicator(
                indicators,
                "punycode",
                "Domaine internationalisé à examiner"
            )

        # Informations avant le caractère @
        if parsed.username is not None:
            add_indicator(
                indicators,
                "userinfo",
                "Présence d'informations avant le caractère @"
            )

        # Port non standard
        standard_ports = {
            "http": 80,
            "https": 443
        }

        if (
            port is not None
            and port != standard_ports[parsed.scheme.lower()]
        ):
            add_indicator(
                indicators,
                "unusual_port",
                f"Port non standard détecté : {port}"
            )

        # Les règles de marque ne concernent pas les IP.
        if not is_ip_address:

            impersonated_brand = detect_brand_impersonation(
                ascii_domain
            )

            if impersonated_brand:
                add_indicator(
                    indicators,
                    "brand_impersonation",
                    (
                        "Le nom d'hôte contient un domaine connu "
                        f"mais n'appartient pas à "
                        f"{impersonated_brand}"
                    )
                )

            lookalike_brand = detect_brand_lookalike(
                ascii_domain
            )

            if lookalike_brand:
                add_indicator(
                    indicators,
                    "brand_lookalike",
                    (
                        "Le nom d'hôte ressemble à "
                        f"{lookalike_brand} par substitution "
                        "d'un caractère"
                    )
                )

        return {
            "type": "url",
            "url": original_url,
            "domain": domain,
            "indicators": indicators,
            "indicator_count": len(indicators),
            "status": "analyzed"
        }

    except ValueError:
        return invalid_result(
            original_url,
            "invalid_url",
            "URL malformée ou port invalide"
        )

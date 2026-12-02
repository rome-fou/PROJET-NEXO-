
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
        ascii_host = hostname.encode("idna").decode("ascii").lower()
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

        # Domaine officiel et sous-domaines légitimes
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
                domain.encode("idna").decode("ascii").lower()
            )
        except UnicodeError:
            return invalid_result(
                original_url,
                "invalid_domain",
                "Domaine impossible à convertir"
            )

        indicators = []

        # Connexion HTTP
        if parsed.scheme.lower() == "http":
            add_indicator(
                indicators,
                "http",
                "Connexion HTTP non chiffrée"
            )

        # Adresse IP dans l'URL
        try:
            ipaddress.ip_address(domain)

            add_indicator(
                indicators,
                "ip_address",
                "URL utilisant directement une adresse IP"
            )
        except ValueError:
            pass

        # Domaine internationalisé
        if any(
            label.startswith("xn--")
            for label in ascii_domain.split(".")
        ):
            add_indicator(
                indicators,
                "punycode",
                "Domaine internationalisé à examiner"
            )

        # Présence de @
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

        # Imitation de domaine connu
        impersonated_brand = detect_brand_impersonation(
            ascii_domain
        )

        if impersonated_brand:
            add_indicator(
                indicators,
                "brand_impersonation",
                (
                    "Le nom d'hôte contient un domaine connu "
                    f"mais n'appartient pas à {impersonated_brand}"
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


import ipaddress
import re
from urllib.parse import urlsplit


# Liste limitée de domaines utilisée pour détecter
# certaines tentatives d'imitation.
TRUSTED_DOMAINS = (
    "microsoft.com",
    "google.com",
    "paypal.com",
)

HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def add_indicator(indicators, kind, description):
    """Ajoute un indicateur au résultat."""
    indicators.append({
        "type": kind,
        "description": description
    })


def invalid_result(url, kind, description, status="invalid"):
    """Génère un résultat pour une URL invalide."""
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
        # Accepte les adresses IPv4 et IPv6 valides.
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

    # Pour le MVP, les domaines doivent contenir
    # au moins deux parties.
    if len(labels) < 2:
        return False

    return all(HOST_LABEL.fullmatch(label) for label in labels)


def detect_brand_impersonation(domain):
    """
    Détecte certaines imitations de domaines connus.

    Exemple :
    login.microsoft.com.security-example.com

    Le domaine final n'est pas microsoft.com.
    """
    for trusted in TRUSTED_DOMAINS:

        if domain == trusted or domain.endswith("." + trusted):
            continue

        pattern = r"(^|\.)" + re.escape(trusted) + r"\."

        if re.search(pattern, domain):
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

    # Refus des espaces et caractères de contrôle.
    if any(char.isspace() or ord(char) < 32 for char in url):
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

        # La lecture du port peut déclencher une ValueError.
        port = parsed.port

        domain = hostname.lower().rstrip(".")

        # Normalisation des noms de domaines internationaux.
        try:
            ascii_domain = domain.encode("idna").decode("ascii")
        except UnicodeError:
            return invalid_result(
                original_url,
                "invalid_domain",
                "Domaine impossible à convertir"
            )

        ascii_domain = ascii_domain.lower()

        indicators = []

        # Vérification du protocole
        if parsed.scheme.lower() == "http":
            add_indicator(
                indicators,
                "http",
                "Connexion HTTP non chiffrée"
            )

        # Vérification des adresses IP
        try:
            ipaddress.ip_address(domain)

            add_indicator(
                indicators,
                "ip_address",
                "URL utilisant directement une adresse IP"
            )

        except ValueError:
            pass

        # Détection des domaines Punycode
        if any(
            label.startswith("xn--")
            for label in ascii_domain.split(".")
        ):
            add_indicator(
                indicators,
                "punycode",
                "Domaine internationalisé à examiner"
            )

        # Détection du caractère @ dans les identifiants URL
        if parsed.username is not None:
            add_indicator(
                indicators,
                "userinfo",
                "Présence d'informations avant le caractère @"
            )

        # Ports inhabituels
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

        # Domaines trompeurs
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

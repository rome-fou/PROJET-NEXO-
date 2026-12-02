
"""NEXO: analyse statique d'URL, sans accès réseau.

Les alertes signalent des INDICES, jamais une preuve de phishing.
Ne PAS utiliser ce module pour autoriser des accès HTTP sortants (SSRF).
"""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import urlsplit

TRUSTED_DOMAINS = ("microsoft.com", "google.com", "paypal.com")

HOST_LABEL = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)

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

# Caractères ressemblants volontairement limités.
CONFUSABLES = {
    "а": "a",
    "е": "e",
    "о": "o",
    "р": "p",
    "с": "c",
    "х": "x",
    "у": "y",
    "і": "i",
    "ј": "j",
    "ԁ": "d",
    "ɡ": "g",
    "ӏ": "l",
    "ο": "o",
    "α": "a",
    "ρ": "p",
    "ν": "v",
    "ι": "i",
    "ε": "e",
}

MAX_URL_LENGTH = 8192


def add_indicator(indicators, kind, description):
    """Ajoute un indicateur sans doublon de type."""

    if not any(
        item["type"] == kind
        for item in indicators
    ):
        indicators.append({
            "type": kind,
            "description": description
        })


def invalid_result(
    url,
    kind,
    description,
    status="invalid"
):
    """Retourne une analyse invalide."""

    return {
        "type": "url",
        "url": url,
        "domain": None,
        "indicators": [{
            "type": kind,
            "description": description
        }],
        "indicator_count": 1,
        "status": status,
    }


def _ascii_domain(hostname):
    """Normalise un hôte en ASCII ou retourne None."""

    try:
        return str(ipaddress.ip_address(hostname))
    except ValueError:
        pass

    if (
        not hostname
        or hostname != hostname.strip(".")
        and not hostname.endswith(".")
    ):
        return None

    hostname = hostname.rstrip(".")

    if not hostname or len(hostname) > 253:
        return None

    try:
        ascii_host = (
            hostname.encode("idna")
            .decode("ascii")
            .lower()
        )
    except (UnicodeError, ValueError):
        return None

    labels = ascii_host.split(".")

    if (
        len(labels) < 2
        or not all(
            HOST_LABEL.fullmatch(label)
            for label in labels
        )
    ):
        return None

    # Refus des hôtes composés uniquement de chiffres.
    # Ils peuvent être interprétés comme des IP ambiguës.
    if all(label.isdecimal() for label in labels):
        return None

    return ascii_host


def validate_hostname(hostname):
    """Vérifie si un hôte est syntaxiquement acceptable."""

    return (
        isinstance(hostname, str)
        and _ascii_domain(hostname) is not None
    )


def _official(host, trusted):
    """Vérifie un domaine connu ou son sous-domaine."""

    return (
        host == trusted
        or host.endswith("." + trusted)
    )


def detect_brand_impersonation(domain):
    """Détecte un domaine officiel inséré dans un faux hôte."""

    host = domain.lower().rstrip(".")

    for trusted in TRUSTED_DOMAINS:

        if _official(host, trusted):
            continue

        pattern = (
            r"(^|\.)"
            + re.escape(trusted)
            + r"(?=[.\-_])"
        )

        if re.search(pattern, host):
            return trusted

    return None


def is_visual_lookalike(candidate, brand):
    """Repère une substitution visuelle unique."""

    if len(candidate) != len(brand):
        return False

    pairs = [
        frozenset((a, b))
        for a, b in zip(candidate, brand)
        if a != b
    ]

    return (
        len(pairs) == 1
        and pairs[0] in VISUAL_SUBSTITUTIONS
    )


def _edit_distance_at_most_one(a, b):
    """
    Détecte une différence unique :
    - insertion
    - suppression
    - substitution
    - transposition adjacente
    """

    if a == b or abs(len(a) - len(b)) > 1:
        return False

    if len(a) == len(b):

        differences = [
            i
            for i in range(len(a))
            if a[i] != b[i]
        ]

        return (
            len(differences) == 1
            or (
                len(differences) == 2
                and differences[1] == differences[0] + 1
                and a[differences[0]] == b[differences[1]]
                and a[differences[1]] == b[differences[0]]
            )
        )

    short, long = sorted(
        (a, b),
        key=len
    )

    i = 0
    j = 0
    differences = 0

    while i < len(short) and j < len(long):

        if short[i] == long[j]:
            i += 1
            j += 1
        else:
            differences += 1
            j += 1

            if differences > 1:
                return False

    return True


def _confusable_skeleton(label):
    """Remplace certains caractères Unicode ressemblants."""

    return "".join(
        CONFUSABLES.get(ch, ch)
        for ch in label
    ).lower()


def detect_brand_lookalike(domain):
    """Détecte une substitution visuelle proche d'une marque."""

    host = domain.lower().rstrip(".")

    for trusted in TRUSTED_DOMAINS:
        if _official(host, trusted):
            return None

    labels = host.split(".")[:-1]

    for trusted in TRUSTED_DOMAINS:

        brand = trusted.partition(".")[0]

        for candidate in labels:

            if is_visual_lookalike(
                candidate,
                brand
            ):
                return trusted

    return None


def detect_brand_typo(domain):
    """Détecte une faute de frappe proche d'une marque."""

    host = domain.lower().rstrip(".")

    if any(
        _official(host, trusted)
        for trusted in TRUSTED_DOMAINS
    ):
        return None

    for label in host.split(".")[:-1]:

        for trusted in TRUSTED_DOMAINS:

            brand = trusted.partition(".")[0]

            if (
                len(brand) >= 5
                and _edit_distance_at_most_one(
                    label,
                    brand
                )
            ):
                return trusted

    return None


def detect_brand_homograph(domain):
    """Recherche certaines imitations Unicode de marques."""

    host = domain.lower().rstrip(".")

    if any(
        _official(host, trusted)
        for trusted in TRUSTED_DOMAINS
    ):
        return None

    for label in host.split(".")[:-1]:

        try:
            decoded = (
                label.encode("ascii")
                .decode("idna")
            )
        except (UnicodeError, ValueError):
            decoded = label

        if decoded.isascii():
            continue

        normalized = unicodedata.normalize(
            "NFC",
            decoded
        )

        skeleton = _confusable_skeleton(
            normalized
        )

        for trusted in TRUSTED_DOMAINS:

            brand = trusted.partition(".")[0]

            if skeleton == brand:
                return trusted

    return None


def analyze_url(url: str) -> dict:
    """Analyse une URL sans effectuer de connexion réseau."""

    if not isinstance(url, str):
        return invalid_result(
            str(url),
            "invalid_url",
            "L'URL doit être du texte"
        )

    original_url = url

    if not url or len(url) > MAX_URL_LENGTH:
        return invalid_result(
            original_url,
            "invalid_url",
            "URL vide ou trop longue"
        )

    # Rejet des espaces et caractères de contrôle.
    if (
        url != url.strip()
        or any(
            ord(char) < 33 or ord(char) == 127
            for char in url
        )
    ):
        return invalid_result(
            original_url,
            "invalid_url",
            "Espaces ou caractères de contrôle"
        )

    # Les antislashs peuvent rendre l'URL ambiguë.
    if "\\" in url:
        return invalid_result(
            original_url,
            "invalid_url",
            "Antislash ambigu dans l'URL"
        )

    try:
        parsed = urlsplit(url)

        scheme = parsed.scheme.lower()

        if scheme not in ("http", "https"):
            return invalid_result(
                original_url,
                "invalid_scheme",
                "Schéma non pris en charge",
                "unsupported"
            )

        if (
            not parsed.netloc
            or not url.lower().startswith(
                scheme + "://"
            )
        ):
            return invalid_result(
                original_url,
                "invalid_url",
                "URL HTTP(S) absolue requise"
            )

        hostname = parsed.hostname

        if not hostname:
            return invalid_result(
                original_url,
                "invalid_domain",
                "Nom d'hôte absent"
            )

        domain = _ascii_domain(hostname)

        if domain is None:
            return invalid_result(
                original_url,
                "invalid_domain",
                "Nom d'hôte invalide"
            )

        # La lecture du port valide sa syntaxe.
        port = parsed.port

        indicators = []

        # Vérification du protocole HTTP
        if scheme == "http":
            add_indicator(
                indicators,
                "http",
                "Connexion HTTP non chiffrée"
            )

        # Vérification des adresses IP
        try:
            ip = ipaddress.ip_address(domain)
        except ValueError:
            ip = None

        if ip is not None:

            add_indicator(
                indicators,
                "ip_address",
                "L'hôte est une adresse IP"
            )

            if not ip.is_global:
                add_indicator(
                    indicators,
                    "non_global_ip",
                    (
                        "IP privée, réservée ou non globale : "
                        "contexte à vérifier"
                    )
                )

        else:

            # Domaines internationalisés (Punycode)
            if any(
                label.startswith("xn--")
                for label in domain.split(".")
            ):
                add_indicator(
                    indicators,
                    "punycode",
                    (
                        "Domaine internationalisé : "
                        "inspection recommandée"
                    )
                )

        # Identifiants dans l'URL
        if parsed.username is not None:
            add_indicator(
                indicators,
                "userinfo",
                "Identifiants avant @ dans l'URL"
            )

        # Ports inhabituels
        standard_port = (
            80 if scheme == "http"
            else 443
        )

        if (
            port is not None
            and port != standard_port
        ):
            add_indicator(
                indicators,
                "unusual_port",
                f"Port inhabituel : {port}"
            )

        # Détections applicables aux noms de domaine
        if ip is None:

            impersonation = (
                detect_brand_impersonation(domain)
            )

            if impersonation:
                add_indicator(
                    indicators,
                    "brand_impersonation",
                    (
                        "Imitation possible de "
                        f"{impersonation}"
                    )
                )

            lookalike = (
                detect_brand_lookalike(domain)
            )

            if lookalike:
                add_indicator(
                    indicators,
                    "brand_lookalike",
                    (
                        "Substitution visuelle proche de "
                        f"{lookalike}"
                    )
                )

            typo = detect_brand_typo(domain)

            if typo and not lookalike:
                add_indicator(
                    indicators,
                    "brand_typo",
                    (
                        "Faute de frappe proche de "
                        f"{typo}"
                    )
                )

            homoglyph = (
                detect_brand_homograph(domain)
            )

            if homoglyph:
                add_indicator(
                    indicators,
                    "brand_homograph",
                    (
                        "Caractère Unicode visuellement "
                        f"similaire à {homoglyph}"
                    )
                )

        return {
            "type": "url",
            "url": original_url,
            "domain": domain,
            "indicators": indicators,
            "indicator_count": len(indicators),
            "status": "analyzed",
        }

    except (ValueError, UnicodeError):
        return invalid_result(
            original_url,
            "invalid_url",
            "URL malformée ou port invalide"
        )

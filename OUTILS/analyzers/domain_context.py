
"""
NEXO V1.2 - Comparaison des domaines des e-mails.

- Public Suffix List avec copie locale intégrée
- Aucun accès réseau durant l'analyse
- Domaines privés de la PSL pris en compte
- Prestataires autorisés uniquement par configuration Backend
- Aucun domaine déclaré approuvé n'est certifié sûr
"""

from __future__ import annotations

import ipaddress
import re
from email.utils import parseaddr
from urllib.parse import urlsplit

import tldextract


EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    include_psl_private_domains=True,
)

HOST_LABEL = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)


def normalize_host(host):
    """Normalise un nom d'hôte sans résolution DNS."""

    if not isinstance(host, str) or not host:
        return None

    value = host.lower().rstrip(".")

    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass

    try:
        value = value.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None

    if len(value) > 253:
        return None

    labels = value.split(".")

    if len(labels) < 2:
        return None

    if not all(
        HOST_LABEL.fullmatch(label)
        for label in labels
    ):
        return None

    return value


def email_host(address):
    """Récupère le domaine apparent d'un expéditeur."""

    if not isinstance(address, str):
        return None

    _, parsed = parseaddr(address)

    if parsed.count("@") != 1:
        return None

    return normalize_host(
        parsed.rsplit("@", 1)[1]
    )


def url_host(url):
    """Récupère le véritable hostname d'une URL."""

    if not isinstance(url, str):
        return None

    try:
        parsed = urlsplit(url)

        if parsed.scheme.lower() not in ("http", "https"):
            return None

        if not parsed.hostname:
            return None

        return normalize_host(parsed.hostname)

    except ValueError:
        return None


def registered_domain(host):
    """Identifie le domaine enregistrable via la PSL."""

    host = normalize_host(host)

    if host is None:
        return None

    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass

    result = EXTRACTOR(host)

    if not result.domain or not result.suffix:
        return None

    return result.top_domain_under_public_suffix or None


def same_organization_domain(first, second):
    """
    Détermine si deux hôtes partagent un domaine enregistrable.

    C'est une comparaison structurelle, PAS une vérification
    de propriété juridique, d'identité ou de sécurité.
    """

    first = normalize_host(first)
    second = normalize_host(second)

    if first is None or second is None:
        return False

    if first == second:
        return True

    # Cas des domaines de test ou suffixes inconnus :
    # accepte seulement une relation exacte parent/enfant.
    if (
        first.endswith("." + second)
        or second.endswith("." + first)
    ):
        return True

    first_registered = registered_domain(first)
    second_registered = registered_domain(second)

    return (
        first_registered is not None
        and second_registered is not None
        and first_registered == second_registered
    )


def validate_approved_domains(domains):
    """
    Valide une liste de domaines approuvés par le Backend.

    Les URL complètes, jokers, IP et noms invalides
    ne sont pas acceptés.
    """

    if domains is None:
        return ()

    if not isinstance(domains, (list, tuple)):
        raise TypeError(
            "Les domaines approuvés doivent former une liste."
        )

    approved = []

    for domain in domains:
        host = normalize_host(domain)

        if host is None:
            raise ValueError(
                f"Domaine approuvé invalide : {domain!r}"
            )

        try:
            ipaddress.ip_address(host)
            raise ValueError(
                "Les IP ne sont pas acceptées dans "
                "les domaines approuvés."
            )
        except ValueError as exc:
            if "ne sont pas acceptées" in str(exc):
                raise

        # Interdit d'approuver un suffixe public seul.
        if registered_domain(host) is None:
            raise ValueError(
                f"Domaine sans suffixe reconnu : {host}"
            )

        if host not in approved:
            approved.append(host)

    return tuple(approved)


def is_approved_provider(host, approved_domains):
    """Vérifie une correspondance exacte ou un sous-domaine."""

    host = normalize_host(host)

    if host is None:
        return False

    return any(
        host == approved
        or host.endswith("." + approved)
        for approved in approved_domains
    )


def refine_email_indicators(
    report,
    *,
    sender,
    reply_to=None,
    approved_external_domains=None,
):
    """
    Réexamine deux indices contextuels :
    - reply_to_mismatch
    - off_domain_credential_link

    Les autres indices, notamment les indices forts,
    restent inchangés.

    Ne supprime un indice que si la comparaison aboutit.
    """

    approved = validate_approved_domains(
        approved_external_domains
    )

    sender_domain = email_host(sender)
    reply_domain = email_host(reply_to)

    indicators = list(
        report.get("indicators", [])
    )

    removed = []
    adjusted = []

    # Vérifie les URL déjà extraites par NEXO.
    urls = [
        item.get("url")
        for item in report.get("url_results", [])
        if isinstance(item, dict)
        and isinstance(item.get("url"), str)
    ]

    for item in indicators:
        if not isinstance(item, dict):
            adjusted.append(item)
            continue

        kind = item.get("type")

        if kind == "reply_to_mismatch":
            if (
                sender_domain
                and reply_domain
                and same_organization_domain(
                    sender_domain,
                    reply_domain
                )
            ):
                removed.append(kind)
                continue

        if kind == "off_domain_credential_link":
            # Une liste de liens vide ou une URL impossible
            # à comprendre ne permet pas de neutraliser
            # cet indicateur.
            all_links_accounted_for = bool(urls)

            for url in urls:
                destination = url_host(url)

                if destination is None:
                    all_links_accounted_for = False
                    break

                same_domain = (
                    sender_domain is not None
                    and same_organization_domain(
                        sender_domain,
                        destination
                    )
                )

                approved_provider = is_approved_provider(
                    destination,
                    approved
                )

                if not (
                    same_domain
                    or approved_provider
                ):
                    all_links_accounted_for = False
                    break

            if all_links_accounted_for:
                removed.append(kind)
                continue

        adjusted.append(item)

    return {
        "indicators": adjusted,
        "context": {
            "version": "1.2",
            "sender_registered_domain": (
                registered_domain(sender_domain)
            ),
            "reply_to_registered_domain": (
                registered_domain(reply_domain)
            ),
            "links_examined": len(urls),
            "suppressed_contextual_indicators": removed,
            "approved_provider_domains_configured": len(approved),
            "verified_safe": False,
            "limitations": [
                "Même domaine enregistrable ne prouve pas une identité.",
                "Un prestataire approuvé peut être compromis.",
                "Une URL non analysable conserve son alerte.",
                "L'analyse ne contacte aucun serveur.",
            ],
        },
    }


"""
NEXO V1.1 - Analyse complémentaire des e-mails.

- Aucune ouverture de lien
- Aucune exécution de pièce jointe
- Aucun accès DNS ou réseau
- Les résultats SPF/DKIM/DMARC doivent venir
  d'une infrastructure de messagerie de confiance

Les indicateurs ne prouvent pas à eux seuls
qu'un e-mail est frauduleux.
"""

from __future__ import annotations

import re
from email.utils import parseaddr
from urllib.parse import urlsplit

from analyzers.email_analyzer import extract_urls
from analyzers.html_analyzer import analyze_html


# Détection de demandes explicites de secrets.
# Inclut désormais les formulations à l'infinitif :
# "Veuillez confirmer votre mot de passe".
CREDENTIAL_REQUEST = re.compile(
    r"\b(?:"
    r"confirmez|confirmer|confirme|"
    r"saisissez|saisir|saisis|"
    r"renseignez|renseigner|"
    r"transmettez|transmettre|"
    r"envoyez|envoyer|"
    r"communiquez|communiquer|"
    r"validez|valider|"
    r"vérifiez|vérifier|"
    r"verify|enter|submit|send|provide|share"
    r")\b.{0,100}?\b(?:"
    r"mot de passe|password|"
    r"identifiants|"
    r"code de vérification|"
    r"code de connexion|"
    r"code de sécurité|"
    r"verification code|"
    r"security code|"
    r"otp|2fa"
    r")\b",
    flags=re.IGNORECASE | re.DOTALL,
)

PAYMENT_REDIRECTION = re.compile(
    r"\b(?:"
    r"nouvel iban|nouveau rib|"
    r"changer les coordonnées bancaires|"
    r"modification de nos coordonnées bancaires|"
    r"virement vers|new bank account|"
    r"updated bank details"
    r")\b",
    flags=re.IGNORECASE,
)

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".js", ".jse",
    ".vbs", ".vbe", ".hta", ".lnk",
    ".ps1", ".bat", ".cmd", ".msi",
    ".jar", ".wsf",
}

MACRO_EXTENSIONS = {
    ".docm", ".xlsm", ".pptm",
}

DOCUMENT_EXTENSIONS = {
    "pdf", "doc", "docx", "xls",
    "xlsx", "jpg", "jpeg", "png", "txt",
}

DOUBLE_EXTENSION = re.compile(
    r"\.("
    + "|".join(sorted(DOCUMENT_EXTENSIONS))
    + r")\.(?:"
    + "|".join(
        re.escape(ext[1:])
        for ext in sorted(DANGEROUS_EXTENSIONS)
    )
    + r")$",
    flags=re.IGNORECASE,
)

AUTH_METHODS = ("spf", "dkim", "dmarc")

AUTH_RESULTS = {
    "pass",
    "fail",
    "softfail",
    "neutral",
    "none",
    "temperror",
    "permerror",
}


def _add(indicators, kind, description):
    """Ajoute un indicateur sans doublon."""

    if not any(
        item["type"] == kind
        for item in indicators
    ):
        indicators.append({
            "type": kind,
            "description": description,
        })


def _email_domain(address):
    """Extrait le domaine apparent d'une adresse e-mail."""

    if not isinstance(address, str):
        return None

    _, parsed = parseaddr(address)

    if parsed.count("@") != 1:
        return None

    domain = parsed.rsplit("@", 1)[1].strip().lower()

    if not domain:
        return None

    try:
        return (
            domain.encode("idna")
            .decode("ascii")
            .lower()
        )
    except UnicodeError:
        return None


def _url_domain(url):
    """Extrait le domaine d'une URL sans la visiter."""

    try:
        hostname = urlsplit(url).hostname

        if hostname is None:
            return None

        return (
            hostname.encode("idna")
            .decode("ascii")
            .lower()
        )

    except (ValueError, UnicodeError):
        return None


def _same_domain_or_subdomain(host, domain):
    """
    Comparaison conservatrice.

    Ce contrôle ne remplace pas le calcul du domaine
    enregistrable à l'aide de la Public Suffix List.
    """

    return (
        host == domain
        or host.endswith("." + domain)
    )


def _extract_all_urls(body):
    """Récupère les liens textuels et HTML."""

    urls = list(extract_urls(body))

    try:
        html_result = analyze_html(body)

        urls.extend(
            html_result.get("urls", [])
        )

    except (ValueError, TypeError):
        pass

    return list(
        dict.fromkeys(
            url
            for url in urls
            if isinstance(url, str)
        )
    )


def _attachment_name(attachment):
    """Récupère le nom d'une pièce jointe."""

    if isinstance(attachment, str):
        return attachment

    if isinstance(attachment, dict):
        name = attachment.get("filename")

        if isinstance(name, str):
            return name

    raise TypeError(
        "Chaque pièce jointe doit être un nom de fichier "
        "ou un dictionnaire contenant 'filename'."
    )


def _analyze_attachments(attachments, indicators):
    """Examine les noms sans ouvrir les fichiers."""

    if not isinstance(attachments, list):
        raise TypeError(
            "'attachments' doit être une liste."
        )

    for attachment in attachments:
        name = _attachment_name(attachment)

        filename = (
            name.replace("\\", "/")
            .rsplit("/", 1)[-1]
            .lower()
            .rstrip(" .")
        )

        if DOUBLE_EXTENSION.search(filename):
            _add(
                indicators,
                "double_extension",
                "Pièce jointe avec double extension trompeuse"
            )

        if any(
            filename.endswith(ext)
            for ext in DANGEROUS_EXTENSIONS
        ):
            _add(
                indicators,
                "dangerous_attachment",
                "Pièce jointe de type potentiellement exécutable"
            )

        if any(
            filename.endswith(ext)
            for ext in MACRO_EXTENSIONS
        ):
            _add(
                indicators,
                "macro_attachment",
                "Document pouvant contenir des macros"
            )


def _analyze_authentication(
    trusted_authentication,
    indicators
):
    """
    Exploite des résultats validés en amont.

    Ne vérifie pas cryptographiquement SPF/DKIM/DMARC.
    N'accepte pas un en-tête brut Authentication-Results.
    """

    if trusted_authentication is None:
        return {}

    if not isinstance(trusted_authentication, dict):
        raise TypeError(
            "'trusted_authentication' doit être un dictionnaire."
        )

    cleaned = {}

    for method in AUTH_METHODS:
        value = trusted_authentication.get(method)

        if value is None:
            continue

        if not isinstance(value, str):
            raise ValueError(
                f"Résultat {method} invalide."
            )

        value = value.strip().lower()

        if value not in AUTH_RESULTS:
            raise ValueError(
                f"Résultat {method} non reconnu : {value}"
            )

        cleaned[method] = value

        if value == "fail":
            _add(
                indicators,
                f"auth_{method}_fail",
                (
                    f"Échec {method.upper()} signalé "
                    "par une source d'authentification de confiance"
                )
            )

    return cleaned


def analyze_email_intelligence(
    sender: str,
    subject: str,
    body: str,
    *,
    reply_to=None,
    attachments=None,
    trusted_authentication=None,
) -> dict:
    """
    Analyse complémentaire d'un e-mail.

    trusted_authentication est réservé à un Backend
    de confiance ; il ne doit pas être alimenté
    depuis un formulaire ou un en-tête non fiable.
    """

    if not all(
        isinstance(value, str)
        for value in (sender, subject, body)
    ):
        raise TypeError(
            "sender, subject et body doivent être du texte."
        )

    if (
        reply_to is not None
        and not isinstance(reply_to, str)
    ):
        raise TypeError(
            "reply_to doit être du texte ou None."
        )

    indicators = []

    text = subject + "\n" + body

    sender_domain = _email_domain(sender)
    reply_domain = _email_domain(reply_to)

    # Incohérence entre l'expéditeur apparent
    # et l'adresse à laquelle la réponse sera envoyée.
    if (
        sender_domain
        and reply_domain
        and sender_domain != reply_domain
    ):
        _add(
            indicators,
            "reply_to_mismatch",
            "Le domaine Reply-To diffère du domaine expéditeur"
        )

    credential_request = bool(
        CREDENTIAL_REQUEST.search(text)
    )

    if credential_request:
        _add(
            indicators,
            "credential_request",
            "Le message demande une information d'authentification"
        )

    if PAYMENT_REDIRECTION.search(text):
        _add(
            indicators,
            "payment_redirection",
            "Le message évoque un changement de coordonnées de paiement"
        )

    urls = _extract_all_urls(body)

    # Lien externe associé à une demande sensible.
    # Cela reste un indice contextuel.
    if credential_request and sender_domain:

        for url in urls:
            host = _url_domain(url)

            if (
                host
                and not _same_domain_or_subdomain(
                    host,
                    sender_domain
                )
            ):
                _add(
                    indicators,
                    "off_domain_credential_link",
                    (
                        "Demande d'informations sensibles "
                        "associée à un lien externe au domaine expéditeur"
                    )
                )
                break

    if attachments is None:
        attachments = []

    _analyze_attachments(
        attachments,
        indicators
    )

    auth_results = _analyze_authentication(
        trusted_authentication,
        indicators
    )

    return {
        "version": "1.1",
        "indicators": indicators,
        "indicator_count": len(indicators),
        "links_examined": len(urls),
        "attachments_checked": len(attachments),
        "authentication_evaluated": bool(auth_results),
        "authentication_results": auth_results,
        "limitations": [
            "Les URL ne sont pas visitées.",
            "Les pièces jointes ne sont pas ouvertes.",
            "Les domaines ne sont pas vérifiés par réputation.",
            "Les résultats d'authentification doivent être fiables.",
            "L'absence d'indicateurs ne garantit pas la sécurité.",
        ],
    }

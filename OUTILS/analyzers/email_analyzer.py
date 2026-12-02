
import re
from email.utils import parseaddr
from urllib.parse import urlsplit


SUSPICIOUS_PATTERNS = {
    "urgence": r"\b(urgent|immédiatement|sous 24 heures)\b",
    "menace": r"\b(compte suspendu|compte bloqué)\b",
    "identifiants": r"\b(mot de passe|identifiants|code de vérification)\b",
}

URL_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)


def extract_urls(text: str) -> list[str]:
    """Extrait les URL HTTP et HTTPS présentes dans un texte."""
    urls = URL_PATTERN.findall(text)
    return [url.rstrip(".,;!?)") for url in urls]


def check_sender(sender: str) -> list[dict]:
    """Vérifie quelques anomalies simples de l'expéditeur."""
    indicators = []

    _, address = parseaddr(sender)

    # La présence d'un @ ne suffit pas à valider un e-mail,
    # mais ce contrôle constitue une première vérification.
    if not address or address.count("@") != 1:
        indicators.append({
            "type": "invalid_sender",
            "description": "Adresse d'expéditeur mal formée"
        })
        return indicators

    domain = address.rsplit("@", 1)[1]

    if not domain or "." not in domain:
        indicators.append({
            "type": "invalid_domain",
            "description": "Domaine d'expéditeur incomplet"
        })

    if domain.startswith("xn--") or ".xn--" in domain:
        indicators.append({
            "type": "punycode_domain",
            "description": "Domaine internationalisé à examiner"
        })

    return indicators


def analyze_email(sender: str, subject: str, body: str) -> dict:
    """Analyse les formulations, l'expéditeur et les liens d'un e-mail."""

    text = f"{subject}\n{body}"
    indicators = []

    for name, pattern in SUSPICIOUS_PATTERNS.items():
        if re.search(pattern, text, flags=re.IGNORECASE):
            indicators.append({
                "type": name,
                "description": f"Indice détecté : {name}"
            })

    indicators.extend(check_sender(sender))
    urls = extract_urls(text)

    return {
        "type": "email",
        "sender": sender,
        "urls": urls,
        "indicators": indicators,
        "indicator_count": len(indicators)
    }

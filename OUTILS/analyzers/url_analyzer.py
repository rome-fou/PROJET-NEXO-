
import ipaddress
from urllib.parse import urlsplit


def analyze_url(url: str) -> dict:
    """Analyse statiquement certains indices suspects d'une URL."""

    indicators = []

    try:
        parsed = urlsplit(url.strip())

        if parsed.scheme not in ("http", "https"):
            return {
                "type": "url",
                "url": url,
                "indicators": [{
                    "type": "invalid_scheme",
                    "description": "Protocole non pris en charge"
                }],
                "indicator_count": 1,
                "status": "unsupported"
            }

        domain = parsed.hostname

        if not domain:
            return {
                "type": "url",
                "url": url,
                "indicators": [{
                    "type": "invalid_domain",
                    "description": "Nom d'hôte absent"
                }],
                "indicator_count": 1,
                "status": "invalid"
            }

        if parsed.scheme == "http":
            indicators.append({
                "type": "http",
                "description": "Connexion HTTP non chiffrée"
            })

        try:
            ipaddress.ip_address(domain)
            indicators.append({
                "type": "ip_address",
                "description": "URL utilisant une adresse IP"
            })
        except ValueError:
            pass

        if domain.startswith("xn--") or ".xn--" in domain:
            indicators.append({
                "type": "punycode",
                "description": "Domaine internationalisé à examiner"
            })

        if parsed.username is not None:
            indicators.append({
                "type": "userinfo",
                "description": "Présence d'informations avant le caractère @"
            })

        return {
            "type": "url",
            "url": url,
            "domain": domain,
            "indicators": indicators,
            "indicator_count": len(indicators),
            "status": "analyzed"
        }

    except ValueError:
        return {
            "type": "url",
            "url": url,
            "indicators": [{
                "type": "invalid_url",
                "description": "Impossible d'analyser l'URL"
            }],
            "indicator_count": 1,
            "status": "invalid"
        }

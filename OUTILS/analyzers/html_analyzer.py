
from html.parser import HTMLParser
from urllib.parse import urlsplit


def get_domain(url: str) -> str | None:
    """Récupère le domaine d'une URL HTTP ou HTTPS."""
    try:
        parsed = urlsplit(url.strip())

        if parsed.scheme.lower() not in ("http", "https"):
            return None

        domain = parsed.hostname
        if not domain:
            return None

        return domain.lower().removeprefix("www.")

    except ValueError:
        return None


class EmailHTMLParser(HTMLParser):
    """Extrait les liens HTML et recherche les incohérences."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.indicators = []
        self.current_link = None

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "a":
            return

        attributes = dict(attrs)
        href = attributes.get("href", "")

        if not isinstance(href, str):
            href = ""

        self.current_link = {
            "href": href.strip(),
            "text": ""
        }

    def handle_data(self, data):
        if self.current_link is not None:
            self.current_link["text"] += data

    def handle_endtag(self, tag):
        if tag.lower() != "a" or self.current_link is None:
            return

        href = self.current_link["href"]
        visible_text = self.current_link["text"].strip()

        destination_domain = get_domain(href)
        displayed_domain = get_domain(visible_text)

        if destination_domain:
            self.links.append(href)

        if (
            destination_domain
            and displayed_domain
            and destination_domain != displayed_domain
        ):
            self.indicators.append({
                "type": "link_destination_mismatch",
                "description": (
                    "Le domaine affiché dans le lien "
                    "diffère du domaine de destination"
                ),
                "displayed_domain": displayed_domain,
                "destination_domain": destination_domain
            })

        self.current_link = None


def analyze_html(html_content: str) -> dict:
    """Analyse les liens présents dans un e-mail HTML."""
    parser = EmailHTMLParser()
    parser.feed(html_content)
    parser.close()

    return {
        "urls": list(dict.fromkeys(parser.links)),
        "indicators": parser.indicators
    }
